//! The app's own settings (`settings.json` in its private folder). Nothing secret goes here.

use crate::{Res, fail};
use serde::{Deserialize, Serialize};
use std::path::Path;
use veasna_proto::mailbox::MailboxAddr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Relays to be reached from outside the local network, besides those in the relay list.
    pub relays: Vec<String>,
    /// Relays that keep messages for this account while it is offline: `URL#ENDPOINT_ID`.
    /// Empty: picked from the signed relay list.
    pub mailboxes: Vec<String>,
    /// Find own devices and contacts on the same network.
    pub lan: bool,
    /// The 24 words were shown and checked.
    pub backed_up: bool,
    /// Show new messages and contact requests as notifications.
    pub notify: bool,
    /// Put the message text in those notifications (off: only who wrote).
    pub notify_text: bool,
    /// What devices linked from here are called, by signing key (hex). Only shown here.
    pub device_names: std::collections::BTreeMap<String, String>,
    /// The name and emoji Nearby shows (empty: the account's first name, 👋).
    pub nearby_name: String,
    pub nearby_emoji: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            relays: Vec::new(),
            mailboxes: Vec::new(),
            lan: true,
            backed_up: false,
            notify: true,
            notify_text: false,
            device_names: Default::default(),
            nearby_name: String::new(),
            nearby_emoji: String::new(),
        }
    }
}

const FILE: &str = "settings.json";

impl Settings {
    pub fn load(data: &Path) -> Self {
        std::fs::read(data.join(FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, data: &Path) -> Res<()> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| fail(e.to_string()))?;
        let tmp = data.join("settings.json.new");
        std::fs::write(&tmp, json).map_err(|e| fail(format!("Could not save settings: {e}")))?;
        std::fs::rename(&tmp, data.join(FILE)).map_err(|e| fail(format!("Could not save settings: {e}")))
    }

    /// Checks addresses before they are saved, so a typo is caught where it was typed.
    pub fn check(&mut self) -> Res<()> {
        self.relays = self.relays.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        self.mailboxes =
            self.mailboxes.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
        for r in &self.relays {
            r.parse::<iroh::RelayUrl>().map_err(|_| {
                fail(format!("\"{r}\" is not a relay address. It looks like https://relay.example.org/"))
            })?;
        }
        if self.mailboxes.len() > 2 {
            return Err(fail("Use at most 2 relays for offline messages."));
        }
        for m in &self.mailboxes {
            parse_mailbox(m).ok_or_else(|| {
                fail(format!(
                    "\"{m}\" is not an offline-message relay. Use the address, then #, then its 64-character id."
                ))
            })?;
        }
        Ok(())
    }

    pub fn mailbox_addrs(&self) -> Vec<MailboxAddr> {
        self.mailboxes.iter().filter_map(|m| parse_mailbox(m)).collect()
    }
}

fn parse_mailbox(s: &str) -> Option<MailboxAddr> {
    let (url, id) = s.trim().split_once('#')?;
    url.parse::<iroh::RelayUrl>().ok()?;
    let id = id.trim().to_ascii_lowercase();
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(MailboxAddr { relay_url: url.to_string(), endpoint_id_hex: id })
}
