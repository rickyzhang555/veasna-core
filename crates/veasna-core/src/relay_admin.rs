//! Relays this device is an admin of (PROTOCOL §9.7). The relay pinned this device's endpoint
//! key when it redeemed the host's invite, so nothing secret is stored here: only where the
//! relay is, to ask it again.

use crate::{Core, Result};
use rusqlite::{OptionalExtension, params};
use veasna_proto::identity::PublicKey;

/// A relay this device is linked to as an admin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedRelay {
    /// The relay URL as its invite gave it (`https://host/relay`).
    pub relay_url: String,
    /// The relay's own endpoint id.
    pub relay_id: PublicKey,
    /// How the relay named this device.
    pub label: String,
    pub added_ms: i64,
    /// The relay's version when last asked.
    pub version: String,
}

/// Who an account root is, as far as this device knows (for usage rows).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KnownAs {
    /// This account.
    pub me: bool,
    /// The name of a contact with this root (empty: not a contact).
    pub contact: String,
    /// Their `@@name` without the `@@`, when this device holds the certificate.
    pub at_name: String,
}

/// `meta` key of this device's relay admin key.
const ADMIN_KEY: &str = "relay_admin_key";

impl Core {
    /// This device's relay admin key (an iroh secret key, made on first use). Relays pin its
    /// public half as an admin; it never leaves this device and is used for admin calls only.
    pub fn relay_admin_key(&self) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        if let Some(k) = self.store.meta(ADMIN_KEY)?
            && let Ok(k) = <[u8; 32]>::try_from(k.as_slice())
        {
            return Ok(zeroize::Zeroizing::new(k));
        }
        let k = veasna_proto::identity::DeviceKeys::generate().sign_seed();
        self.store.set_meta(ADMIN_KEY, &k[..])?;
        Ok(k)
    }

    /// What this device knows about each root (hex): you, a contact, an `@@name`.
    pub fn known_as(&self, roots_hex: &[String]) -> Vec<KnownAs> {
        let me = hex::encode(self.root());
        let contacts: std::collections::HashMap<String, String> =
            self.contacts().unwrap_or_default().into_iter().map(|c| (c.root_hex, c.name)).collect();
        roots_hex
            .iter()
            .map(|r| {
                let r = r.trim().to_lowercase();
                let at_name = hex::decode(&r)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                    .and_then(|k| self.name_view(&k).ok().flatten())
                    .map(|v| v.cert.name.trim_start_matches("@@").to_string())
                    .unwrap_or_default();
                KnownAs { me: r == me, contact: contacts.get(&r).cloned().unwrap_or_default(), at_name }
            })
            .collect()
    }

    /// Every linked relay, oldest first.
    pub fn linked_relays(&self) -> Result<Vec<LinkedRelay>> {
        let mut st = self.store.db.prepare(
            "SELECT relay_url, relay_id, label, added_ms, version FROM relay_admin ORDER BY added_ms, relay_url",
        )?;
        let rows = st.query_map([], row)?;
        Ok(rows.filter_map(|r| r.ok().flatten()).collect())
    }

    pub fn linked_relay(&self, relay_url: &str) -> Result<Option<LinkedRelay>> {
        Ok(self
            .store
            .db
            .query_row(
                "SELECT relay_url, relay_id, label, added_ms, version FROM relay_admin WHERE relay_url = ?1",
                params![relay_url.trim()],
                row,
            )
            .optional()?
            .flatten())
    }

    /// Adds (or refreshes) a linked relay.
    pub fn link_relay(&self, r: &LinkedRelay) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO relay_admin (relay_url, relay_id, label, added_ms, version) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(relay_url) DO UPDATE SET relay_id = ?2, label = ?3, version = ?5",
            params![r.relay_url.trim(), &r.relay_id[..], r.label, r.added_ms, r.version],
        )?;
        Ok(())
    }

    /// Notes the version a linked relay runs.
    pub fn set_linked_relay_version(&self, relay_url: &str, version: &str) -> Result<()> {
        self.store.db.execute(
            "UPDATE relay_admin SET version = ?2 WHERE relay_url = ?1",
            params![relay_url.trim(), version],
        )?;
        Ok(())
    }

    /// Forgets a linked relay. Returns whether it was linked.
    pub fn unlink_relay(&self, relay_url: &str) -> Result<bool> {
        let url = relay_url.trim();
        self.store.db.execute("DELETE FROM relay_admin_share WHERE relay_url = ?1", params![url])?;
        Ok(self.store.db.execute("DELETE FROM relay_admin WHERE relay_url = ?1", params![url])? > 0)
    }

    // ---------------------------------------------------------------------------------------
    // The same admin access on every own device (§9.7.1)

    /// (relay, own device) pairs to invite now: every linked relay for every other own device
    /// that isn't known to be an admin yet and whose back-off ([`share_wait`]) has passed.
    pub fn relay_admin_shares_due(&self, now_ms: i64) -> Result<Vec<(LinkedRelay, PublicKey)>> {
        let relays = self.linked_relays()?;
        if relays.is_empty() {
            return Ok(Vec::new());
        }
        let me = self.cert().device_sign_pub;
        let devices: Vec<PublicKey> = self
            .devices_of(&self.root(), now_ms)?
            .into_iter()
            .map(|c| c.device_sign_pub)
            .filter(|d| *d != me)
            .collect();
        let mut out = Vec::new();
        for r in &relays {
            for d in &devices {
                let row: Option<(i64, u32, bool)> = self
                    .store
                    .db
                    .query_row(
                        "SELECT invited_ms, tries, done FROM relay_admin_share WHERE relay_url = ?1 AND device = ?2",
                        params![r.relay_url, &d[..]],
                        |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
                    )
                    .optional()?;
                let due = match row {
                    None => true,
                    Some((_, _, true)) => false,
                    Some((at, tries, false)) => now_ms - at >= share_wait(tries),
                };
                if due {
                    out.push((r.clone(), *d));
                }
            }
        }
        Ok(out)
    }

    /// Own devices known to be admins of `relay_url` (they said so, or invited us).
    pub fn relay_admin_known_admins(&self, relay_url: &str) -> Result<Vec<PublicKey>> {
        let mut st = self
            .store
            .db
            .prepare("SELECT device FROM relay_admin_share WHERE relay_url = ?1 AND done = 1")?;
        let rows = st.query_map(params![relay_url.trim()], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|v| <[u8; 32]>::try_from(v.as_slice()).ok()).collect())
    }

    /// Notes that an invite for `device` to `relay_url` was sent now (by this device or another
    /// own device): the next one waits longer ([`share_wait`]).
    pub fn relay_admin_invited(&self, relay_url: &str, device: &PublicKey, now_ms: i64) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO relay_admin_share (relay_url, device, invited_ms, tries) VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(relay_url, device) DO UPDATE SET invited_ms = max(invited_ms, ?3), tries = tries + 1
             WHERE done = 0",
            params![relay_url.trim(), &device[..], now_ms],
        )?;
        Ok(())
    }

    /// Notes that asking `relay_url` for an invite for `device` failed now (refused, say
    /// `rate_limited`): try again after the current wait, without counting it as sent.
    pub fn relay_admin_ask_failed(&self, relay_url: &str, device: &PublicKey, now_ms: i64) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO relay_admin_share (relay_url, device, invited_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(relay_url, device) DO UPDATE SET invited_ms = ?3",
            params![relay_url.trim(), &device[..], now_ms],
        )?;
        Ok(())
    }

    fn relay_admin_share_done(&self, relay_url: &str, device: &PublicKey) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO relay_admin_share (relay_url, device, done) VALUES (?1, ?2, 1)
             ON CONFLICT(relay_url, device) DO UPDATE SET done = 1",
            params![relay_url.trim(), &device[..]],
        )?;
        Ok(())
    }

    /// Sends invites to the other own devices (an own note; each device takes its own).
    pub fn send_relay_admin_shares(
        &mut self,
        shares: Vec<veasna_proto::relay_admin::AdminShare>,
        now_ms: i64,
    ) -> Result<()> {
        if shares.is_empty() {
            return Ok(());
        }
        self.send_own(&veasna_proto::body::Body::note(|b| b.relay_admin_share = Some(shares)), now_ms)?;
        Ok(())
    }

    /// Tells the other own devices that this one is now an admin of these relays.
    pub fn send_relay_admin_done(&mut self, relays: Vec<String>, now_ms: i64) -> Result<()> {
        if relays.is_empty() {
            return Ok(());
        }
        self.send_own(&veasna_proto::body::Body::note(|b| b.relay_admin_done = Some(relays)), now_ms)?;
        Ok(())
    }

    /// Takes the relay admin parts of a note from own device `from`. Returns true when an
    /// invite for this device was queued.
    pub(crate) fn take_relay_admin_note(
        &mut self,
        body: &veasna_proto::body::Body,
        from: &PublicKey,
        now_ms: i64,
    ) -> Result<bool> {
        let mut queued = false;
        if let Some(shares) = &body.relay_admin_share {
            let me = hex::encode(self.cert().device_sign_pub);
            let mut already = Vec::new();
            for s in shares.iter().take(MAX_SHARES) {
                let Ok(l) = veasna_proto::relay_admin::parse_admin_link(&s.link) else { continue };
                // The sender is an admin of it, whoever the invite is for.
                self.relay_admin_share_done(&l.relay_url, from)?;
                if s.device.trim().to_lowercase() != me {
                    // Another own device invited that one: count it here too, so the account's
                    // admin devices don't each invite it.
                    if let Ok(d) = hex::decode(s.device.trim())
                        && let Ok(d) = <[u8; 32]>::try_from(d.as_slice())
                    {
                        self.relay_admin_invited(&l.relay_url, &d, now_ms)?;
                    }
                    continue;
                }
                if self.linked_relay(&l.relay_url)?.is_some() {
                    already.push(l.relay_url);
                    continue;
                }
                self.store.db.execute(
                    "INSERT OR IGNORE INTO relay_admin_inbox (link, relay_url, received_ms) VALUES (?1, ?2, ?3)",
                    params![s.link.trim(), l.relay_url.trim(), now_ms],
                )?;
                queued = true;
            }
            self.send_relay_admin_done(already, now_ms)?;
        }
        if let Some(done) = &body.relay_admin_done {
            for url in done.iter().take(MAX_SHARES) {
                self.relay_admin_share_done(url, from)?;
            }
        }
        Ok(queued)
    }

    /// Invites waiting to be redeemed by this device: (link, relay URL). Older ones are dropped
    /// (the relay's invites expire long before).
    pub fn relay_admin_inbox(&self, now_ms: i64) -> Result<Vec<(String, String)>> {
        self.store.db.execute(
            "DELETE FROM relay_admin_inbox WHERE received_ms < ?1",
            params![now_ms - INBOX_KEEP_MS],
        )?;
        let mut st =
            self.store.db.prepare("SELECT link, relay_url FROM relay_admin_inbox ORDER BY received_ms")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    /// An invite was redeemed or can't be: forget it.
    pub fn relay_admin_inbox_remove(&self, link: &str) -> Result<()> {
        self.store.db.execute("DELETE FROM relay_admin_inbox WHERE link = ?1", params![link.trim()])?;
        Ok(())
    }
}

/// The wait before the second invite for an own device (see [`share_wait`]).
pub const SHARE_RETRY_MS: i64 = 3_600_000;

/// How long until an own device that hasn't confirmed is invited to a relay again, after `tries`
/// invites: 15 minutes when none was sent yet (the ask failed), then 1, 2, 4 … hours, at most a
/// day. Invites live 15 minutes on the relay, so a device that is off or gone never redeems;
/// without the back-off every admin device asked for a new invite every hour, for good.
pub fn share_wait(tries: u32) -> i64 {
    match tries {
        0 => SHARE_RETRY_MS / 4,
        t => SHARE_RETRY_MS.saturating_mul(1 << (t - 1).min(5)).min(24 * SHARE_RETRY_MS),
    }
}
/// How long an invite waits on this device to be redeemed.
const INBOX_KEEP_MS: i64 = 3_600_000;
/// Most shares or relays taken from one note.
const MAX_SHARES: usize = 32;

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Option<LinkedRelay>> {
    let id: Vec<u8> = r.get(1)?;
    let Ok(relay_id) = <[u8; 32]>::try_from(id.as_slice()) else { return Ok(None) };
    Ok(Some(LinkedRelay {
        relay_url: r.get(0)?,
        relay_id,
        label: r.get(2)?,
        added_ms: r.get(3)?,
        version: r.get(4)?,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::Store;

    #[test]
    fn an_invite_from_another_own_device_counts_here() {
        let mut c =
            Core::create(Store::open(":memory:", &[3; 32]).expect("store"), "Sokha", 1_765_000_000_000)
                .expect("core");
        let url = "https://relay.test/relay";
        let link = format!(
            "veasna://relay-admin?relay={url}&id={}&code={}",
            hex::encode([9u8; 32]),
            hex::encode([5u8; 32])
        );
        let share = veasna_proto::relay_admin::AdminShare { device: hex::encode([1u8; 32]), link };
        let body = veasna_proto::body::Body::note(|b| b.relay_admin_share = Some(vec![share]));
        assert!(!c.take_relay_admin_note(&body, &[2; 32], 50).unwrap(), "not for this device");
        let row: (i64, u32, bool) = c
            .store
            .db
            .query_row(
                "SELECT invited_ms, tries, done FROM relay_admin_share WHERE device = ?1",
                params![&[1u8; 32][..]],
                |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
            )
            .unwrap();
        assert_eq!(row, (50, 1, false));
        assert_eq!(c.relay_admin_known_admins(url).unwrap(), vec![[2u8; 32]], "the sender is an admin");
        // A failed ask waits again without counting as an invite.
        c.relay_admin_ask_failed(url, &[1; 32], 60).unwrap();
        let tries: u32 = c
            .store
            .db
            .query_row(
                "SELECT tries FROM relay_admin_share WHERE device = ?1",
                params![&[1u8; 32][..]],
                |x| x.get(0),
            )
            .unwrap();
        assert_eq!(tries, 1);
    }

    #[test]
    fn link_list_unlink() {
        let c = Core::create(Store::open(":memory:", &[3; 32]).expect("store"), "Sokha", 1_765_000_000_000)
            .expect("core");
        assert!(c.linked_relays().unwrap().is_empty());
        let r = LinkedRelay {
            relay_url: "https://relay.test/relay".into(),
            relay_id: [7; 32],
            label: "Phone".into(),
            added_ms: 5,
            version: String::new(),
        };
        c.link_relay(&r).unwrap();
        c.set_linked_relay_version(&r.relay_url, "0.2.0").unwrap();
        let got = c.linked_relay(&r.relay_url).unwrap().unwrap();
        assert_eq!((got.version.as_str(), got.relay_id), ("0.2.0", [7; 32]));
        assert_eq!(c.linked_relays().unwrap().len(), 1);
        assert!(c.unlink_relay(&r.relay_url).unwrap());
        assert!(!c.unlink_relay(&r.relay_url).unwrap());
        let me = hex::encode(c.root());
        let k = c.known_as(&[me, "ab".repeat(32)]);
        assert!(k[0].me && !k[1].me && k[1].contact.is_empty());
        let k = c.relay_admin_key().unwrap();
        assert_eq!(*k, *c.relay_admin_key().unwrap(), "made once");
    }
}
