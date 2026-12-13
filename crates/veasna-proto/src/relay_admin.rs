//! Relay admin (PROTOCOL §9.7; veasna-relay PROTOCOL.md "Relay admin"): the invite link a
//! relay's host makes, and what an admin's app reads back. Counts, sizes and ages only: a relay
//! never shows an admin mail content, senders or contact passes.
//!
//! Every struct reads with defaults, so a relay that sends more (or fewer) fields still parses.

use serde::{Deserialize, Serialize};

use crate::{Error, Result, identity::PublicKey};

/// The scheme and host of an admin invite (`imcloud://relay-admin?…` is accepted too).
pub const ADMIN_LINK_PREFIX: &str = "veasna://relay-admin?";
const ADMIN_LINK_PREFIX_ALT: &str = "imcloud://relay-admin?";
/// Most usage rows a relay sends in one answer.
pub const MAX_USAGE_PAGE: u32 = 200;

/// A parsed admin invite: where the relay is and the one-time code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminLink {
    /// The relay URL as the host wrote it (`https://host/relay`).
    pub relay_url: String,
    /// The relay's own endpoint id.
    pub relay_id: PublicKey,
    pub code: [u8; 32],
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(s.trim(), &mut b).ok()?;
    Some(b)
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Reads an admin invite link: `veasna://relay-admin?relay=<url>&id=<64 hex>&code=<64 hex>`.
pub fn parse_admin_link(link: &str) -> Result<AdminLink> {
    let t = link.trim();
    let q = t
        .strip_prefix(ADMIN_LINK_PREFIX)
        .or_else(|| t.strip_prefix(ADMIN_LINK_PREFIX_ALT))
        .ok_or(Error::Malformed("not a relay admin link"))?;
    let (mut url, mut id, mut code) = (None, None, None);
    for pair in q.split('&') {
        let Some((k, v)) = pair.split_once('=') else { continue };
        match k {
            "relay" => url = percent_decode(v),
            "id" => id = hex32(v),
            "code" => code = hex32(v),
            _ => {}
        }
    }
    let relay_url = url.filter(|u| u.starts_with("https://") || u.starts_with("http://"));
    match (relay_url, id, code) {
        (Some(relay_url), Some(relay_id), Some(code)) => Ok(AdminLink { relay_url, relay_id, code }),
        _ => Err(Error::Malformed("relay admin link")),
    }
}

/// One admin of a relay.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminInfo {
    /// The admin device's endpoint id, hex.
    pub id: String,
    pub label: String,
    pub added_ms: i64,
    pub last_used_ms: Option<i64>,
    /// The device asking.
    pub you: bool,
}

/// A relay admin invite one device of an account passes to another of its own devices
/// (PROTOCOL §9.7.1): `device` (signing key, hex) redeems `link` under its own admin key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminShare {
    pub device: String,
    pub link: String,
}

/// One account's mail on a relay.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsageRow {
    /// Mailbox tag, hex.
    pub mailbox: String,
    /// The account's root key, hex.
    pub root: String,
    pub mail: u64,
    pub bytes: u64,
    pub oldest_ms: Option<i64>,
    pub newest_ms: Option<i64>,
    pub registered_ms: i64,
    pub last_seen_ms: i64,
    pub expires_ms: i64,
    pub max_mail: u64,
    pub max_bytes: u64,
    pub secured: bool,
    pub passes: u64,
    pub visitor: bool,
    pub pq_pinned: bool,
    pub badge: bool,
    pub level: Option<u8>,
}

/// Who may connect, and how often the relay said no.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessCounts {
    pub mode: String,
    pub list_size: u64,
    pub connections: u64,
    pub endpoints: u64,
    pub allowed_total: u64,
    pub denied_total: u64,
    pub over_capacity_total: u64,
}

/// Relayed traffic since the relay started.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficCounts {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
    pub packets_dropped: u64,
    pub bytes_rate_limited: u64,
    pub conns_rate_limited: u64,
}

/// The relay's mailbox: totals, limits and counters since start.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MailboxCounts {
    pub mailboxes: u64,
    pub max_mailboxes: u64,
    pub mail: u64,
    pub bytes: u64,
    pub max_bytes: u64,
    pub visitors: u64,
    pub badged: u64,
    pub blocked_roots: u64,
    /// Accounts with a device online.
    pub online: u64,
    /// Devices online now, and the most at once in the last day and month (newer relays).
    pub online_devices: u64,
    pub peak_online_devices_day: u64,
    pub peak_online_devices_month: u64,
    pub put: u64,
    pub fetched: u64,
    /// Refusals by reason (`rate_limited`, `full`, `no_pass`, …).
    pub refused: std::collections::BTreeMap<String, u64>,
    pub lookups_rate_limited: u64,
}

/// A relay's stats now.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminStats {
    pub version: String,
    pub started_ms: i64,
    pub uptime_secs: u64,
    pub features: Vec<String>,
    pub tls: bool,
    pub quic: bool,
    pub cert_expires_ms: Option<i64>,
    pub access: AccessCounts,
    pub sessions: u64,
    pub max_sessions: u64,
    pub peak_connections: u64,
    pub traffic: TrafficCounts,
    pub mailbox: Option<MailboxCounts>,
    pub admin_requests: u64,
}

/// One history point (counters are per interval: a minute or an hour).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatsSample {
    pub at_ms: i64,
    pub connections: u64,
    pub endpoints: u64,
    pub sessions: u64,
    pub mailboxes: u64,
    pub mail: u64,
    pub mail_bytes: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub denied: u64,
    pub over_capacity: u64,
    pub put: u64,
    pub refused: u64,
    /// Devices and accounts online (an hour's highest in hour samples; 0 from older relays).
    pub online_devices: u64,
    pub online_accounts: u64,
}

/// One audit log entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditEntry {
    pub at_ms: i64,
    /// An admin's endpoint id, or `cli` for the relay's host.
    pub admin: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

/// A blocked endpoint or account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlockEntry {
    pub id: String,
    pub at_ms: i64,
    pub by: String,
}

/// What admins blocked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Blocks {
    pub endpoints: Vec<BlockEntry>,
    pub roots: Vec<BlockEntry>,
}

/// Maintenance actions (the wire names).
pub mod action {
    pub const CLEAR_MAILBOX: &str = "clear_mailbox";
    pub const DROP_MAILBOX: &str = "drop_mailbox";
    pub const BLOCK_ENDPOINT: &str = "block_endpoint";
    pub const UNBLOCK_ENDPOINT: &str = "unblock_endpoint";
    pub const BLOCK_ROOT: &str = "block_root";
    pub const UNBLOCK_ROOT: &str = "unblock_root";
    pub const RELOAD: &str = "reload";
    pub const PRUNE: &str = "prune";
    pub const INVITE: &str = "invite";
    pub const REVOKE: &str = "revoke";
    /// Every action a client may send.
    pub const ALL: &[&str] = &[
        CLEAR_MAILBOX,
        DROP_MAILBOX,
        BLOCK_ENDPOINT,
        UNBLOCK_ENDPOINT,
        BLOCK_ROOT,
        UNBLOCK_ROOT,
        RELOAD,
        PRUNE,
        INVITE,
        REVOKE,
    ];
}

/// Usage sort orders (the wire names).
pub const USAGE_SORTS: &[&str] = &["bytes", "mail", "oldest", "last_seen", "registered"];
/// History lengths (the wire names).
pub const HISTORIES: &[&str] = &["none", "day", "month"];

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn reads_admin_links() {
        let id = "ab".repeat(32);
        let code = "cd".repeat(32);
        let link =
            format!("veasna://relay-admin?relay=https%3A%2F%2Frelay.example.com%2Frelay&id={id}&code={code}");
        let l = parse_admin_link(&link).unwrap();
        assert_eq!(l.relay_url, "https://relay.example.com/relay");
        assert_eq!(l.relay_id, [0xab; 32]);
        assert_eq!(l.code, [0xcd; 32]);
        assert!(parse_admin_link(&link.replace("veasna://", "imcloud://")).is_ok());
        assert!(parse_admin_link(&link.replace("relay-admin", "contact")).is_err());
        assert!(
            parse_admin_link(&format!("veasna://relay-admin?relay=ftp%3A%2F%2Fx&id={id}&code={code}"))
                .is_err()
        );
        assert!(parse_admin_link("veasna://relay-admin?relay=https%3A%2F%2Fx&id=zz&code=yy").is_err());
    }

    #[test]
    fn stats_read_with_missing_and_extra_fields() {
        let s: AdminStats = serde_json::from_value(serde_json::json!({
            "version": "0.2.0", "uptime_secs": 5, "future_field": 1,
            "mailbox": {"mail": 2, "refused": {"rate_limited": 3}}
        }))
        .unwrap();
        assert_eq!(s.version, "0.2.0");
        assert_eq!(s.mailbox.as_ref().unwrap().refused["rate_limited"], 3);
        assert_eq!(s.access, AccessCounts::default());
    }
}
