//! The signed relay list in use (PROTOCOL §10), and what it gives this device: relays, the two
//! relays that keep its offline mail, and the relays that serve pairing slots.

use crate::{Core, Error, Result};
use veasna_proto::mailbox::{MAX_MAILBOXES, MailboxAddr};
use veasna_proto::relay_list::{Relay, RelayList, SignedRelayList};

/// The relay-list keys official builds trust. Only the project owner holds the private half
/// (PROTOCOL §10). A fork that builds in its own key no longer follows the official list.
pub const TRUSTED_RELAY_LIST_KEYS: &[&str] =
    &["34a71cc7f97d061f7dd5033e04701410da066e2f28043418c2e0dede3a283232"];

/// The newest signed relay list when this version was made, so a fresh build reaches relays with
/// no setup. It is checked like any other list, and a newer one replaces it. To update it, see
/// ADR 0007.
pub const BUILT_IN_LIST: &str = include_str!("../relays.json");

const META_PQ_KEY: &str = "relay_list_pq_key";

fn trusted() -> Vec<[u8; 32]> {
    TRUSTED_RELAY_LIST_KEYS.iter().filter_map(|k| hex::decode(k).ok()?.try_into().ok()).collect()
}

/// Checks a signed list fetched by a device with no account yet (§8).
pub fn verify_list(signed_json: &str, now_ms: i64) -> Option<RelayList> {
    let signed: SignedRelayList = serde_json::from_str(signed_json).ok()?;
    signed.verify_pq(None).ok()?;
    signed.verify(&trusted(), None, now_ms).ok()
}

impl Core {
    /// The signed list in use, as it was received (to pass on in `hello`).
    pub fn signed_relay_list(&self) -> Result<Option<String>> {
        Ok(self.store.meta("relay_list")?.and_then(|b| String::from_utf8(b).ok()))
    }

    /// The relay list in use, if this device has one.
    pub fn relay_list(&self, now_ms: i64) -> Result<Option<RelayList>> {
        let Some(json) = self.signed_relay_list()? else { return Ok(None) };
        let Ok(signed) = serde_json::from_str::<SignedRelayList>(&json) else { return Ok(None) };
        Ok(signed.verify(&trusted(), None, now_ms).ok())
    }

    /// Takes a signed list fetched from a relay or passed on by a peer. Returns true when it
    /// replaced the one in use: newer, signed by a trusted key, not expired (§10).
    pub fn offer_relay_list(&mut self, signed_json: &str, now_ms: i64) -> Result<bool> {
        let signed: SignedRelayList =
            serde_json::from_str(signed_json).map_err(|_| Error::Invalid("relay list"))?;
        let current = self.relay_list(now_ms)?.map(|l| l.seq);
        if signed.verify(&trusted(), current, now_ms).is_err() {
            return Ok(false);
        }
        // Once a list came with the operator's ML-DSA key, every later list must carry it.
        let pinned = self.store.meta(META_PQ_KEY)?;
        let Ok(pq) = signed.verify_pq(pinned.as_deref()) else { return Ok(false) };
        if let (Some(k), None) = (pq, pinned) {
            self.store.set_meta(META_PQ_KEY, &k)?;
        }
        let compact = serde_json::to_string(&signed).map_err(|_| Error::Invalid("relay list"))?;
        self.store.set_meta("relay_list", compact.as_bytes())?;
        Ok(true)
    }
}

/// The relay URL to give iroh. A list may name the relay by its iroh path (`…/relay`), which
/// iroh adds by itself, so that path is taken off.
pub fn base_url(url: &str) -> String {
    let t = url.trim_end_matches('/');
    match t.strip_suffix("/relay") {
        Some(base) if base.contains("://") && base.len() > base.find("://").unwrap_or(0) + 3 => {
            format!("{base}/")
        }
        _ => url.to_string(),
    }
}

/// The relays of a list, for the endpoint.
pub fn relay_urls(list: &RelayList) -> Vec<String> {
    list.relays.iter().map(|r| base_url(&r.url)).collect()
}

/// The first relays of the list that keep offline mail, so every device of an account picks the
/// same ones (§9.2).
pub fn list_mailboxes(list: &RelayList) -> Vec<MailboxAddr> {
    list.relays
        .iter()
        .filter(|r| r.has("relay_mailbox"))
        .filter_map(|r| {
            let id = r.endpoint.as_ref()?;
            (id.len() == 64).then(|| MailboxAddr {
                relay_url: base_url(&r.url),
                endpoint_id_hex: id.to_ascii_lowercase(),
            })
        })
        .take(MAX_MAILBOXES)
        .collect()
}

/// The relay that serves a pairing slot (§3.2).
pub fn slot_relay(list: &RelayList, slot: u16) -> Option<&Relay> {
    list.relays
        .iter()
        .find(|r| r.has("rendezvous") && r.endpoint.is_some() && r.slots().is_some_and(|s| s.contains(&slot)))
}

/// The relay to open a pairing slot on: the first in the list that serves them.
pub fn pairing_relay(list: &RelayList) -> Option<&Relay> {
    list.relays.iter().find(|r| r.has("rendezvous") && r.endpoint.is_some() && r.slots().is_some())
}

/// Where to fetch the list again: `https://<relay host>/relays.json` for each relay in it.
pub fn list_urls(list: &RelayList) -> Vec<String> {
    list.relays
        .iter()
        .filter_map(|r| {
            let u: iroh::RelayUrl = r.url.parse().ok()?;
            let host = u.host_str()?;
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            Some(format!("{}://{host}{port}/relays.json", u.scheme()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use veasna_proto::relay_list::SignedRelayList;

    fn list(seq: u64) -> RelayList {
        serde_json::from_value(serde_json::json!({
            "seq": seq, "issued_at_ms": 0, "expires_at_ms": 0,
            "relays": [
                {"url": "https://a.example.org/relay", "name": "a", "features": ["relay_mailbox", "rendezvous"], "endpoint": "AA".repeat(32), "rdv_slots": "0-449"},
                {"url": "https://b.example.org/relay", "name": "b", "features": ["relay_mailbox", "rendezvous"], "endpoint": "bb".repeat(32), "rdv_slots": "450-899"},
                {"url": "https://c.example.org/relay", "name": "c", "features": ["relay_mailbox"], "endpoint": "cc".repeat(32)}
            ]
        }))
        .expect("list")
    }

    #[test]
    fn the_list_picks_mailboxes_and_pairing_relays() {
        let l = list(1);
        let m = list_mailboxes(&l);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].endpoint_id_hex, "aa".repeat(32));
        assert_eq!(slot_relay(&l, 482).map(|r| r.name.as_str()), Some("b"));
        assert!(slot_relay(&l, 995).is_none());
        assert_eq!(pairing_relay(&l).map(|r| r.name.as_str()), Some("a"));
        assert_eq!(list_urls(&l)[0], "https://a.example.org/relays.json");
        assert_eq!(m[0].relay_url, "https://a.example.org/");
        assert_eq!(base_url("https://a.example.org/relay/"), "https://a.example.org/");
        assert_eq!(base_url("https://a.example.org/"), "https://a.example.org/");
        assert_eq!(base_url("https://relay/"), "https://relay/");
    }

    #[test]
    fn the_built_in_list_works_for_a_new_account() {
        // Any time after it was signed will do: it must not expire.
        let now = verify_list(BUILT_IN_LIST, i64::MAX / 2).expect("signed by a trusted key").issued_at_ms;
        let mut core =
            Core::create(crate::Store::open(":memory:", &[1; 32]).expect("s"), "A", now).expect("c");
        assert!(core.offer_relay_list(BUILT_IN_LIST, now).expect("offer"));
        assert!(!core.offer_relay_list(BUILT_IN_LIST, now).expect("again"), "the same list is not news");
        let l = core.relay_list(now).expect("l").expect("in use");
        assert!(!relay_urls(&l).is_empty());
        assert_eq!(list_mailboxes(&l).len(), MAX_MAILBOXES);
        assert!(pairing_relay(&l).is_some());
    }

    #[test]
    fn only_a_list_signed_by_a_trusted_key_is_taken() {
        let mut core =
            Core::create(crate::Store::open(":memory:", &[1; 32]).expect("s"), "A", 1000).expect("c");
        let forged = SignedRelayList::sign(&[9; 32], serde_json::to_string(&list(5)).expect("json"));
        assert!(!core.offer_relay_list(&serde_json::to_string(&forged).expect("json"), 1000).expect("offer"));
        assert!(core.relay_list(1000).expect("l").is_none());
        assert!(core.offer_relay_list("not json", 1000).is_err());
    }
}
