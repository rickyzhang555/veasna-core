//! The loopback test account, "Jassica" (docs/features/loopback-test.md): a public account that
//! accepts every request and answers every message, so a new user sees a round trip at once.
//! Nothing here changes the protocol: it is an ordinary contact request.

use crate::{ContactState, Core, Error, Result};
use veasna_proto::card::{Card, DeviceHint};
use veasna_proto::identity::DeviceCert;
use veasna_proto::relay_list::RelayList;

/// Jassica's root key. Fingerprint `E9B4-1379-5C07-01B0-F648-C3F0`.
pub const ROOT_HEX: &str = "e141914bf86f31285f05f3887f7463c90297e9ac85f005c8cedd056bacbc703c";
/// Her device certificates, from the card the project owner published for this (no addresses).
pub const CERTS_HEX: &[&str] = &[
    "696d636c6f75642d64636572742d7631e141914bf86f31285f05f3887f7463c90297e9ac85f005c8cedd056bacbc703ca66b8ca0f431e12eece33a1520f851267309d6b3c2b4fda05b726f03e96c3cfafe0c9c0ebb22842e089dab74d44b94f2bb835a240621d14e3c6ca5be5df6c24a0000000000000001000001a25a89495c000001a9b23a755c38fbcb1b0e6efa75c367ee1d46bdaa00d515623879eb3a285e238a3d5fb18bef5709a5124d7c03e951e50bfa7745e5d205e6c1ef7309a5fa2966a787dfd6ec09",
    "696d636c6f75642d64636572742d7631e141914bf86f31285f05f3887f7463c90297e9ac85f005c8cedd056bacbc703c3c8e6122b54bd9f4bdb8ab30ea7458033a923d32e2d87876799bf79c586ae1bd6291d3a44ce800621fbbfe75dbb99dfaa76d9d81229e585ca940f694939634630000000000000001000001a25a3bca21000001a9b1ecf621ca55814981e94a24c44206b7794940bdf91c4ac45a3e29abd414ab174b39dcc39f46e163d285b840735857c69a186848aef5d61da6e82524dfa0b739e9c68d09",
];
/// Her devices' home relay, by its name in the signed relay list (§10).
pub const HOME_RELAY: &str = "n1";
/// The note of the request.
pub const NOTE: &str = "Loopback test";
pub const NAME: &str = "Jassica";

/// Where this account stands with Jassica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Not a contact yet: offer "Add Loopback Test".
    Add,
    /// The request waits for her accept.
    Pending,
    Contact,
    Blocked,
    /// This account is Jassica.
    Own,
}

pub fn root() -> [u8; 32] {
    let mut r = [0u8; 32];
    // A constant: always 64 hex characters.
    let _ = hex::decode_to_slice(ROOT_HEX, &mut r);
    r
}

impl Core {
    pub fn loopback_state(&self) -> Result<State> {
        let root = root();
        if self.root() == root {
            return Ok(State::Own);
        }
        Ok(match self.contact_state(&root)? {
            None | Some(ContactState::RequestedIn) => State::Add,
            Some(ContactState::RequestedOut) => State::Pending,
            Some(ContactState::Approved) => State::Contact,
            Some(ContactState::Blocked) => State::Blocked,
        })
    }

    /// Asks Jassica to chat, with her built-in certificates and a relay-only hint.
    pub fn add_loopback(&mut self, list: Option<&RelayList>, now_ms: i64) -> Result<[u8; 32]> {
        let relay = list
            .and_then(|l| l.relays.iter().find(|r| r.name == HOME_RELAY))
            .map(|r| crate::relays::base_url(&r.url))
            .unwrap_or_default();
        let certs: Vec<DeviceCert> = CERTS_HEX
            .iter()
            .filter_map(|h| DeviceCert::verify_hex(h, now_ms, &[]).ok())
            .filter(|c| c.user_root_pub == root())
            .collect();
        if certs.is_empty() {
            return Err(Error::Invalid("the built-in test contact has expired: update the app"));
        }
        let hints = certs
            .iter()
            .map(|c| DeviceHint {
                device_sign_pub: c.device_sign_pub,
                relay: relay.clone(),
                addrs: Vec::new(),
                relays: Vec::new(),
            })
            .collect();
        let card =
            Card { version: 2, root_pub: root(), issued_at_ms: now_ms, name: NAME.into(), certs, hints };
        self.add_card(card, NOTE, now_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_account_is_jassica_and_valid_for_a_month_more() {
        assert_eq!(veasna_proto::identity::identity_fingerprint(&root()), "E9B4-1379-5C07-01B0-F648-C3F0");
        let in_30_days = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
            + 30 * 86_400_000;
        for h in CERTS_HEX {
            let c = DeviceCert::verify_hex(h, in_30_days, &[]).expect("cert valid 30 days from now");
            assert_eq!(c.user_root_pub, root());
        }
    }

    #[test]
    fn adding_jassica_sends_a_loopback_request() {
        let mut me =
            Core::create(crate::Store::open(":memory:", &[1; 32]).expect("s"), "Me", 1_800_000_000_000)
                .expect("c");
        assert_eq!(me.loopback_state().expect("s"), State::Add);
        me.add_loopback(None, 1_800_000_000_000).expect("add");
        assert_eq!(me.loopback_state().expect("s"), State::Pending);
        let c = me.contacts().expect("c").remove(0);
        assert_eq!((c.name.as_str(), c.root_hex.as_str()), (NAME, ROOT_HEX));
        assert_eq!(me.due(1_800_000_000_001).expect("due").len(), 2, "one request for each of her devices");
    }
}
