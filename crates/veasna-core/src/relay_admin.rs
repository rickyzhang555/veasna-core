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
        Ok(self
            .store
            .db
            .execute("DELETE FROM relay_admin WHERE relay_url = ?1", params![relay_url.trim()])?
            > 0)
    }
}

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
