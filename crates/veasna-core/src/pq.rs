//! Post-quantum key wraps (PROTOCOL §2.4): this device's ML-KEM key record, the records of
//! contacts' and own devices, and which wraps go out hybrid.

use crate::{Core, Error, Result};
use rusqlite::{OptionalExtension, params};
use veasna_proto::body::Body;
use veasna_proto::envelope::Kind;
use veasna_proto::identity::{DeviceCert, PublicKey};
use veasna_proto::pq::{KeyRecord, ek_of};

const META_OWN: &str = "pq_own_record";
const META_SENT: &str = "pq_announced:";
const META_RESCANNED: &str = "pq_rescanned";
/// The most notes a one-time rescan opens.
const RESCAN_MAX: i64 = 5000;

/// How much of a person's devices take quantum-safe key wraps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PqStatus {
    /// Every device has a key record.
    Safe,
    /// Some do.
    Partial,
    /// None do yet.
    None,
}

impl PqStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PqStatus::Safe => "safe",
            PqStatus::Partial => "partial",
            PqStatus::None => "none",
        }
    }
}

impl Core {
    /// This device's key record, made once.
    pub(crate) fn own_pq_record(&mut self, now_ms: i64) -> Result<KeyRecord> {
        if let Some(raw) = self.store.meta(META_OWN)?
            && let Ok(r) = KeyRecord::parse(&raw)
            && r.matches(self.cert())
        {
            return Ok(r);
        }
        let r = KeyRecord::make(&self.dev, self.cert(), now_ms)?;
        self.store.set_meta(META_OWN, &r.raw)?;
        self.keep_pq_record(&r)?;
        Ok(r)
    }

    /// Saves a verified record that names `cert`'s device. The newer one wins; rows stay.
    fn keep_pq_record(&mut self, r: &KeyRecord) -> Result<bool> {
        let n = self.store.db.execute(
            "INSERT INTO pq_keys (device_sign, root, enc_pub, record, issued_at_ms) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (device_sign) DO UPDATE SET enc_pub = ?3, record = ?4, issued_at_ms = ?5
             WHERE excluded.issued_at_ms > pq_keys.issued_at_ms",
            params![&r.device_sign_pub[..], &r.user_root_pub[..], &r.device_enc_pub[..], r.raw, r.issued_at_ms],
        )?;
        Ok(n > 0)
    }

    /// A `pq_key` note: kept only when the record is the sending device's own.
    pub(crate) fn take_pq_key(&mut self, sender_cert: &DeviceCert, hex_record: &str) -> Result<()> {
        if self.is_blocked(&sender_cert.user_root_pub)? {
            return Ok(());
        }
        let raw =
            hex::decode(hex_record).map_err(|_| Error::Protocol(veasna_proto::Error::Malformed("pq_key")))?;
        let r = KeyRecord::parse(&raw)?;
        if !r.matches(sender_cert) {
            return Ok(());
        }
        self.keep_pq_record(&r)?;
        Ok(())
    }

    /// The ML-KEM key of each device among `certs` that has a record, by encryption key.
    pub(crate) fn pq_keys_for(&self, certs: &[DeviceCert]) -> Result<Vec<(PublicKey, Vec<u8>)>> {
        let mut out = Vec::new();
        for c in certs {
            let raw: Option<Vec<u8>> = self
                .store
                .db
                .query_row(
                    "SELECT record FROM pq_keys WHERE device_sign = ?1 AND enc_pub = ?2",
                    params![&c.device_sign_pub[..], &c.device_enc_pub[..]],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(r) = raw.and_then(|raw| KeyRecord::parse(&raw).ok()).filter(|r| r.matches(c)) {
                out.push((c.device_enc_pub, r.ek));
            }
        }
        Ok(out)
    }

    /// Hybrid keys for an envelope to `certs` (their devices and our other devices). The account
    /// sync key is held by every own device, so it gets a hybrid wrap only while all of our own
    /// devices can open one.
    pub(crate) fn pq_keys_with_sync(
        &self,
        certs: &[DeviceCert],
        own_others: &[DeviceCert],
        sync_too: bool,
    ) -> Result<Vec<(PublicKey, Vec<u8>)>> {
        let mut keys = self.pq_keys_for(certs)?;
        let own_pq = self.pq_keys_for(own_others)?;
        let all_own = own_pq.len() == own_others.len();
        keys.extend(own_pq);
        if sync_too && all_own {
            let sync = self.sync_keys();
            keys.push((sync.enc_public(), ek_of(&sync).to_vec()));
        }
        Ok(keys)
    }

    /// Sends this device's record to our other devices and to each approved contact, again
    /// whenever their devices or ours change. Returns true when something was sent.
    pub fn announce_pq(&mut self, now_ms: i64) -> Result<bool> {
        self.rescan_pq_records(now_ms)?;
        let me = self.root();
        let rec = self.own_pq_record(now_ms)?;
        let hex_rec = hex::encode(&rec.raw);
        let mine = self.device_set_fp(&me, now_ms)?;
        let mut sent = false;
        let mut targets = self.approved_roots()?;
        targets.push(me);
        for root in targets {
            let fp = if root == me {
                mine.clone()
            } else {
                format!("{mine}|{}", self.device_set_fp(&root, now_ms)?)
            };
            let fp = format!("{fp}|{}", rec.issued_at_ms);
            let key = format!("{META_SENT}{}", hex::encode(root));
            if self.store.meta(&key)?.as_deref() == Some(fp.as_bytes()) {
                continue;
            }
            let body = Body::note(|b| b.pq_key = Some(hex_rec.clone()));
            if root == me {
                // Nobody to tell yet: wait for a second device.
                if self.devices_of(&me, now_ms)?.len() > 1 {
                    self.send_own(&body, now_ms)?;
                    sent = true;
                }
            } else {
                self.send(&root, Kind::Edit, &body, false, now_ms)?;
                sent = true;
            }
            self.store.set_meta(&key, fp.as_bytes())?;
        }
        Ok(sent)
    }

    /// Once: finds key records in notes that arrived before this version understood them.
    /// Other apps send a record only when a device set changes, so existing contacts would
    /// otherwise never get hybrid wraps from us.
    fn rescan_pq_records(&mut self, now_ms: i64) -> Result<()> {
        if self.store.meta(META_RESCANNED)?.is_some() {
            return Ok(());
        }
        let jsons: Vec<String> = {
            let mut st = self.store.db.prepare(
                "SELECT json FROM envelopes WHERE json LIKE '%\"kind\":\"edit\"%' ORDER BY hlc_ms DESC LIMIT ?1",
            )?;
            st.query_map(params![RESCAN_MAX], |r| r.get(0))?.filter_map(|r| r.ok()).collect()
        };
        for json in jsons {
            let Ok(env) = veasna_proto::envelope::Envelope::from_json(&json) else { continue };
            let opened = match env.open(&self.dev, now_ms, &[]) {
                Ok(o) => o,
                Err(_) => match env.open(&self.sync_keys(), now_ms, &[]) {
                    Ok(o) => o,
                    Err(_) => continue,
                },
            };
            if opened.sender_cert.user_root_pub == self.root() && opened.sender_cert == *self.cert() {
                continue;
            }
            if let Some(rec) = Body::parse(&opened.body_json).pq_key {
                let _ = self.take_pq_key(&opened.sender_cert, &rec);
            }
        }
        self.store.set_meta(META_RESCANNED, b"1")?;
        Ok(())
    }

    pub(crate) fn device_set_fp(&self, root: &PublicKey, now_ms: i64) -> Result<String> {
        let mut ids: Vec<String> =
            self.devices_of(root, now_ms)?.iter().map(|c| hex::encode(&c.device_sign_pub[..8])).collect();
        ids.sort();
        Ok(ids.join(","))
    }

    /// How many of a person's valid devices take hybrid wraps, and the status that gives.
    pub fn pq_status(&self, root: &PublicKey, now_ms: i64) -> Result<(PqStatus, u32)> {
        let devs = self.devices_of(root, now_ms)?;
        let n = self.pq_keys_for(&devs)?.len();
        let st = if devs.is_empty() || n == 0 {
            PqStatus::None
        } else if n == devs.len() {
            PqStatus::Safe
        } else {
            PqStatus::Partial
        };
        Ok((st, n as u32))
    }

    /// The pinned record of a device, if any (for re-wrapping history to it).
    pub(crate) fn pq_ek_of_device(
        &self,
        device_sign: &PublicKey,
        enc_pub: &PublicKey,
    ) -> Result<Option<Vec<u8>>> {
        let raw: Option<Vec<u8>> = self
            .store
            .db
            .query_row(
                "SELECT record FROM pq_keys WHERE device_sign = ?1 AND enc_pub = ?2",
                params![&device_sign[..], &enc_pub[..]],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|r| KeyRecord::parse(&r).ok()).map(|r| r.ek))
    }
}

#[cfg(test)]
mod tests {
    use crate::{Core, Store};

    const T0: i64 = 1_767_225_600_000;

    fn carry(from: &mut Core, to: &mut Core, now: i64) {
        for o in from.due(now).expect("due") {
            let mut ids = Vec::new();
            for e in &o.envelopes {
                if o.device_sign_pub == to.cert().device_sign_pub {
                    let _ = to.receive(e, now);
                    ids.push(e.id.clone());
                }
            }
            from.delivered(&o.device_sign_pub, &ids).expect("delivered");
        }
    }

    #[test]
    fn records_from_before_an_upgrade_are_found_once() {
        let core =
            |n| Core::create(Store::open(":memory:", &[7; 32]).expect("store"), n, T0).expect("account");
        let (mut a, mut b) = (core("Alice"), core("Bob"));
        let link = b.card_link("", &[], T0).expect("link");
        a.add_contact(&link, "", T0).expect("add");
        carry(&mut a, &mut b, T0 + 1);
        b.accept_contact(&a.root(), T0 + 2).expect("accept");
        carry(&mut b, &mut a, T0 + 3);
        b.announce_pq(T0 + 4).expect("announce");
        carry(&mut b, &mut a, T0 + 5);
        // As if this version had not understood the note when it came: the record is gone, the
        // note is stored.
        a.store
            .db
            .execute("DELETE FROM pq_keys WHERE root = ?1", rusqlite::params![&b.root()[..]])
            .expect("forget");
        assert_eq!(a.pq_status(&b.root(), T0 + 6).expect("st").1, 0);
        a.announce_pq(T0 + 6).expect("rescan");
        assert_eq!(a.pq_status(&b.root(), T0 + 6).expect("st").1, 1, "found in the stored note");
        a.store
            .db
            .execute("DELETE FROM pq_keys WHERE root = ?1", rusqlite::params![&b.root()[..]])
            .expect("forget");
        a.announce_pq(T0 + 7).expect("again");
        assert_eq!(a.pq_status(&b.root(), T0 + 7).expect("st").1, 0, "only once");
    }
}
