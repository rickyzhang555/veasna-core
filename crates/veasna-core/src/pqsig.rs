//! ML-DSA-65 signatures next to Ed25519 (PROTOCOL §2.4.1): this device's attestation and those
//! of our other devices, the pins we keep for every account, `sender_pq_sig` checks, and
//! envelopes held until their device's attestation arrives.

use crate::{Core, Error, Result};
use rusqlite::{OptionalExtension, params};
use veasna_proto::body::Body;
use veasna_proto::envelope::{Envelope, Kind, Opened};
use veasna_proto::identity::{DeviceCert, PublicKey};
use veasna_proto::mldsa::{DeviceClaim, MlDsaKey, PqCert};

const META_SENT: &str = "pqsig_announced:";
/// Envelopes older than a device's pin may come unsigned (history re-sent to a new device was
/// sealed before the device signed). Allow this much clock difference.
const PIN_SKEW_MS: i64 = 10 * 60 * 1000;
/// Held envelopes are dropped after this long.
const HOLD_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// The most envelopes held at once.
const MAX_HELD: i64 = 2000;

impl Core {
    /// Pins our own root ML-DSA key, once. Our devices known by then work as before.
    pub(crate) fn pin_own_pq_root(&self) -> Result<()> {
        let key = MlDsaKey::root(&self.root);
        self.pin_root(&self.root(), key.public())?;
        Ok(())
    }

    /// Pins `root`'s ML-DSA key if it has none. False when another key is pinned.
    fn pin_root(&self, root: &PublicKey, mldsa: &[u8]) -> Result<bool> {
        let pinned: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT mldsa FROM pq_roots WHERE root = ?1", params![&root[..]], |r| r.get(0))
            .optional()?;
        match pinned {
            Some(k) => Ok(k == mldsa),
            None => {
                let upto: i64 =
                    self.store
                        .db
                        .query_row("SELECT coalesce(max(rowid), 0) FROM devices", [], |r| r.get(0))?;
                self.store.db.execute(
                    "INSERT INTO pq_roots (root, mldsa, devices_upto) VALUES (?1, ?2, ?3)",
                    params![&root[..], mldsa, upto],
                )?;
                Ok(true)
            }
        }
    }

    /// Keeps a verified attestation sent by `sender`'s account: the first root key pins, a v2
    /// record pins the device's key (first one wins), and the newer record replaces the older.
    /// Envelopes held for that device are let through. True when it was kept.
    pub(crate) fn take_pq_cert(
        &mut self,
        sender: &DeviceCert,
        hex_record: &str,
        now_ms: i64,
    ) -> Result<bool> {
        let raw = hex::decode(hex_record)
            .map_err(|_| Error::Protocol(veasna_proto::Error::Malformed("pq_cert")))?;
        let Ok(rec) = PqCert::verify(&raw, now_ms) else { return Ok(false) };
        if rec.cert.user_root_pub != sender.user_root_pub
            || !self.pin_root(&sender.user_root_pub, &rec.root_mldsa_pub)?
        {
            return Ok(false);
        }
        self.keep_pq_cert(&rec)?;
        self.release_held(&rec.cert.device_sign_pub, now_ms)?;
        Ok(true)
    }

    /// Opens again the envelopes held for a device that now has an attestation.
    fn release_held(&mut self, dev: &PublicKey, now_ms: i64) -> Result<()> {
        for json in self.take_held(dev)? {
            if let Ok(env) = Envelope::from_json(&json) {
                let _ = self.receive(&env, now_ms);
            }
        }
        Ok(())
    }

    fn keep_pq_cert(&self, rec: &PqCert) -> Result<()> {
        let dev = rec.cert.device_sign_pub;
        let root = rec.cert.user_root_pub;
        self.store.db.execute(
            "INSERT INTO pq_certs (device_sign, root, record, issued_at_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (device_sign) DO UPDATE SET record = ?3, issued_at_ms = ?4
             WHERE excluded.issued_at_ms > pq_certs.issued_at_ms",
            params![&dev[..], &root[..], rec.raw, rec.issued_at_ms],
        )?;
        if let Some(k) = &rec.device_mldsa_pub {
            self.store.db.execute(
                "INSERT OR IGNORE INTO pq_dev_keys (device_sign, root, mldsa, since_ms) VALUES (?1, ?2, ?3, ?4)",
                params![&dev[..], &root[..], k, rec.issued_at_ms],
            )?;
        }
        Ok(())
    }

    /// Keeps an own device's claim to its ML-DSA key, if it came from that very device. The
    /// first claim stays. Our attestation of that device turns into a v2 record.
    pub(crate) fn take_pq_claim(&mut self, sender: &DeviceCert, hex_claim: &str) -> Result<()> {
        if sender.user_root_pub != self.root() {
            return Ok(());
        }
        let raw = hex::decode(hex_claim)
            .map_err(|_| Error::Protocol(veasna_proto::Error::Malformed("pq_device_claim")))?;
        let Ok(c) = DeviceClaim::verify(&raw) else { return Ok(()) };
        if c.device_sign_pub != sender.device_sign_pub {
            return Ok(());
        }
        self.store.db.execute(
            "INSERT OR IGNORE INTO pq_claims (device_sign, claim) VALUES (?1, ?2)",
            params![&c.device_sign_pub[..], c.raw],
        )?;
        Ok(())
    }

    /// Checks an opened envelope against the pins (§2.4.1). `Ok(true)`: go on. `Ok(false)`: it
    /// was held until its device's attestation arrives. Refused (an error) when a pinned
    /// device's envelope lacks a valid `sender_pq_sig`.
    pub(crate) fn pq_gate(&mut self, env: &Envelope, opened: &Opened, now_ms: i64) -> Result<bool> {
        let dev = opened.sender_cert.device_sign_pub;
        if dev == self.dev.sign_public() {
            return Ok(true);
        }
        let pinned: Option<(Vec<u8>, i64)> = self
            .store
            .db
            .query_row(
                "SELECT mldsa, since_ms FROM pq_dev_keys WHERE device_sign = ?1",
                params![&dev[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((key, since)) = pinned {
            if opened.hlc_ms + PIN_SKEW_MS >= since {
                opened.verify_pq(&key)?;
            }
            return Ok(true);
        }
        let root = opened.sender_cert.user_root_pub;
        if root == self.root() {
            // Our own devices: our root signed their certificate and we hold the root seed, so
            // we vouch for them ourselves (a v1 attestation is sent by announce_pq_sig).
            return Ok(true);
        }
        let upto: Option<i64> = self
            .store
            .db
            .query_row("SELECT devices_upto FROM pq_roots WHERE root = ?1", params![&root[..]], |r| r.get(0))
            .optional()?;
        let Some(upto) = upto else { return Ok(true) };
        let row: Option<i64> = self
            .store
            .db
            .query_row("SELECT rowid FROM devices WHERE device_sign = ?1", params![&dev[..]], |r| r.get(0))
            .optional()?;
        if row.is_some_and(|r| r <= upto) || self.has_pq_cert(&dev)? {
            return Ok(true);
        }
        // A device first seen after the account's pin, without an attestation yet.
        let held: i64 = self.store.db.query_row("SELECT count(*) FROM pq_held", [], |r| r.get(0))?;
        if held < MAX_HELD {
            self.store.db.execute(
                "INSERT OR IGNORE INTO pq_held (env_id, device_sign, json, stored_ms) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &dev[..], env.to_json(), now_ms],
            )?;
        }
        Ok(false)
    }

    fn has_pq_cert(&self, dev: &PublicKey) -> Result<bool> {
        Ok(self
            .store
            .db
            .query_row("SELECT 1 FROM pq_certs WHERE device_sign = ?1", params![&dev[..]], |_| Ok(()))
            .optional()?
            .is_some())
    }

    fn take_held(&self, dev: &PublicKey) -> Result<Vec<String>> {
        let jsons: Vec<String> = {
            let mut st = self
                .store
                .db
                .prepare("SELECT json FROM pq_held WHERE device_sign = ?1 ORDER BY stored_ms")?;
            st.query_map(params![&dev[..]], |r| r.get(0))?.filter_map(|r| r.ok()).collect()
        };
        self.store.db.execute("DELETE FROM pq_held WHERE device_sign = ?1", params![&dev[..]])?;
        Ok(jsons)
    }

    /// Our attestation of `cert` (one of our devices): the record that device sent of itself if
    /// it is a v2 for this certificate, else one we make (v2 once its claim came, v1 until then).
    fn own_attestation(&self, cert: &DeviceCert, now_ms: i64) -> Result<PqCert> {
        let dev = cert.device_sign_pub;
        let stored: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT record FROM pq_certs WHERE device_sign = ?1", params![&dev[..]], |r| r.get(0))
            .optional()?;
        let claim: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT claim FROM pq_claims WHERE device_sign = ?1", params![&dev[..]], |r| r.get(0))
            .optional()?;
        let claim_key = claim.and_then(|c| DeviceClaim::verify(&c).ok()).map(|c| c.device_mldsa_pub);
        let mine =
            if dev == self.dev.sign_public() { Some(self.pq_sign.public().to_vec()) } else { claim_key };
        if let Some(r) = stored.and_then(|r| PqCert::verify(&r, now_ms).ok())
            && r.cert == *cert
            && (r.device_mldsa_pub.is_some() || mine.is_none())
            && (mine.is_none() || r.device_mldsa_pub == mine)
        {
            return Ok(r);
        }
        let r = PqCert::make(&self.root, cert, mine.as_deref(), now_ms)?;
        self.keep_pq_cert(&r)?;
        Ok(r)
    }

    /// Sends the attestations of our devices (each alone in a note) to our other devices and to
    /// every approved contact, again whenever their devices or ours change. Every envelope this
    /// device seals already carries `sender_pq_sig`. Returns true when something was sent.
    pub fn announce_pq_sig(&mut self, now_ms: i64) -> Result<bool> {
        let me = self.root();
        let mut own = self.devices_of(&me, now_ms)?;
        own.sort_by_key(|c| c.device_sign_pub);
        let records: Vec<PqCert> =
            own.iter().map(|c| self.own_attestation(c, now_ms)).collect::<Result<_>>()?;
        for r in &records {
            self.release_held(&r.cert.device_sign_pub, now_ms)?;
        }
        let stamp: String = records
            .iter()
            .map(|r| format!("{}:{}", hex::encode(&r.cert.device_sign_pub[..8]), r.issued_at_ms))
            .collect::<Vec<_>>()
            .join(",");
        let mut sent = false;
        let mut targets = self.approved_roots()?;
        targets.push(me);
        for root in targets {
            let theirs = if root == me { String::new() } else { self.device_set_fp(&root, now_ms)? };
            let fp = format!("{stamp}|{theirs}");
            let key = format!("{META_SENT}{}", hex::encode(root));
            if self.store.meta(&key)?.as_deref() == Some(fp.as_bytes()) {
                continue;
            }
            if root == me && own.len() < 2 {
                // Nobody to tell yet: wait for a second device.
                continue;
            }
            for r in &records {
                let body = Body::note(|b| b.pq_cert = Some(hex::encode(&r.raw)));
                if root == me {
                    self.send_own(&body, now_ms)?;
                } else {
                    self.send(&root, Kind::Edit, &body, false, now_ms)?;
                }
            }
            sent = true;
            self.store.set_meta(&key, fp.as_bytes())?;
        }
        self.store.db.execute("DELETE FROM pq_held WHERE stored_ms < ?1", params![now_ms - HOLD_MS])?;
        Ok(sent)
    }

    /// How many of a person's devices have a pinned ML-DSA key (they sign every envelope).
    pub fn pq_signing_devices(&self, root: &PublicKey, now_ms: i64) -> Result<u32> {
        let devs = self.devices_of(root, now_ms)?;
        let mut n = 0;
        for d in devs {
            let k: Option<i64> = self
                .store
                .db
                .query_row(
                    "SELECT 1 FROM pq_dev_keys WHERE device_sign = ?1",
                    params![&d.device_sign_pub[..]],
                    |r| r.get(0),
                )
                .optional()?;
            n += u32::from(k.is_some());
        }
        Ok(n)
    }

    /// This device's ML-DSA key, to sign what it seals.
    pub(crate) fn pq_signer(&self) -> &MlDsaKey {
        &self.pq_sign
    }

    /// Takes the ML-DSA records found in a note. True when the note was one.
    pub(crate) fn take_pq_records(&mut self, sender: &DeviceCert, body: &Body, now_ms: i64) -> Result<bool> {
        if let Some(rec) = &body.pq_cert {
            self.take_pq_cert(sender, rec, now_ms)?;
            return Ok(true);
        }
        if let Some(c) = &body.pq_device_claim {
            self.take_pq_claim(sender, c)?;
            return Ok(true);
        }
        Ok(false)
    }
}
