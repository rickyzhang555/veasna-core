//! `@@name` certificates and their witnesses, peer witnessing, the member directory profile and
//! the evidence a holder hands back to the relays (PROTOCOL §2.7.3, §2.7.5).

use crate::{Core, Error, Event, Result};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use veasna_proto::body::{Body, RepNote};
use veasna_proto::envelope::Kind;
use veasna_proto::honour::{self, bits};
use veasna_proto::identity::{PublicKey, dm_conv_uid};
use veasna_proto::mailbox::RepRec;
use veasna_proto::rep::{self, DirProfile, NameCert, NameWitness};

/// Most witnesses kept for one certificate (there is no cap on the wire; this bounds storage).
const MAX_WITNESSES: usize = 64;
/// Most records waiting to go to a relay.
const MAX_PENDING: i64 = 500;

/// How this account appears in the member directory (§2.7.5).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirSettings {
    /// Others may find me by my display name, not only by `@@name`.
    pub by_display: bool,
    /// A public 128×128 thumbnail is in the directory.
    pub photo: bool,
}

/// A name certificate and the witnesses we hold for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameView {
    pub cert: NameCert,
    pub witnesses: Vec<NameWitness>,
}

impl NameView {
    /// Shown only with at least one witness besides the registrar (§2.7.3).
    pub fn shown(&self) -> bool {
        self.witnesses.iter().any(|w| w.witness != self.cert.registrar)
    }

    /// The `.veasna-cert` file.
    pub fn file(&self) -> String {
        let w: Vec<Vec<u8>> = self.witnesses.iter().map(|w| w.raw.clone()).collect();
        rep::armor_name_cert(&self.cert.raw, &w)
    }
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

impl Core {
    /// Keys that may issue a name certificate: the listed relays, and for owner-given names
    /// (kind 2) the issuer keys.
    fn registrars(&self, now_ms: i64) -> Result<Vec<PublicKey>> {
        let mut keys = self.stamp_signers(now_ms)?;
        keys.extend(honour::TRUSTED_ISSUERS);
        Ok(keys)
    }

    /// Keeps a person's name certificate and the valid witnesses of it. A newer certificate
    /// replaces an older one; witnesses of the same certificate add up. Returns true on a change.
    pub fn keep_name(
        &mut self,
        holder: &PublicKey,
        cert_hex: &str,
        witnesses_hex: &[String],
        now_ms: i64,
    ) -> Result<bool> {
        let registrars = self.registrars(now_ms)?;
        self.keep_name_from(holder, cert_hex, witnesses_hex, &registrars, now_ms)
    }

    pub(crate) fn keep_name_from(
        &mut self,
        holder: &PublicKey,
        cert_hex: &str,
        witnesses_hex: &[String],
        registrars: &[PublicKey],
        now_ms: i64,
    ) -> Result<bool> {
        let raw = hex::decode(cert_hex.trim()).map_err(|_| Error::Invalid("name cert is not hex"))?;
        let nc = NameCert::verify(&raw)?;
        if nc.holder != *holder {
            return Err(Error::Invalid("the name certificate is for someone else"));
        }
        if !registrars.contains(&nc.registrar) {
            return Err(Error::Invalid("the name certificate's registrar isn't listed"));
        }
        let old = self.name_view(holder)?;
        let mut witnesses: Vec<NameWitness> = match &old {
            Some(v) if v.cert.raw == raw => v.witnesses.clone(),
            Some(v) if v.cert.issued_at_ms > nc.issued_at_ms => return Ok(false),
            _ => Vec::new(),
        };
        let before = witnesses.len();
        for w in witnesses_hex.iter().take(MAX_WITNESSES * 2) {
            let Ok(b) = hex::decode(w.trim()) else { continue };
            let Ok(w) = NameWitness::verify(&b) else { continue };
            if w.is_for(&raw) && w.witness != *holder && !witnesses.iter().any(|x| x.witness == w.witness) {
                witnesses.push(w);
            }
        }
        witnesses.truncate(MAX_WITNESSES);
        let same = old.as_ref().is_some_and(|v| v.cert.raw == raw);
        if same && witnesses.len() == before {
            return Ok(false);
        }
        let list: Vec<String> = witnesses.iter().map(|w| hex::encode(&w.raw)).collect();
        self.store.db.execute(
            "INSERT INTO name_certs (holder, cert, witnesses, updated_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(holder) DO UPDATE SET cert = ?2, witnesses = ?3, updated_ms = ?4",
            params![&holder[..], raw, serde_json::to_string(&list).unwrap_or_default(), now_ms],
        )?;
        Ok(true)
    }

    /// A person's name certificate with its witnesses, if we hold one.
    pub fn name_view(&self, holder: &PublicKey) -> Result<Option<NameView>> {
        let row: Option<(Vec<u8>, String)> = self
            .store
            .db
            .query_row(
                "SELECT cert, witnesses FROM name_certs WHERE holder = ?1",
                params![&holder[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((raw, list)) = row else { return Ok(None) };
        let Ok(cert) = NameCert::verify(&raw) else { return Ok(None) };
        let list: Vec<String> = serde_json::from_str(&list).unwrap_or_default();
        let witnesses = list
            .iter()
            .filter_map(|h| hex::decode(h).ok())
            .filter_map(|b| NameWitness::verify(&b).ok())
            .filter(|w| w.is_for(&raw))
            .collect();
        Ok(Some(NameView { cert, witnesses }))
    }

    /// The `@@name` to show for a person: from their certificate when it has a witness besides
    /// the registrar, else from their stamp when the stamp counts witnesses.
    pub(crate) fn shown_name(
        &self,
        holder: &PublicKey,
        stamp_name: &str,
        stamp_witnesses: u32,
    ) -> Result<String> {
        if let Some(v) = self.name_view(holder)?
            && v.cert.name == stamp_name
        {
            return Ok(if v.shown() || stamp_witnesses > 0 { stamp_name.to_string() } else { String::new() });
        }
        Ok(if stamp_witnesses > 0 { stamp_name.to_string() } else { String::new() })
    }

    /// The rep note for a contact: our stamp, and our name certificate with its witnesses.
    pub(crate) fn rep_note(&self, now_ms: i64) -> Result<Option<RepNote>> {
        let me = self.root();
        let Some(stamp) = self.own_stamp_hex(now_ms)? else { return Ok(None) };
        let mut note = RepNote { stamp, ..RepNote::default() };
        if let Some(v) = self.name_view(&me)? {
            note.name = Some(hex::encode(&v.cert.raw));
            note.witnesses = Some(v.witnesses.iter().map(|w| hex::encode(&w.raw)).collect());
        }
        Ok(Some(note))
    }

    /// A `rep` note from a contact: their stamp, their name with witnesses, and maybe a witness
    /// of our own name by them (`confirm`).
    pub(crate) fn take_rep(&mut self, sender: &PublicKey, r: &RepNote, now_ms: i64) -> Result<Event> {
        let mut changed = self.keep_stamp(&r.stamp, Some(sender), now_ms).unwrap_or(false);
        if let Some(cert) = &r.name {
            let w = r.witnesses.clone().unwrap_or_default();
            changed |= self.keep_name(sender, cert, &w, now_ms).unwrap_or(false);
        }
        if let Some(c) = &r.confirm {
            let _ = self.take_confirm(sender, c, now_ms);
        }
        Ok(if changed { Event::BadgesChanged { root_hex: hex::encode(sender) } } else { Event::Ignored })
    }

    /// A witness of our own name by the contact who sent it: kept, and handed to a relay next
    /// time (`rep_submit`). The relay decides whether the witness counts.
    fn take_confirm(&mut self, sender: &PublicKey, hex_witness: &str, now_ms: i64) -> Result<bool> {
        let raw = hex::decode(hex_witness.trim()).map_err(|_| Error::Invalid("witness is not hex"))?;
        let w = NameWitness::verify(&raw)?;
        let me = self.root();
        let Some(v) = self.name_view(&me)? else { return Ok(false) };
        if w.witness != *sender || !w.is_for(&v.cert.raw) {
            return Err(Error::Invalid("the witness isn't the sender's, or not for our name"));
        }
        let mine = hex::encode(&v.cert.raw);
        let added = self.keep_name(&me, &mine, &[hex::encode(&raw)], now_ms)?;
        self.queue_rec(&raw, &[], now_ms)?;
        Ok(added)
    }

    /// May this account witness names (an issuer key, or a Verified member)?
    pub fn can_witness(&self) -> Result<bool> {
        let me = self.root();
        Ok(honour::TRUSTED_ISSUERS.contains(&me) || self.badges(&me)? & bits::VERIFIED != 0)
    }

    /// Witnesses the names of contacts we have both written to in our direct chat, once per
    /// contact and certificate (§2.7.3). Only for issuer keys and Verified members.
    pub fn witness_due(&mut self, now_ms: i64) -> Result<u32> {
        if !self.can_witness()? {
            return Ok(0);
        }
        let me = self.root();
        let mut sent = 0;
        for root in self.approved_roots()? {
            let Some(v) = self.name_view(&root)? else { continue };
            let cert_sha = sha(&v.cert.raw);
            let done: bool = self
                .store
                .db
                .query_row(
                    "SELECT 1 FROM witnessed WHERE holder = ?1 AND cert_sha = ?2",
                    params![&root[..], &cert_sha[..]],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if done || !self.both_wrote(&me, &root)? {
                continue;
            }
            let w = NameWitness::sign(&self.root, &v.cert.raw, now_ms.max(0) as u64);
            let note = RepNote {
                stamp: self.own_stamp_hex(now_ms)?.unwrap_or_default(),
                confirm: Some(hex::encode(&w.raw)),
                ..RepNote::default()
            };
            self.send(&root, Kind::Edit, &Body::note(|b| b.rep = Some(note)), false, now_ms)?;
            self.store.db.execute(
                "INSERT OR IGNORE INTO witnessed (holder, cert_sha, at_ms) VALUES (?1, ?2, ?3)",
                params![&root[..], &cert_sha[..], now_ms],
            )?;
            sent += 1;
        }
        Ok(sent)
    }

    fn both_wrote(&self, me: &PublicKey, them: &PublicKey) -> Result<bool> {
        let conv = dm_conv_uid(me, them);
        let (mine, theirs): (i64, i64) = self.store.db.query_row(
            "SELECT COALESCE(SUM(outgoing = 1), 0), COALESCE(SUM(outgoing = 0), 0)
             FROM messages WHERE conv = ?1 AND deleted = 0",
            params![&conv[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(mine > 0 && theirs > 0)
    }

    // -----------------------------------------------------------------------------------------
    // Records for the relays

    fn queue_rec(&self, rec: &[u8], extra: &[u8], now_ms: i64) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO rep_pending (rec, extra, added_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(rec) DO UPDATE SET extra = ?2",
            params![rec, extra, now_ms],
        )?;
        self.store.db.execute(
            "DELETE FROM rep_pending WHERE rec NOT IN
             (SELECT rec FROM rep_pending ORDER BY added_ms DESC LIMIT ?1)",
            params![MAX_PENDING],
        )?;
        Ok(())
    }

    /// Records waiting to go to a relay with `rep_submit` (witnesses of our name, our directory
    /// profile).
    pub fn rep_pending(&self) -> Result<Vec<RepRec>> {
        let mut st =
            self.store.db.prepare("SELECT rec, extra FROM rep_pending ORDER BY added_ms LIMIT 64")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        Ok(rows
            .filter_map(|r| r.ok())
            .map(|(rec, extra)| RepRec { rec: hex::encode(rec), extra: hex::encode(extra) })
            .collect())
    }

    /// The relay answered these records (taken, or refused for good).
    pub fn rep_submitted(&self, recs: &[RepRec]) -> Result<()> {
        for r in recs {
            if let Ok(b) = hex::decode(&r.rec) {
                self.store.db.execute("DELETE FROM rep_pending WHERE rec = ?1", params![b])?;
            }
        }
        Ok(())
    }

    /// Everything a holder sends back for `recalc` (§2.7.5): endorsements received, our badges,
    /// our name certificate and its witnesses, and our directory profile.
    pub fn evidence(&self) -> Result<Vec<RepRec>> {
        let me = self.root();
        let mut out = Vec::new();
        let mut st = self.store.db.prepare("SELECT raw FROM endorsements WHERE subject = ?1")?;
        for raw in st.query_map(params![&me[..]], |r| r.get::<_, Vec<u8>>(0))?.filter_map(|r| r.ok()) {
            out.push(RepRec { rec: hex::encode(raw), extra: String::new() });
        }
        for c in self.own_honour_hex()? {
            out.push(RepRec { rec: c, extra: String::new() });
        }
        if let Some(v) = self.name_view(&me)? {
            out.push(RepRec { rec: hex::encode(&v.cert.raw), extra: String::new() });
            out.extend(v.witnesses.iter().map(|w| RepRec { rec: hex::encode(&w.raw), extra: String::new() }));
        }
        if let Some(raw) = self.store.meta("dir_profile")? {
            let thumb = self.store.meta("dir_thumb")?.unwrap_or_default();
            out.push(RepRec { rec: hex::encode(raw), extra: hex::encode(thumb) });
        }
        out.truncate(500);
        Ok(out)
    }

    // -----------------------------------------------------------------------------------------
    // The member directory

    /// How we appear in the directory.
    pub fn dir_settings(&self) -> Result<DirSettings> {
        Ok(self.store.meta("dir_settings")?.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default())
    }

    /// Signs a new directory profile (display name, whether to be found by it, and a public
    /// thumbnail: WebP, 128×128, at most 16 KiB, made by the app) and queues it for the relays.
    /// `photo: None` keeps the current thumbnail; `Some(empty)` removes it.
    pub fn set_dir_profile(
        &mut self,
        by_display: bool,
        photo: Option<Vec<u8>>,
        now_ms: i64,
    ) -> Result<DirSettings> {
        let thumb = match photo {
            Some(b) => b,
            None => self.store.meta("dir_thumb")?.unwrap_or_default(),
        };
        if thumb.len() > rep::MAX_THUMB {
            return Err(Error::Invalid("the public photo is over 16 KiB"));
        }
        let thumb_sha = if thumb.is_empty() { [0u8; 32] } else { sha(&thumb) };
        let name: String = self.name.chars().take(64).collect();
        let mut display = name.clone();
        while display.len() > 64 {
            display.pop();
        }
        let p =
            DirProfile::sign(&self.root, u8::from(by_display), &display, thumb_sha, now_ms.max(0) as u64)?;
        self.store.set_meta("dir_profile", &p.raw)?;
        self.store.set_meta("dir_thumb", &thumb)?;
        let s = DirSettings { by_display, photo: !thumb.is_empty() };
        self.store.set_meta("dir_settings", &serde_json::to_vec(&s).unwrap_or_default())?;
        self.queue_rec(&p.raw, &thumb, now_ms)?;
        Ok(s)
    }

    /// The display name changed: sign the directory profile again if we have one.
    pub(crate) fn dir_name_changed(&mut self, now_ms: i64) -> Result<()> {
        if self.store.meta("dir_profile")?.is_some() {
            let s = self.dir_settings()?;
            self.set_dir_profile(s.by_display, None, now_ms)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    fn core(seed: u8) -> Core {
        Core::create(Store::open(":memory:", &[seed; 32]).expect("store"), "Sokha", 1_765_000_000_000)
            .expect("core")
    }

    #[test]
    fn directory_profile_is_signed_and_queued() {
        let mut c = core(1);
        let s = c.set_dir_profile(true, Some(vec![1, 2, 3]), 1_765_000_000_000).expect("set");
        assert!(s.by_display && s.photo);
        let raw = c.store.meta("dir_profile").expect("meta").expect("profile");
        let p = DirProfile::verify(&raw).expect("valid");
        assert_eq!((p.holder, p.flags, p.display.as_str()), (c.root(), 1, "Sokha"));
        assert_eq!(p.thumb_sha, sha(&[1, 2, 3]));
        let pending = c.rep_pending().expect("pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].extra, "010203");
        c.rep_submitted(&pending).expect("done");
        assert!(c.rep_pending().expect("pending").is_empty());
        assert!(c.set_dir_profile(false, Some(vec![0; rep::MAX_THUMB + 1]), 1).is_err());
        // Removing the photo.
        let s = c.set_dir_profile(false, Some(Vec::new()), 1_765_000_000_001).expect("set");
        assert!(!s.photo && !s.by_display);
    }

    #[test]
    fn a_name_shows_once_someone_besides_the_registrar_witnesses_it() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../test-vectors/vectors.json")).expect("vectors");
        let r = &v["reputation"];
        let cert = r["name_cert_sok77"].as_str().expect("cert").to_string();
        let mut relay = [0u8; 32];
        hex::decode_to_slice(r["relay_pub"].as_str().expect("relay"), &mut relay).expect("32");
        let alice = veasna_proto::identity::RootKey::from_seed(&[0x22; 32]).public();
        let mut c = core(3);
        // An unlisted registrar: refused.
        assert!(c.keep_name_from(&alice, &cert, &[], &[], 1).is_err());
        // Someone else's name certificate: refused.
        assert!(c.keep_name_from(&c.root(), &cert, &[], &[relay], 1).is_err());
        assert!(c.keep_name_from(&alice, &cert, &[], &[relay], 1).expect("keep"));
        let view = c.name_view(&alice).expect("view").expect("held");
        assert_eq!(view.cert.name, "sok77");
        assert!(!view.shown());
        // The same again changes nothing; bob's witness makes it shown.
        assert!(!c.keep_name_from(&alice, &cert, &[], &[relay], 2).expect("again"));
        let w = r["witness_bob"].as_str().expect("w").to_string();
        assert!(c.keep_name_from(&alice, &cert, std::slice::from_ref(&w), &[relay], 3).expect("w"));
        let view = c.name_view(&alice).expect("view").expect("held");
        assert!(view.shown());
        assert!(view.file().contains("BEGIN VEASNA NAME WITNESS"));
        assert!(!c.keep_name_from(&alice, &cert, &[w], &[relay], 4).expect("dup"));
    }

    #[test]
    fn nobody_witnesses_without_a_badge() {
        let mut c = core(2);
        assert!(!c.can_witness().expect("can"));
        assert_eq!(c.witness_due(1).expect("due"), 0);
    }
}
