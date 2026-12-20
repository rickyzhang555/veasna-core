//! What the app shows about people: read marks (PROTOCOL §4.5 `read_up_to_ms`), profiles with a
//! picture (§4.6), honour badges (§2.6) and score stamps (§2.7).

use crate::{Core, Error, Event, Result, key32};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use veasna_proto::blob;
use veasna_proto::body::{BlobRef, Body, Profile};
use veasna_proto::envelope::Kind;
use veasna_proto::honour::{self, HonourCert};
use veasna_proto::identity::{self, PublicKey, dm_conv_uid};
use veasna_proto::rep::{self, ScoreStamp};
use zeroize::Zeroizing;

/// Largest profile picture blob (§4.6).
pub const MAX_AVATAR_BLOB: u64 = 512 * 1024;
/// Picture types a profile may carry (§4.6).
pub const AVATAR_TYPES: [&str; 3] = ["image/jpeg", "image/png", "image/webp"];
/// Badge certificates kept for one person (§2.6, as the relays keep them).
pub const MAX_HONOUR_PER_PERSON: i64 = 32;
/// How far ahead a profile's date may be (§4.6, §12).
const CLOCK_SKEW_MS: i64 = 10 * 60 * 1000;

/// A change to the profile picture.
#[derive(Clone, Debug)]
pub enum AvatarChange {
    Keep,
    Remove,
    /// A picture the app already re-encoded without metadata (§4.6), and its type.
    Set {
        bytes: Vec<u8>,
        mime_type: String,
    },
}

/// A person's reputation, from a valid score stamp of a listed relay (§2.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reputation {
    pub score: u32,
    pub level: u8,
    pub level_name: String,
    /// The `@@username` without `@@`, empty when none is shown yet.
    pub username: String,
    pub witnesses: u32,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Everything the profile view shows about one person (a contact, or yourself).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Person {
    pub root_hex: String,
    pub name: String,
    pub own: bool,
    pub fingerprint: String,
    /// Empty for yourself.
    pub safety_number: String,
    /// Known badge bits of the deciding certificate (§2.6); 0 means none.
    pub badges: u32,
    /// SHA-256 of the picture's blob, if they have one. Changes whenever the picture does.
    pub avatar: Option<String>,
    /// The picture is on this device, so [`Core::avatar`] can open it.
    pub avatar_ready: bool,
    pub reputation: Option<Reputation>,
    /// When their profile last changed (0: never sent one).
    pub profile_updated_ms: i64,
    /// Quantum-safe key wraps to their devices (§2.4): "safe" (every device), "partial", "none";
    /// empty for yourself.
    pub pq_status: String,
    /// How many of their devices published a key record.
    pub pq_devices: u32,
    /// How many of their devices sign every message with ML-DSA too (§2.4.1).
    pub pq_signing: u32,
}

fn avatar_ok(a: &BlobRef) -> bool {
    AVATAR_TYPES.contains(&a.mime_type.as_str())
        && blob::blob_len(a.size) <= MAX_AVATAR_BLOB
        && a.sha256_hex.len() == 64
        && a.sha256_hex.bytes().all(|c| c.is_ascii_hexdigit())
        && a.file_key_hex.len() == 64
}

impl Core {
    // -----------------------------------------------------------------------------------------
    // Read marks (§4.5)

    /// Marks a chat read up to its newest incoming message and tells the contact (and our other
    /// devices) with a `read_up_to_ms` note. Call it only while the chat is on screen and the
    /// window is visible. Returns false when there was nothing new to mark.
    pub fn mark_read(&mut self, with: &PublicKey, now_ms: i64) -> Result<bool> {
        if self.knows_group(with)? {
            return self.mark_group_read(with);
        }
        self.require_approved(with)?;
        let conv = dm_conv_uid(&self.root(), with);
        let newest: Option<i64> = self.store.db.query_row(
            "SELECT max(hlc_ms) FROM messages WHERE conv = ?1 AND outgoing = 0",
            params![&conv[..]],
            |r| r.get(0),
        )?;
        let Some(newest) = newest else { return Ok(false) };
        let n = self.store.db.execute(
            "UPDATE contacts SET my_read_ms = ?2 WHERE root = ?1 AND my_read_ms < ?2",
            params![&with[..], newest],
        )?;
        if n == 0 {
            return Ok(false);
        }
        self.send(with, Kind::Edit, &Body::note(|b| b.read_up_to_ms = Some(newest)), false, now_ms)?;
        Ok(true)
    }

    /// A `read_up_to_ms` note: the contact read our messages, or (from our own device) we read
    /// theirs elsewhere.
    pub(crate) fn take_read(&mut self, sender: &PublicKey, peer: &PublicKey, up_to: i64) -> Result<Event> {
        let contact_hex = hex::encode(peer);
        if *sender == self.root() {
            self.store.db.execute(
                "UPDATE contacts SET my_read_ms = max(my_read_ms, ?2) WHERE root = ?1",
                params![&peer[..], up_to],
            )?;
            return Ok(Event::MessagesRead { contact_hex, by_me: true });
        }
        let conv = dm_conv_uid(&self.root(), peer);
        let tx = self.store.db.unchecked_transaction()?;
        tx.execute(
            "UPDATE contacts SET their_read_ms = max(their_read_ms, ?2) WHERE root = ?1",
            params![&peer[..], up_to],
        )?;
        tx.execute(
            // Read implies delivered, except a file message: its tick waits for the file (§4.5).
            "UPDATE messages SET read = 1,
                 delivered = CASE WHEN json_extract(body, '$.blob') IS NULL THEN 1 ELSE delivered END
             WHERE conv = ?1 AND outgoing = 1 AND read = 0 AND hlc_ms <= ?2",
            params![&conv[..], up_to],
        )?;
        tx.commit()?;
        Ok(Event::MessagesRead { contact_hex, by_me: false })
    }

    /// Incoming messages after our read mark.
    pub(crate) fn unread_count(&self, root: &PublicKey) -> Result<u32> {
        let conv = dm_conv_uid(&self.root(), root);
        Ok(self.store.db.query_row(
            "SELECT count(*) FROM messages WHERE conv = ?1 AND outgoing = 0 AND deleted = 0
             AND hlc_ms > (SELECT my_read_ms FROM contacts WHERE root = ?2)",
            params![&conv[..], &root[..]],
            |r| r.get(0),
        )?)
    }

    // -----------------------------------------------------------------------------------------
    // Profiles (§4.6)

    fn profile_of(&self, root: &PublicKey) -> Result<Option<Profile>> {
        Ok(self
            .store
            .db
            .query_row(
                "SELECT display_name, avatar, updated_ms FROM profiles WHERE root = ?1",
                params![&root[..]],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?)),
            )
            .optional()?
            .map(|(display_name, avatar, updated_ms)| Profile {
                display_name,
                avatar: avatar.and_then(|a| serde_json::from_str(&a).ok()),
                updated_ms,
            }))
    }

    fn put_profile(&self, root: &PublicKey, p: &Profile) -> Result<()> {
        let avatar = p.avatar.as_ref().and_then(|a| serde_json::to_string(a).ok());
        self.store.db.execute(
            "INSERT INTO profiles (root, display_name, avatar, updated_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(root) DO UPDATE SET display_name = ?2, avatar = ?3, updated_ms = ?4",
            params![&root[..], p.display_name, avatar, p.updated_ms],
        )?;
        Ok(())
    }

    /// Our own profile as it is sent. Before the first change it is just the account's name.
    pub fn own_profile(&self) -> Result<Profile> {
        Ok(self.profile_of(&self.root())?.unwrap_or_else(|| Profile {
            display_name: self.name.clone(),
            avatar: None,
            updated_ms: 0,
        }))
    }

    /// Changes our name and picture, and sends the new profile to every approved contact and our
    /// other devices (§4.6).
    pub fn set_profile(&mut self, name: &str, avatar: AvatarChange, now_ms: i64) -> Result<Profile> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::Invalid("the name is empty"));
        }
        if name.len() > veasna_proto::card::MAX_NAME {
            return Err(Error::Invalid("name is longer than 64 bytes"));
        }
        let old = self.own_profile()?;
        let avatar = match avatar {
            AvatarChange::Keep => old.avatar,
            AvatarChange::Remove => None,
            AvatarChange::Set { bytes, mime_type } => {
                if !AVATAR_TYPES.contains(&mime_type.as_str()) {
                    return Err(Error::Invalid("a profile picture must be JPEG, PNG or WebP"));
                }
                if blob::blob_len(bytes.len() as u64) > MAX_AVATAR_BLOB {
                    return Err(Error::Invalid("the picture is bigger than 512 KB"));
                }
                let key = blob::new_file_key();
                let data = blob::encrypt(&bytes, &key)?;
                let sha = hex::encode(blob::address(&data));
                self.put_blob(&sha, &data, now_ms)?;
                let ext = match mime_type.as_str() {
                    "image/png" => "png",
                    "image/webp" => "webp",
                    _ => "jpg",
                };
                Some(BlobRef {
                    parts: None,
                    sha256_hex: sha,
                    size: bytes.len() as u64,
                    mime_type,
                    file_name: format!("avatar.{ext}"),
                    file_key_hex: hex::encode(&key[..]),
                    ..Default::default()
                })
            }
        };
        let p = Profile { display_name: name.into(), avatar, updated_ms: now_ms.max(old.updated_ms + 1) };
        self.put_profile(&self.root(), &p)?;
        self.store.set_meta("name", name.as_bytes())?;
        let renamed = self.name != name;
        self.name = name.into();
        for root in self.approved_roots()? {
            self.send_profile(&root, now_ms)?;
        }
        if renamed {
            self.dir_name_changed(now_ms)?;
        }
        Ok(p)
    }

    fn send_profile(&mut self, to: &PublicKey, now_ms: i64) -> Result<()> {
        let p = self.own_profile()?;
        let sha = p.avatar.as_ref().map(|a| a.sha256_hex.clone());
        let env = self.send(to, Kind::Edit, &Body::note(|b| b.profile = Some(p)), false, now_ms)?;
        if let Some(sha) = sha {
            // So a contact that asks for the picture after this note gets it (§6.2 `need`).
            self.store.db.execute(
                "INSERT OR IGNORE INTO avatar_envs (env_id, sha256) VALUES (?1, ?2)",
                params![env.id, sha],
            )?;
        }
        Ok(())
    }

    /// A `profile` note from an approved contact, or from our own device.
    pub(crate) fn take_profile(
        &mut self,
        sender: &PublicKey,
        env_id: &str,
        p: &Profile,
        now_ms: i64,
    ) -> Result<Event> {
        if p.updated_ms > now_ms + CLOCK_SKEW_MS
            || p.display_name.chars().count() > 64
            || p.avatar.as_ref().is_some_and(|a| !avatar_ok(a))
        {
            return Err(Error::Invalid("profile"));
        }
        if self.profile_of(sender)?.is_some_and(|old| old.updated_ms >= p.updated_ms) {
            return Ok(Event::Ignored);
        }
        let mut p = p.clone();
        p.display_name = p.display_name.chars().filter(|c| !c.is_control()).collect::<String>().trim().into();
        if let Some(a) = p.avatar.as_mut() {
            a.sha256_hex.make_ascii_lowercase();
            self.store.db.execute(
                "INSERT OR IGNORE INTO avatar_envs (env_id, sha256) VALUES (?1, ?2)",
                params![env_id, a.sha256_hex],
            )?;
        }
        self.put_profile(sender, &p)?;
        if !p.display_name.is_empty() {
            if *sender == self.root() {
                self.store.set_meta("name", p.display_name.as_bytes())?;
                self.name = p.display_name.clone();
            } else {
                self.store.db.execute(
                    "UPDATE contacts SET name = ?2 WHERE root = ?1",
                    params![&sender[..], p.display_name],
                )?;
            }
        }
        Ok(Event::ProfileChanged { root_hex: hex::encode(sender) })
    }

    /// The people whose current picture is this blob.
    pub(crate) fn avatar_owners(&self, sha: &str) -> Result<Vec<PublicKey>> {
        let mut st = self.store.db.prepare("SELECT root, avatar FROM profiles WHERE avatar IS NOT NULL")?;
        let rows: Vec<(Vec<u8>, String)> =
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.filter_map(|r| r.ok()).collect();
        Ok(rows
            .into_iter()
            .filter(|(_, a)| {
                serde_json::from_str::<BlobRef>(a).is_ok_and(|b| b.sha256_hex.eq_ignore_ascii_case(sha))
            })
            .filter_map(|(r, _)| key32(&r).ok())
            .collect())
    }

    /// The picture blob a profile note points at, for `need` (§6.2).
    pub(crate) fn avatar_of_env(&self, env_id: &str) -> Result<Option<String>> {
        Ok(self
            .store
            .db
            .query_row("SELECT sha256 FROM avatar_envs WHERE env_id = ?1", params![env_id], |r| r.get(0))
            .optional()?)
    }

    /// A person's picture (`root` = ours or a contact's), decrypted, with its type. None when they
    /// have none or it has not arrived yet.
    pub fn avatar(&self, root: &PublicKey) -> Result<Option<(String, Zeroizing<Vec<u8>>)>> {
        let Some(a) = self.profile_of(root)?.and_then(|p| p.avatar) else { return Ok(None) };
        let Some(data) = self.blob(&a.sha256_hex)? else { return Ok(None) };
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&a.file_key_hex, &mut key[..]).map_err(|_| Error::Invalid("bad file key"))?;
        Ok(Some((a.mime_type, blob::decrypt(&data, &key)?)))
    }

    // -----------------------------------------------------------------------------------------
    // Honour badges (§2.6)

    /// Keeps every valid certificate from a trusted issuer, whoever sent it. Returns the people
    /// whose badges changed.
    pub fn keep_honour(&mut self, certs_hex: &[String]) -> Result<Vec<PublicKey>> {
        self.keep_honour_from(certs_hex, &honour::TRUSTED_ISSUERS)
    }

    pub(crate) fn keep_honour_from(
        &mut self,
        certs_hex: &[String],
        trusted: &[PublicKey],
    ) -> Result<Vec<PublicKey>> {
        let mut changed = Vec::new();
        for h in certs_hex.iter().take(64) {
            let Ok(raw) = hex::decode(h.trim()) else { continue };
            let Ok(c) = HonourCert::verify(&raw, trusted) else { continue };
            let held: i64 = self.store.db.query_row(
                "SELECT count(*) FROM honour WHERE subject = ?1",
                params![&c.subject[..]],
                |r| r.get(0),
            )?;
            if held >= MAX_HONOUR_PER_PERSON {
                continue;
            }
            let before = self.badges_with(&c.subject, trusted)?;
            let n = self.store.db.execute(
                "INSERT OR IGNORE INTO honour (raw, subject, issued_ms) VALUES (?1, ?2, ?3)",
                params![raw, &c.subject[..], c.issued_at_ms as i64],
            )?;
            if n > 0 && self.badges_with(&c.subject, trusted)? != before && !changed.contains(&c.subject) {
                changed.push(c.subject);
            }
        }
        Ok(changed)
    }

    fn honour_certs(&self, subject: &PublicKey, trusted: &[PublicKey]) -> Result<Vec<HonourCert>> {
        let mut st = self.store.db.prepare("SELECT raw FROM honour WHERE subject = ?1 ORDER BY issued_ms")?;
        let rows = st.query_map(params![&subject[..]], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|raw| HonourCert::verify(&raw, trusted).ok()).collect())
    }

    fn badges_with(&self, subject: &PublicKey, trusted: &[PublicKey]) -> Result<u32> {
        let certs = self.honour_certs(subject, trusted)?;
        Ok(honour::deciding(&certs, subject).map(|c| c.known_badges()).unwrap_or(0))
    }

    /// A person's badges: the known bits of their newest valid certificate (§2.6).
    pub fn badges(&self, root: &PublicKey) -> Result<u32> {
        self.badges_with(root, &honour::TRUSTED_ISSUERS)
    }

    /// Sends our whole certificate set to a contact (§2.6 *Keeping them visible*).
    /// Our own badge certificates, hex (evidence for endorsements, §2.7.5).
    pub(crate) fn own_honour_hex(&self) -> Result<Vec<String>> {
        Ok(self
            .honour_certs(&self.root(), &honour::TRUSTED_ISSUERS)?
            .iter()
            .map(|c| hex::encode(&c.raw))
            .collect())
    }

    /// Our own valid score stamp, hex.
    pub(crate) fn own_stamp_hex(&self, now_ms: i64) -> Result<Option<String>> {
        Ok(self.stamp_of(&self.root(), now_ms)?.map(|s| hex::encode(&s.raw)))
    }

    fn send_honour(&mut self, to: &PublicKey, now_ms: i64) -> Result<()> {
        let mine: Vec<String> = self
            .honour_certs(&self.root(), &honour::TRUSTED_ISSUERS)?
            .iter()
            .map(|c| hex::encode(&c.raw))
            .collect();
        if !mine.is_empty() {
            self.send(to, Kind::Edit, &Body::note(|b| b.honour_certs = Some(mine)), false, now_ms)?;
        }
        Ok(())
    }

    /// Our badges changed: every approved contact gets the new set.
    pub(crate) fn honour_changed(&mut self, now_ms: i64) -> Result<()> {
        for root in self.approved_roots()? {
            self.send_honour(&root, now_ms)?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Score stamps (§2.7)

    /// The endpoint keys of the relays in the current signed list: the only stamp signers.
    pub(crate) fn stamp_signers(&self, now_ms: i64) -> Result<Vec<PublicKey>> {
        Ok(self
            .relay_list(now_ms)?
            .map(|l| {
                l.relays
                    .iter()
                    .filter_map(|r| r.endpoint.as_deref())
                    .filter_map(|e| {
                        let mut k = [0u8; 32];
                        hex::decode_to_slice(e, &mut k).ok().map(|_| k)
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Keeps a score stamp if a listed relay signed it, it is unexpired and newer than the one we
    /// hold. With `subject`, it must be about that person. Returns true when it replaced ours.
    pub fn keep_stamp(&mut self, stamp_hex: &str, subject: Option<&PublicKey>, now_ms: i64) -> Result<bool> {
        let signers = self.stamp_signers(now_ms)?;
        self.keep_stamp_from(stamp_hex, subject, &signers, now_ms)
    }

    pub(crate) fn keep_stamp_from(
        &mut self,
        stamp_hex: &str,
        subject: Option<&PublicKey>,
        signers: &[PublicKey],
        now_ms: i64,
    ) -> Result<bool> {
        let raw = hex::decode(stamp_hex.trim()).map_err(|_| Error::Invalid("stamp is not hex"))?;
        let s = ScoreStamp::verify(&raw, signers, Some(now_ms.max(0) as u64))?;
        if subject.is_some_and(|k| *k != s.subject) {
            return Err(Error::Invalid("the stamp is about someone else"));
        }
        let n = self.store.db.execute(
            "INSERT INTO stamps (subject, raw, issued_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(subject) DO UPDATE SET raw = ?2, issued_ms = ?3
             WHERE ?3 > stamps.issued_ms AND stamps.raw != ?2",
            params![&s.subject[..], raw, s.issued_at_ms as i64],
        )?;
        let changed = n > 0;
        if changed && s.subject == self.root() {
            for root in self.approved_roots()? {
                self.send_rep(&root, now_ms)?;
            }
        }
        Ok(changed)
    }

    fn stamp_of(&self, root: &PublicKey, now_ms: i64) -> Result<Option<ScoreStamp>> {
        let raw: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT raw FROM stamps WHERE subject = ?1", params![&root[..]], |r| r.get(0))
            .optional()?;
        let signers = self.stamp_signers(now_ms)?;
        Ok(raw.and_then(|raw| ScoreStamp::verify(&raw, &signers, Some(now_ms.max(0) as u64)).ok()))
    }

    /// A person's reputation, while their stamp is valid and its relay is still listed.
    pub fn reputation(&self, root: &PublicKey, now_ms: i64) -> Result<Option<Reputation>> {
        let Some(s) = self.stamp_of(root, now_ms)? else { return Ok(None) };
        let username = self.shown_name(root, &s.name, s.witnesses)?;
        Ok(Some(s).map(|s| Reputation {
            score: s.score,
            level: s.level,
            level_name: rep::level_name(s.level).into(),
            username,
            witnesses: s.witnesses,
            issued_at_ms: s.issued_at_ms as i64,
            expires_at_ms: s.expires_at_ms as i64,
        }))
    }

    pub(crate) fn send_rep(&mut self, to: &PublicKey, now_ms: i64) -> Result<()> {
        if let Some(note) = self.rep_note(now_ms)? {
            self.send(to, Kind::Edit, &Body::note(|b| b.rep = Some(note)), false, now_ms)?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------

    /// What a new approved contact gets from us: where our mail waits, our profile, badges and
    /// stamp.
    pub(crate) fn welcome_notes(&mut self, to: &PublicKey, now_ms: i64) -> Result<()> {
        self.send_helper(to, now_ms)?;
        self.send_profile(to, now_ms)?;
        self.send_honour(to, now_ms)?;
        self.send_rep(to, now_ms)
    }

    /// The profile view of a contact or of yourself.
    pub fn person(&self, root: &PublicKey, now_ms: i64) -> Result<Person> {
        let me = self.root();
        let own = *root == me;
        let name = if own {
            self.name.clone()
        } else {
            self.store
                .db
                .query_row("SELECT name FROM contacts WHERE root = ?1", params![&root[..]], |r| r.get(0))
                .optional()?
                .ok_or(Error::NotAContact)?
        };
        let profile = self.profile_of(root)?;
        let avatar =
            profile.as_ref().and_then(|p| p.avatar.as_ref()).map(|a| a.sha256_hex.to_ascii_lowercase());
        Ok(Person {
            root_hex: hex::encode(root),
            name,
            own,
            fingerprint: identity::identity_fingerprint(root),
            safety_number: if own { String::new() } else { identity::safety_number(&me, root) },
            badges: self.badges(root)?,
            pq_status: if own { String::new() } else { self.pq_status(root, now_ms)?.0.as_str().to_owned() },
            pq_devices: if own { 0 } else { self.pq_status(root, now_ms)?.1 },
            pq_signing: if own { 0 } else { self.pq_signing_devices(root, now_ms)? },
            avatar_ready: avatar.as_ref().is_some_and(|s| self.has_blob(s)),
            avatar,
            reputation: self.reputation(root, now_ms)?,
            profile_updated_ms: profile.map(|p| p.updated_ms).unwrap_or(0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    const VECTORS: &str = include_str!("../../../test-vectors/vectors.json");

    fn vectors() -> serde_json::Value {
        serde_json::from_str(VECTORS).expect("vectors")
    }

    fn h32(v: &serde_json::Value) -> PublicKey {
        let mut k = [0u8; 32];
        hex::decode_to_slice(v.as_str().expect("hex"), &mut k).expect("32");
        k
    }

    fn core() -> Core {
        Core::create(Store::open(":memory:", &[7; 32]).expect("store"), "Me", 1).expect("account")
    }

    #[test]
    fn badges_come_from_the_newest_trusted_certificate() {
        let v = vectors();
        let issuer = h32(&v["honour_badge"]["issuer_pub"]);
        let cert = v["honour_badge"]["hex"].as_str().expect("hex").to_string();
        let mut c = core();
        // Not from a trusted issuer: dropped.
        assert!(c.keep_honour(std::slice::from_ref(&cert)).expect("keep").is_empty());
        let changed = c.keep_honour_from(std::slice::from_ref(&cert), &[issuer]).expect("keep");
        assert_eq!(changed.len(), 1);
        let bits = c.badges_with(&changed[0], &[issuer]).expect("badges");
        assert_eq!(bits, honour::bits::TESTER | honour::bits::CONTRIBUTOR);
        // The same certificate again changes nothing.
        assert!(c.keep_honour_from(&[cert], &[issuer]).expect("keep").is_empty());
    }

    #[test]
    fn stamps_need_a_listed_relay_and_the_right_subject() {
        let v = vectors();
        let r = &v["reputation"];
        let relay = h32(&r["relay_pub"]);
        let stamp = r["score_stamp"].as_str().expect("hex");
        let alice = h32(&r["alice_pub"]);
        let t = 1_765_000_000_000;
        let mut c = core();
        assert!(c.keep_stamp_from(stamp, Some(&alice), &[], t).is_err(), "unlisted relay");
        assert!(c.keep_stamp_from(stamp, Some(&h32(&r["bob_pub"])), &[relay], t).is_err(), "someone else");
        assert!(c.keep_stamp_from(stamp, Some(&alice), &[relay], t).expect("keep"));
        assert!(!c.keep_stamp_from(stamp, Some(&alice), &[relay], t).expect("again"));
        assert!(c.keep_stamp_from(stamp, None, &[relay], i64::MAX).is_err(), "expired");
    }
}
