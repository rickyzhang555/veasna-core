//! Own devices: finding each other (PROTOCOL §4.7, §7) and what goes to the own relay mailbox.
//!
//! Every device of an account holds the root seed, so all of them can open what is sealed to the
//! account-sync key. A device makes itself known with a plaintext certificate announcement: in
//! its own relay mailbox every 6 hours, and once to each approved contact.

use crate::{Core, Error, Event, Result, key32};
use rusqlite::{OptionalExtension, params};
use veasna_proto::envelope::{Envelope, Kind};
use veasna_proto::identity::{DeviceCert, PublicKey, Revocation, mailbox_tag};

/// How often a device leaves its certificate in its own relay mailbox again.
pub(crate) const ANNOUNCE_EVERY_MS: i64 = 6 * 3_600_000;
/// Own-mailbox rows are kept this long after the put, so this device never acknowledges (and
/// so deletes) what it left there for its other devices.
const OWN_MAIL_KEEP_MS: i64 = 30 * 86_400_000;
const META_ANNOUNCED: &str = "own_cert_announced_ms";
const META_TOLD: &str = "cert_told";

/// One device of this account.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct OwnDevice {
    /// Its signing key, hex.
    pub device_hex: String,
    /// The device this is.
    pub this: bool,
    /// When its certificate was made.
    pub issued_ms: i64,
}

impl Core {
    /// Takes a plaintext certificate or revocation announcement (§4.7). Only records of this
    /// account and of contacts are kept: a stranger can't fill the store.
    pub(crate) fn take_announcement(&mut self, env: &Envelope, now_ms: i64) -> Result<Event> {
        let (kind, record) = env.announced()?;
        let root = key32(&hex::decode(&env.conv_uid).map_err(|_| Error::Invalid("announcement root"))?)?;
        if root != self.root() && self.contact_state(&root)?.is_none() {
            return Ok(Event::Ignored);
        }
        let changed = match kind {
            Kind::Cert => {
                let cert = DeviceCert::verify(&record, now_ms, &self.revocations(&root)?)?;
                if cert.user_root_pub != root {
                    return Err(Error::Invalid("announcement root"));
                }
                let before = self.known_device(&cert.device_sign_pub, now_ms)?;
                self.store_cert(&cert)?;
                before.is_none_or(|b| b.seq < cert.seq)
            }
            Kind::Revocation => {
                let rev = Revocation::verify(&record)?;
                if rev.user_root_pub != root || rev.revoked_device_sign_pub == self.cert().device_sign_pub {
                    // Our own device is never revoked by a note: that needs the person (§2.3).
                    return Ok(Event::Ignored);
                }
                let n = self.store.db.execute(
                    "INSERT OR IGNORE INTO revocations (root, device_sign, raw) VALUES (?1, ?2, ?3)",
                    params![&root[..], &rev.revoked_device_sign_pub[..], &rev.to_bytes()[..]],
                )?;
                self.store.db.execute(
                    "DELETE FROM outbox WHERE device_sign = ?1",
                    params![&rev.revoked_device_sign_pub[..]],
                )?;
                n > 0
            }
            _ => return Ok(Event::Ignored),
        };
        Ok(if changed { Event::DevicesChanged { root_hex: hex::encode(root) } } else { Event::Duplicate })
    }

    /// This account's devices, this one first.
    pub fn own_devices(&self, now_ms: i64) -> Result<Vec<OwnDevice>> {
        let me = self.cert().device_sign_pub;
        let mut out: Vec<OwnDevice> = self
            .devices_of(&self.root(), now_ms)?
            .into_iter()
            .map(|c| OwnDevice {
                device_hex: hex::encode(c.device_sign_pub),
                this: c.device_sign_pub == me,
                issued_ms: c.issued_at_ms,
            })
            .collect();
        out.sort_by_key(|d| (!d.this, d.issued_ms));
        Ok(out)
    }

    /// Queues this device's certificate announcement: to the own relay mailbox when the last one
    /// is 6 hours old, and once to every approved contact that hasn't had it. Returns true when
    /// something was queued.
    pub fn announce_self(&mut self, now_ms: i64) -> Result<bool> {
        let me = self.root();
        let told: Vec<String> =
            self.store.meta(META_TOLD)?.and_then(|j| serde_json::from_slice(&j).ok()).unwrap_or_default();
        let untold: Vec<PublicKey> =
            self.approved_roots()?.into_iter().filter(|r| !told.contains(&hex::encode(r))).collect();
        let last = self
            .store
            .meta(META_ANNOUNCED)?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, i64::from_be_bytes);
        let own_due = now_ms - last >= ANNOUNCE_EVERY_MS;
        if !own_due && untold.is_empty() {
            return Ok(false);
        }
        let hlc = self.next_hlc(now_ms)?;
        let cert = self.cert().to_bytes();
        let tx = self.store.db.unchecked_transaction()?;
        if own_due {
            let env = Envelope::announce(Kind::Cert, &cert, &me, &mailbox_tag(&me), hlc)?;
            tx.execute(
                "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &me[..], hlc, env.to_json()],
            )?;
            tx.execute("INSERT OR IGNORE INTO own_mail (env_id) VALUES (?1)", params![env.id])?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
                params![META_ANNOUNCED, &now_ms.to_be_bytes()[..]],
            )?;
        }
        let mut told = told;
        for root in &untold {
            let env = Envelope::announce(Kind::Cert, &cert, &me, &mailbox_tag(root), hlc)?;
            tx.execute(
                "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &me[..], hlc, env.to_json()],
            )?;
            for d in self.devices_of(root, now_ms)? {
                tx.execute(
                    "INSERT OR IGNORE INTO outbox (env_id, device_sign, root, expires_at_ms) VALUES (?1, ?2, ?3, ?4)",
                    params![env.id, &d.device_sign_pub[..], &root[..], now_ms + crate::OUTBOX_TTL_MS],
                )?;
            }
            told.push(hex::encode(root));
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
            params![META_TOLD, serde_json::to_vec(&told).unwrap_or_default()],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// What waits to be left in our own relay mailbox, oldest first.
    pub fn own_mail_due(&self) -> Result<Vec<Envelope>> {
        let mut st = self.store.db.prepare(
            "SELECT e.json FROM own_mail m JOIN envelopes e ON e.env_id = m.env_id
             WHERE m.put_ms = 0 ORDER BY e.hlc_ms LIMIT 64",
        )?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|j| Envelope::from_json(&j).ok()).collect())
    }

    /// These are in our own relay mailbox now.
    pub fn own_mailed(&mut self, env_ids: &[String], now_ms: i64) -> Result<()> {
        let tx = self.store.db.unchecked_transaction()?;
        for id in env_ids {
            tx.execute("UPDATE own_mail SET put_ms = ?2 WHERE env_id = ?1", params![id, now_ms])?;
        }
        tx.execute(
            "DELETE FROM own_mail WHERE put_ms > 0 AND put_ms < ?1",
            params![now_ms - OWN_MAIL_KEEP_MS],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// True when this device left that envelope in the own mailbox (or plans to): fetching it
    /// back must not acknowledge it, or the other devices would never see it.
    pub fn is_own_mail(&self, env_id: &str) -> Result<bool> {
        Ok(self
            .store
            .db
            .query_row("SELECT 1 FROM own_mail WHERE env_id = ?1", params![env_id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// The pass seed for our own mailbox: every device of the account derives the same one.
    pub(crate) fn own_pass_seed(&self) -> zeroize::Zeroizing<[u8; 32]> {
        veasna_proto::mailbox::pass_seed(&self.root, &self.root())
    }
}

/// A snapshot entry dated further ahead than this is ignored (§7.1).
const MAX_AHEAD_MS: i64 = 10 * 60_000;
/// A snapshot is kept under this, well inside the 64 KiB envelope limit.
const MAX_SNAPSHOT_JSON: usize = 48 * 1024;
const META_SYNC_FP: &str = "own_sync_fp";
/// The newest own mute change the last snapshot carried (§7.1.2).
const META_SYNC_MUTE: &str = "own_sync_mute";
/// How long an unblock is passed on to the other own devices.
const UNBLOCK_KEEP_MS: i64 = 30 * 86_400_000;

impl Core {
    /// Seals an own-device note (§7): to every device of this account and to the account-sync
    /// key, in the account's own conversation. It goes to the other devices directly and to the
    /// own relay mailbox.
    pub(crate) fn send_own(&mut self, body: &veasna_proto::body::Body, now_ms: i64) -> Result<Envelope> {
        use veasna_proto::envelope::{DEFAULT_TTL_MS, Seal, seal};
        use veasna_proto::identity::dm_conv_uid;
        let me = self.root();
        let mine: Vec<DeviceCert> = self
            .devices_of(&me, now_ms)?
            .into_iter()
            .filter(|c| c.device_sign_pub != self.cert().device_sign_pub)
            .collect();
        let mut enc: Vec<PublicKey> = mine.iter().map(|c| c.device_enc_pub).collect();
        enc.push(self.cert().device_enc_pub);
        enc.push(self.sync_keys().enc_public());
        let pq = self.pq_keys_with_sync(&[], &mine, true)?;
        let pq: Vec<(PublicKey, &[u8])> = pq.iter().map(|(k, ek)| (*k, ek.as_slice())).collect();
        let hlc = self.next_hlc(now_ms)?;
        let conv = dm_conv_uid(&me, &me);
        let env = seal(&Seal {
            kind: Kind::Edit,
            conv_uid: conv,
            mailbox_tag: mailbox_tag(&me),
            hlc_ms: hlc,
            random_id: crate::random_i64(),
            expires_at_ms: hlc + DEFAULT_TTL_MS,
            body_json: &body.to_json(),
            sender: &self.dev,
            sender_cert: self.cert(),
            recipients: &enc,
            pq_keys: &pq,
            pq_signer: Some(self.pq_signer()),
        })?;
        let tx = self.store.db.unchecked_transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
            params![env.id, &conv[..], hlc, env.to_json()],
        )?;
        for c in &mine {
            tx.execute(
                "INSERT OR IGNORE INTO outbox (env_id, device_sign, root, expires_at_ms) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &c.device_sign_pub[..], &me[..], now_ms + crate::OUTBOX_TTL_MS],
            )?;
        }
        tx.execute("INSERT OR IGNORE INTO own_mail (env_id) VALUES (?1)", params![env.id])?;
        tx.commit()?;
        Ok(env)
    }

    /// The contact snapshot (§7.1): approved and blocked people, and our open requests.
    pub fn contact_snapshot(&self, now_ms: i64) -> Result<veasna_proto::body::P2pSync> {
        use veasna_proto::body::{P2pSync, P2pSyncEntry};
        let rows: Vec<(Vec<u8>, String, String, i64)> = {
            let mut st = self.store.db.prepare(
                "SELECT root, name, state, sync_ms FROM contacts
                 WHERE state IN ('approved', 'blocked', 'requested_out') ORDER BY sync_ms DESC",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .filter_map(|r| r.ok())
                .collect()
        };
        let mut entries = Vec::new();
        for (root, name, state, sync_ms) in rows {
            let root = key32(&root)?;
            let state = crate::ContactState::parse(&state);
            let certs_hex: Vec<String> =
                self.devices_of(&root, now_ms)?.iter().take(8).map(|c| hex::encode(c.to_bytes())).collect();
            entries.push(P2pSyncEntry {
                root_hex: hex::encode(root),
                display_name: name,
                contact_name: String::new(),
                contact: state != crate::ContactState::Blocked,
                blocked: state == crate::ContactState::Blocked,
                approved: state == crate::ContactState::Approved,
                certs_hex,
                updated_ms: sync_ms,
                declined_ms: 0,
            });
        }
        // People unblocked here in the last 30 days: an entry with nothing set unblocks them on
        // the other devices.
        let unblocked: Vec<(Vec<u8>, i64)> = {
            let mut st = self.store.db.prepare("SELECT root, at_ms FROM unblocked WHERE at_ms > ?1")?;
            st.query_map(params![now_ms - UNBLOCK_KEEP_MS], |r| Ok((r.get(0)?, r.get(1)?)))?
                .filter_map(|r| r.ok())
                .collect()
        };
        for (root, at_ms) in unblocked {
            entries.push(P2pSyncEntry {
                root_hex: hex::encode(key32(&root)?),
                display_name: String::new(),
                contact_name: String::new(),
                contact: false,
                blocked: false,
                approved: false,
                certs_hex: Vec::new(),
                updated_ms: at_ms,
                declined_ms: 0,
            });
        }
        let mut snap = P2pSync { entries, muted: self.mute_entries(now_ms)? };
        let size = |s: &P2pSync| serde_json::to_string(s).map_or(usize::MAX, |j| j.len());
        if size(&snap) > MAX_SNAPSHOT_JSON {
            for e in &mut snap.entries {
                e.certs_hex.truncate(1);
            }
        }
        while size(&snap) > MAX_SNAPSHOT_JSON && !snap.entries.is_empty() {
            snap.entries.pop();
        }
        Ok(snap)
    }

    /// What the last snapshot covered: the newest contact change and the own devices.
    fn sync_fingerprint(&self, now_ms: i64) -> Result<String> {
        let newest: i64 = self.store.db.query_row(
            "SELECT max((SELECT coalesce(max(sync_ms), 0) FROM contacts),
                        (SELECT coalesce(max(at_ms), 0) FROM unblocked))",
            [],
            |r| r.get(0),
        )?;
        let mut devs: Vec<String> = self
            .devices_of(&self.root(), now_ms)?
            .iter()
            .map(|c| hex::encode(&c.device_sign_pub[..8]))
            .collect();
        devs.sort();
        Ok(format!("{newest}:{}", devs.join(",")))
    }

    /// Sends the contact snapshot to our own devices when a contact changed or a device joined
    /// since the last one. Returns true when one was sent.
    pub fn sync_contacts(&mut self, now_ms: i64) -> Result<bool> {
        let fp = self.sync_fingerprint(now_ms)?;
        // Mutes count only when changed here (§7.1.2): one taken from another device sends nothing
        // back. Kept apart from the fingerprint, which taking a snapshot resets.
        // A newer change taken from another device can replace ours, so only "newer than sent" counts.
        let mute = self.newest_own_mute()?;
        let mute_sent: i64 = self
            .store
            .meta(META_SYNC_MUTE)?
            .and_then(|v| String::from_utf8(v).ok()?.parse().ok())
            .unwrap_or(0);
        if self.store.meta(META_SYNC_FP)?.as_deref() == Some(fp.as_bytes()) && mute <= mute_sent {
            return Ok(false);
        }
        let snap = self.contact_snapshot(now_ms)?;
        let alone = self.devices_of(&self.root(), now_ms)?.len() <= 1;
        // Nothing to tell and nobody to tell it to: wait for the first contact or device.
        if snap.entries.is_empty() && snap.muted.is_empty() && alone {
            return Ok(false);
        }
        self.send_own(&veasna_proto::body::Body::note(|b| b.p2p_sync = Some(snap)), now_ms)?;
        self.store.set_meta(META_SYNC_FP, fp.as_bytes())?;
        self.store.set_meta(META_SYNC_MUTE, mute.max(mute_sent).to_string().as_bytes())?;
        Ok(true)
    }

    /// Merges a contact snapshot from one of our own devices (§7.1): per person, the newest
    /// change wins. Returns true when a contact changed here.
    pub(crate) fn take_contact_snapshot(
        &mut self,
        snap: &veasna_proto::body::P2pSync,
        now_ms: i64,
    ) -> Result<bool> {
        use crate::ContactState as S;
        let me = self.root();
        let mut changed = false;
        for e in &snap.entries {
            if e.updated_ms > now_ms + MAX_AHEAD_MS {
                continue;
            }
            let Ok(root) = hex::decode(&e.root_hex).map_err(|_| ()).and_then(|b| key32(&b).map_err(|_| ()))
            else {
                continue;
            };
            if root == me {
                continue;
            }
            let local: Option<(String, i64)> = self
                .store
                .db
                .query_row("SELECT state, sync_ms FROM contacts WHERE root = ?1", params![&root[..]], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let local_state = local.as_ref().map(|(s, _)| S::parse(s));
            if local.as_ref().is_some_and(|(_, ms)| *ms >= e.updated_ms) {
                continue;
            }
            // Unblocked here after this entry was made: ours is newer.
            let unblocked_ms: Option<i64> = self
                .store
                .db
                .query_row("SELECT at_ms FROM unblocked WHERE root = ?1", params![&root[..]], |r| r.get(0))
                .optional()?;
            if local.is_none() && unblocked_ms.is_some_and(|ms| ms >= e.updated_ms) {
                continue;
            }
            self.import_certs(&root, &e.certs_hex, now_ms)?;
            let name =
                if e.contact_name.trim().is_empty() { e.display_name.trim() } else { e.contact_name.trim() };
            let name: String = name.chars().take(64).collect();
            let next = if e.blocked {
                Some(S::Blocked)
            } else if e.approved {
                Some(S::Approved)
            } else if e.contact && local_state.is_none() {
                Some(S::RequestedOut)
            } else {
                None
            };
            match next {
                Some(state) if local_state != Some(state) || local.is_none() => {
                    self.upsert_contact(&root, Some(&name), state, "", now_ms)?;
                    changed = true;
                }
                Some(_) => {}
                None => {
                    // Unblocked, or their request declined, on another device.
                    let declined = e.declined_ms > 0 && local_state == Some(S::RequestedIn);
                    let unblocked = !e.contact && local_state == Some(S::Blocked);
                    if declined || unblocked {
                        self.store.db.execute("DELETE FROM contacts WHERE root = ?1", params![&root[..]])?;
                        changed = true;
                    }
                }
            }
            self.store.db.execute(
                "UPDATE contacts SET sync_ms = ?2 WHERE root = ?1",
                params![&root[..], e.updated_ms],
            )?;
        }
        // What we just took needs no snapshot of ours.
        let fp = self.sync_fingerprint(now_ms)?;
        self.store.set_meta(META_SYNC_FP, fp.as_bytes())?;
        Ok(changed)
    }

    /// A note in the account's own conversation (§7), from one of our devices.
    pub(crate) fn take_own_note(
        &mut self,
        body: &veasna_proto::body::Body,
        from: &PublicKey,
        new_device: bool,
        now_ms: i64,
    ) -> Result<Event> {
        if let Some(c) = &body.device_caps {
            if let Some(cert) = self.known_device(from, now_ms)? {
                self.take_caps(&cert, c, now_ms)?;
            }
            return Ok(Event::Ignored);
        }
        if let Some(wall) = &body.wallpaper {
            return Ok(if self.merge_wallpaper(wall, now_ms)? {
                Event::ContactsChanged
            } else {
                Event::Ignored
            });
        }
        if let Some(pins) = &body.own_pins {
            return self.take_own_pins(pins, from, now_ms);
        }
        if (body.relay_admin_share.is_some() || body.relay_admin_done.is_some())
            && self.take_relay_admin_note(body, from, now_ms)?
        {
            return Ok(Event::RelayAdminInvited);
        }
        if let Some(snap) = &body.p2p_sync {
            let muted = self.take_mutes(&snap.muted, now_ms)?;
            if self.take_contact_snapshot(snap, now_ms)? || muted {
                return Ok(Event::ContactsChanged);
            }
        }
        if let Some(n) = &body.endorsement {
            let me = self.root();
            return self.take_endorsement(&me, n, now_ms);
        }
        Ok(if new_device {
            Event::DevicesChanged { root_hex: hex::encode(self.root()) }
        } else {
            Event::Ignored
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{ContactState, Core, Store};
    use veasna_proto::body::{P2pSync, P2pSyncEntry};

    #[test]
    fn an_older_block_does_not_undo_an_unblock() {
        let t0 = 1_767_225_600_000;
        let store = || Store::open(":memory:", &[1; 32]).expect("store");
        let mut a = Core::create(store(), "Alice", t0).expect("a");
        let bob = Core::create(store(), "Bob", t0).expect("bob");
        a.block(&bob.root(), t0 + 10).expect("block");
        a.unblock(&bob.root(), t0 + 20).expect("unblock");
        let entry = |blocked: bool, at: i64| P2pSync {
            muted: Vec::new(),
            entries: vec![P2pSyncEntry {
                root_hex: hex::encode(bob.root()),
                blocked,
                updated_ms: at,
                ..Default::default()
            }],
        };
        assert!(!a.take_contact_snapshot(&entry(true, t0 + 15), t0 + 30).expect("take"));
        assert!(a.contacts().expect("c").is_empty());
        // A newer block from another device wins.
        assert!(a.take_contact_snapshot(&entry(true, t0 + 40), t0 + 50).expect("take"));
        assert_eq!(a.contacts().expect("c")[0].state, ContactState::Blocked);
    }
}
