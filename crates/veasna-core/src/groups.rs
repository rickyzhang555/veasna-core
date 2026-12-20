//! P2P groups (PROTOCOL §4.8): an epoch key handed out 1:1 in `group_event` envelopes, and group
//! messages sealed once with it and pushed to every member's devices.
//!
//! A group is addressed by its `group_uid` wherever a chat is addressed by a contact's root key
//! (`send_text`, `messages`, `react`…): both are 32 bytes, and [`Core::is_group`] tells them apart.

use crate::{Core, Error, Event, Message, Result, key32};
use rand_core::{OsRng, RngCore};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use veasna_proto::body::Body;
use veasna_proto::envelope::{self, DEFAULT_TTL_MS, Envelope, Kind, Opened, Seal};
use veasna_proto::group::{
    self, EpochKey, GroupDevices, GroupEvent, GroupSeal, MAX_MEMBERS, MAX_TITLE, MemberDevices,
};
use veasna_proto::identity::{DeviceCert, PublicKey, mailbox_tag};

/// Group envelopes waiting for their epoch key are dropped after this.
const WAIT_MS: i64 = 30 * 86_400_000;
/// The most envelopes kept waiting per group.
const MAX_WAITING: i64 = 2000;

/// A group as the app shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub uid_hex: String,
    pub title: String,
    pub epoch: u64,
    pub members: Vec<GroupMember>,
    /// This device left the group: it keeps the history but sends and receives nothing.
    pub left: bool,
    /// An admin took this account out of the group (§4.8.9); `left` is set too.
    pub removed: bool,
    /// The admins of the newest epoch (§4.8.7), root hex. Empty: an unmanaged group.
    pub admins: Vec<String>,
    /// This account is an admin.
    pub i_admin: bool,
    /// Every member's app supports group admins (§4.8.10): admin tools, Claim admin and invites
    /// are shown only then.
    pub all_support_admin: bool,
    /// The last change of this group that was refused, in plain words; empty when none.
    pub notice: String,
    pub last: Option<Message>,
    pub unread: u32,
    pub updated_ms: i64,
}

/// A member of a group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMember {
    pub root_hex: String,
    /// Their name if they are a contact, else the name they last sent in the group.
    pub name: String,
    pub me: bool,
    /// An approved contact.
    pub contact: bool,
    /// An admin of the newest epoch (§4.8.7).
    pub admin: bool,
    /// Their app supports group admins (§4.8.10).
    pub supports_admin: bool,
}

pub(crate) struct Row {
    pub(crate) title: String,
    pub(crate) epoch: u64,
    pub(crate) members: Vec<PublicKey>,
    pub(crate) left: bool,
    /// As stored; only those who are members count (§4.8.7).
    pub(crate) admins: Vec<PublicKey>,
    pub(crate) claim_by: Option<PublicKey>,
    pub(crate) removed: bool,
}

impl Row {
    /// The admins of the newest epoch.
    pub(crate) fn current_admins(&self) -> Vec<PublicKey> {
        self.admins.iter().filter(|a| self.members.contains(a)).copied().collect()
    }

    pub(crate) fn held(&self) -> veasna_proto::group_admin::Held {
        veasna_proto::group_admin::Held {
            epoch: self.epoch,
            members: self.members.clone(),
            admins: self.admins.clone(),
            title: self.title.clone(),
            claim_by: self.claim_by,
        }
    }
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

pub(crate) fn members_json(m: &[PublicKey]) -> String {
    serde_json::to_string(&m.iter().map(hex::encode).collect::<Vec<_>>()).unwrap_or_else(|_| "[]".into())
}

pub(crate) fn parse_members(s: &str) -> Vec<PublicKey> {
    serde_json::from_str::<Vec<String>>(s)
        .unwrap_or_default()
        .iter()
        .filter_map(|h| hex::decode(h).ok().and_then(|b| key32(&b).ok()))
        .collect()
}

impl Core {
    pub(crate) fn group_row(&self, uid: &[u8; 32]) -> Result<Option<Row>> {
        Ok(self
            .store
            .db
            .query_row(
                "SELECT title, epoch, members, left, admins, claim_by, removed FROM groups WHERE uid = ?1",
                params![&uid[..]],
                |r| {
                    Ok(Row {
                        title: r.get(0)?,
                        epoch: r.get::<_, i64>(1)? as u64,
                        members: parse_members(&r.get::<_, String>(2)?),
                        left: r.get(3)?,
                        admins: parse_members(&r.get::<_, String>(4)?),
                        claim_by: r.get::<_, Option<Vec<u8>>>(5)?.and_then(|b| key32(&b).ok()),
                        removed: r.get(6)?,
                    })
                },
            )
            .optional()?)
    }

    /// `chat` is a group this account is in (and hasn't left).
    pub fn is_group(&self, chat: &[u8; 32]) -> Result<bool> {
        Ok(self.group_row(chat)?.is_some_and(|g| !g.left && g.members.contains(&self.root())))
    }

    /// `chat` is a group this account knows, left or not.
    pub(crate) fn knows_group(&self, chat: &[u8; 32]) -> Result<bool> {
        Ok(self.group_row(chat)?.is_some())
    }

    fn group_key(&self, uid: &[u8; 32], epoch: u64) -> Result<Option<[u8; 32]>> {
        let k: Option<Vec<u8>> = self
            .store
            .db
            .query_row(
                "SELECT key FROM group_keys WHERE uid = ?1 AND epoch = ?2",
                params![&uid[..], epoch as i64],
                |r| r.get(0),
            )
            .optional()?;
        k.map(|k| key32(&k)).transpose()
    }

    pub(crate) fn check_new_members(&self, members: &[PublicKey], now_ms: i64) -> Result<Vec<PublicKey>> {
        let me = self.root();
        let mut list: Vec<PublicKey> = vec![me];
        for m in members {
            if *m == me || list.contains(m) {
                continue;
            }
            if self.contact_state(m)? != Some(crate::ContactState::Approved) {
                return Err(Error::NotAContact);
            }
            if self.devices_of(m, now_ms)?.is_empty() {
                return Err(Error::Invalid("a member has no known device yet"));
            }
            list.push(*m);
        }
        if list.len() > MAX_MEMBERS {
            return Err(Error::Invalid("a group has at most 50 members"));
        }
        list.sort();
        Ok(list)
    }

    /// Starts a group with approved contacts (PROTOCOL §4.8.5). At most 49 others.
    pub fn create_group(&mut self, title: &str, members: &[PublicKey], now_ms: i64) -> Result<Group> {
        let title: String = title.trim().chars().take(MAX_TITLE).collect();
        if title.is_empty() {
            return Err(Error::Invalid("a group needs a name"));
        }
        let list = self.check_new_members(members, now_ms)?;
        if list.len() < 2 {
            return Err(Error::Invalid("add at least one contact"));
        }
        let uid = random32();
        let key = random32();
        let me = [self.root()];
        self.store.db.execute(
            "INSERT INTO groups (uid, title, epoch, members, admins, created_ms, updated_ms) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?5)",
            params![&uid[..], title, members_json(&list), members_json(&me), now_ms],
        )?;
        self.store.db.execute(
            "INSERT INTO group_keys (uid, epoch, key) VALUES (?1, 1, ?2)",
            params![&uid[..], &key[..]],
        )?;
        // The creator is the first admin (§4.8.5).
        self.hand_out(&uid, "init", &title, 1, &key, &list, Some(&me), &list, now_ms)?;
        self.group(&uid)?.ok_or(Error::Invalid("group not stored"))
    }

    /// A new key for a new member list or title (`rotate_key`, §4.8.5). Removed members never get
    /// it, and are told (§4.8.9). Only members who are approved contacts can be added. In a group
    /// with admins only an admin may change members or title, and no admin can be taken out
    /// (§4.8.7).
    pub fn update_group(
        &mut self,
        uid: &[u8; 32],
        title: Option<&str>,
        members: Option<&[PublicKey]>,
        now_ms: i64,
    ) -> Result<Group> {
        self.rotate_group(uid, title, members, None, now_ms)
    }

    /// [`Core::update_group`], with admins to add (`add_admins`, members only).
    pub(crate) fn rotate_group(
        &mut self,
        uid: &[u8; 32],
        title: Option<&str>,
        members: Option<&[PublicKey]>,
        add_admins: Option<&[PublicKey]>,
        now_ms: i64,
    ) -> Result<Group> {
        let g = self.group_row(uid)?.filter(|g| !g.left).ok_or(Error::NotAContact)?;
        let me = self.root();
        let cur = g.current_admins();
        let list = match members {
            None => g.members.clone(),
            Some(m) => {
                // Members who are already in may stay even if they aren't our contacts.
                let mut keep: Vec<PublicKey> = m.iter().filter(|r| g.members.contains(r)).copied().collect();
                let new: Vec<PublicKey> = m.iter().filter(|r| !g.members.contains(r)).copied().collect();
                let mut checked = self.check_new_members(&new, now_ms)?;
                keep.append(&mut checked);
                keep.push(self.root());
                keep.sort();
                keep.dedup();
                if keep.len() > MAX_MEMBERS {
                    return Err(Error::Invalid("a group has at most 50 members"));
                }
                keep
            }
        };
        let title: String = match title {
            Some(t) if !t.trim().is_empty() => t.trim().chars().take(MAX_TITLE).collect(),
            _ => g.title.clone(),
        };
        let changes = list != g.members || title != g.title || add_admins.is_some_and(|a| !a.is_empty());
        let admins: Option<Vec<PublicKey>> = if cur.is_empty() {
            None
        } else {
            if changes && !cur.contains(&me) {
                return Err(Error::Invalid("only an admin can change this group"));
            }
            if cur.iter().any(|a| !list.contains(a)) {
                return Err(Error::Invalid("an admin can't be taken out of the group"));
            }
            let mut a = cur.clone();
            for x in add_admins.unwrap_or_default() {
                if list.contains(x) && !a.contains(x) {
                    a.push(*x);
                }
            }
            a.sort();
            Some(a)
        };
        let epoch = self.highest_epoch(uid)? + 1;
        let key = random32();
        self.store.db.execute(
            "INSERT OR REPLACE INTO group_keys (uid, epoch, key) VALUES (?1, ?2, ?3)",
            params![&uid[..], epoch as i64, &key[..]],
        )?;
        self.store.db.execute(
            "UPDATE groups SET title = ?2, epoch = ?3, members = ?4, updated_ms = ?5, admins = ?6, claim_by = NULL,
             notice = '' WHERE uid = ?1",
            params![
                &uid[..],
                title,
                epoch as i64,
                members_json(&list),
                now_ms,
                members_json(admins.as_deref().unwrap_or(&g.admins))
            ],
        )?;
        self.hand_out(uid, "rotate_key", &title, epoch, &key, &list, admins.as_deref(), &list, now_ms)?;
        // Members taken out are told, so their group stops (§4.8.9).
        for gone in g.members.iter().filter(|m| !list.contains(m) && **m != me) {
            self.send_removed(uid, gone, epoch, false, now_ms)?;
        }
        self.group(uid)?.ok_or(Error::Invalid("group not stored"))
    }

    /// Leaves a group: the others get a new key without us (§4.8.5), so they stop sending to us.
    /// The history stays on this device.
    pub fn leave_group(&mut self, uid: &[u8; 32], now_ms: i64) -> Result<()> {
        let me = self.root();
        let Some(g) = self.group_row(uid)? else { return Ok(()) };
        if !g.left {
            let rest: Vec<PublicKey> = g.members.iter().filter(|m| **m != me).copied().collect();
            let cur = g.current_admins();
            if !rest.is_empty() && cur == [me] {
                return Err(Error::Invalid("make someone else an admin before you leave"));
            }
            if !rest.is_empty() {
                let epoch = self.highest_epoch(uid)? + 1;
                let key = random32();
                let admins: Option<Vec<PublicKey>> =
                    (!cur.is_empty()).then(|| cur.iter().filter(|a| **a != me).copied().collect());
                // Our own other devices get the new list too, so they leave as well.
                let mut to = rest.clone();
                to.push(me);
                self.hand_out(uid, "rotate_key", "", epoch, &key, &rest, admins.as_deref(), &to, now_ms)?;
                self.store.db.execute(
                    "UPDATE groups SET epoch = ?2, members = ?3 WHERE uid = ?1",
                    params![&uid[..], epoch as i64, members_json(&rest)],
                )?;
                self.send_removed(uid, &me, epoch, true, now_ms)?;
            }
        }
        self.store.db.execute(
            "UPDATE groups SET left = 1, updated_ms = ?2 WHERE uid = ?1",
            params![&uid[..], now_ms],
        )?;
        Ok(())
    }

    pub(crate) fn highest_epoch(&self, uid: &[u8; 32]) -> Result<u64> {
        let e: Option<i64> = self.store.db.query_row(
            "SELECT max(epoch) FROM group_keys WHERE uid = ?1",
            params![&uid[..]],
            |r| r.get(0),
        )?;
        Ok(e.unwrap_or(0).max(0) as u64)
    }

    /// Sends a `group_event` to each account in `to` (§4.8.2): one sealed envelope per account,
    /// to its own mailbox, wrapped to all of its devices. Our own copy goes to all our devices.
    #[allow(clippy::too_many_arguments)]
    fn hand_out(
        &mut self,
        uid: &[u8; 32],
        action: &str,
        title: &str,
        epoch: u64,
        key: &[u8; 32],
        members: &[PublicKey],
        admins: Option<&[PublicKey]>,
        to: &[PublicKey],
        now_ms: i64,
    ) -> Result<()> {
        let mut ev = GroupEvent::new(action, uid, title, epoch, key, members);
        if let Some(a) = admins {
            ev = ev.with_admins(a);
        }
        let body = Body {
            text: Some(String::new()),
            group_event: Some(ev),
            sender_name: Some(self.name.clone()),
            ..Body::default()
        };
        let devices_note =
            Body { group_devices: Some(self.member_devices(uid, members, now_ms)?), ..Body::default() };
        for root in to {
            for json in [body.to_json(), devices_note.to_json()] {
                self.hand_out_one(uid, root, &json, 0, now_ms)?;
            }
        }
        Ok(())
    }

    /// What we know of the members' devices and relays, for `group_devices` (§4.8.6).
    pub(crate) fn member_devices(
        &self,
        uid: &[u8; 32],
        members: &[PublicKey],
        now_ms: i64,
    ) -> Result<GroupDevices> {
        let me = self.root();
        let mut out = Vec::new();
        for m in members {
            let certs = self.devices_of(m, now_ms)?;
            let mut relays = Vec::new();
            for c in &certs {
                let r = if c.device_sign_pub == self.cert().device_sign_pub {
                    self.own_relays()?
                } else if *m == me {
                    Vec::new()
                } else {
                    self.card_hint(&c.device_sign_pub)?.map(|(r, _)| r).unwrap_or_default()
                };
                if !r.is_empty() {
                    relays.push((hex::encode(c.device_sign_pub), r.into_iter().take(2).collect()));
                }
            }
            out.push(MemberDevices {
                root_hex: hex::encode(m),
                certs_hex: certs.iter().take(16).map(|c| hex::encode(c.to_bytes())).collect(),
                relays,
            });
        }
        Ok(GroupDevices { group_uid_hex: hex::encode(uid), members: out })
    }

    /// A `group_devices` note from a member (§4.8.6): keep the certificates of members of the
    /// group, and their relays.
    pub(crate) fn take_group_devices(
        &mut self,
        opened: &Opened,
        d: &GroupDevices,
        now_ms: i64,
    ) -> Result<Event> {
        let sender = opened.sender_cert.user_root_pub;
        let Some(g) = self.group_row(&opened.conv_uid)? else { return Ok(Event::Ignored) };
        if !g.members.contains(&sender) || d.group_uid_hex != hex::encode(opened.conv_uid) {
            return Ok(Event::Ignored);
        }
        for m in d.members.iter().take(MAX_MEMBERS * 4) {
            let Ok(root) = hex::decode(&m.root_hex).map_err(|_| ()).and_then(|b| key32(&b).map_err(|_| ()))
            else {
                continue;
            };
            if !g.members.contains(&root) {
                continue;
            }
            let revs = self.revocations(&root)?;
            for c in m.certs_hex.iter().take(16) {
                if let Ok(cert) = DeviceCert::verify_hex(c, now_ms, &revs)
                    && cert.user_root_pub == root
                {
                    self.store_cert(&cert)?;
                }
            }
            for (dev, relays) in m.relays.iter().take(16) {
                if relays.is_empty() || relays.len() > 4 || relays.iter().any(|r| !r.starts_with("https://"))
                {
                    continue;
                }
                let Ok(dev) = hex::decode(dev) else { continue };
                if dev.len() != 32 {
                    continue;
                }
                self.store.db.execute(
                    "INSERT INTO group_relays (device_sign, relays) VALUES (?1, ?2)
                     ON CONFLICT(device_sign) DO UPDATE SET relays = ?2",
                    params![dev, serde_json::to_string(relays).unwrap_or_default()],
                )?;
            }
        }
        Ok(Event::Ignored)
    }

    /// Relays a group member told us for a device.
    pub(crate) fn group_relays(&self, device_sign: &PublicKey) -> Result<Option<Vec<String>>> {
        let v: Option<String> = self
            .store
            .db
            .query_row(
                "SELECT relays FROM group_relays WHERE device_sign = ?1",
                params![&device_sign[..]],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// One sealed kind-7 envelope to one account (§4.8.2).
    /// `ttl_ms` 0 makes it sticky (`expires_at_ms` 0), as key hand-outs are.
    pub(crate) fn hand_out_one(
        &mut self,
        uid: &[u8; 32],
        root: &PublicKey,
        json: &str,
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<()> {
        let me = self.root();
        {
            let devices: Vec<DeviceCert> = if *root == me {
                self.devices_of(&me, now_ms)?
                    .into_iter()
                    .filter(|c| c.device_sign_pub != self.cert().device_sign_pub)
                    .collect()
            } else {
                self.devices_of(root, now_ms)?
            };
            let mut enc: Vec<PublicKey> = devices.iter().map(|c| c.device_enc_pub).collect();
            enc.push(self.cert().device_enc_pub);
            let others: Vec<DeviceCert> = if *root == me { devices.clone() } else { Vec::new() };
            let theirs: Vec<DeviceCert> = if *root == me { Vec::new() } else { devices.clone() };
            if *root == me {
                enc.push(self.sync_keys().enc_public());
            }
            let pq = self.pq_keys_with_sync(&theirs, &others, *root == me)?;
            let pq: Vec<(PublicKey, &[u8])> = pq.iter().map(|(k, ek)| (*k, ek.as_slice())).collect();
            let hlc = self.next_hlc(now_ms)?;
            let env = envelope::seal(&Seal {
                kind: Kind::GroupEvent,
                conv_uid: *uid,
                mailbox_tag: mailbox_tag(root),
                hlc_ms: hlc,
                random_id: 0,
                expires_at_ms: if ttl_ms > 0 { hlc + ttl_ms } else { 0 },
                body_json: json,
                sender: &self.dev,
                sender_cert: self.cert(),
                recipients: &enc,
                pq_keys: &pq,
                pq_signer: Some(self.pq_signer()),
            })?;
            self.queue(&env, uid, &devices, now_ms)?;
            if *root == me {
                self.store
                    .db
                    .execute("INSERT OR IGNORE INTO own_mail (env_id) VALUES (?1)", params![env.id])?;
            }
        }
        Ok(())
    }

    /// Keeps an envelope we sent and queues it for each of `devices`.
    fn queue(&mut self, env: &Envelope, conv: &[u8; 32], devices: &[DeviceCert], now_ms: i64) -> Result<()> {
        let tx = self.store.db.unchecked_transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
            params![env.id, &conv[..], env.hlc_ms, env.to_json()],
        )?;
        for c in devices {
            if c.device_sign_pub == self.cert().device_sign_pub {
                continue;
            }
            tx.execute(
                "INSERT OR IGNORE INTO outbox (env_id, device_sign, root, expires_at_ms) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &c.device_sign_pub[..], &c.user_root_pub[..], now_ms + crate::OUTBOX_TTL_MS],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Seals `body` once with the current epoch key and queues it for every known device of every
    /// member and our own other devices (§4.8.3, §4.8.4).
    pub(crate) fn send_group(
        &mut self,
        uid: &[u8; 32],
        kind: Kind,
        body: &Body,
        chat_item: bool,
        now_ms: i64,
    ) -> Result<Envelope> {
        let me = self.root();
        let g =
            self.group_row(uid)?.filter(|g| !g.left && g.members.contains(&me)).ok_or(Error::NotAContact)?;
        let key = self.group_key(uid, g.epoch)?.ok_or(Error::Invalid("no key for the group's epoch"))?;
        let hlc = self.next_hlc(now_ms)?;
        let mut body = body.clone();
        body.p2p_only = Some(true);
        if body.sender_name.is_none() {
            body.sender_name = Some(self.name.clone());
        }
        let json = body.to_json();
        let env = group::seal_group(&GroupSeal {
            kind,
            group_uid: *uid,
            epoch: g.epoch,
            epoch_key: &key,
            hlc_ms: hlc,
            random_id: crate::random_i64(),
            expires_at_ms: hlc + DEFAULT_TTL_MS,
            body_json: &json,
            sender: &self.dev,
            sender_cert: self.cert(),
            pq_signer: Some(self.pq_signer()),
        })?;
        let mut devices = Vec::new();
        for m in &g.members {
            devices.extend(self.devices_of(m, now_ms)?);
        }
        self.queue(&env, uid, &devices, now_ms)?;
        if chat_item {
            self.apply(&me, uid, &env, &body, true)?;
        }
        Ok(env)
    }

    /// A `group_event` (kind 7), opened as a 1:1 envelope (§4.8.2 "Receiving", §4.8.7).
    pub(crate) fn take_group_event(
        &mut self,
        opened: &Opened,
        ev: &GroupEvent,
        now_ms: i64,
    ) -> Result<Event> {
        use veasna_proto::group_admin::{Change, Judge, judge};
        let me = self.root();
        let sender = opened.sender_cert.user_root_pub;
        let k: EpochKey = ev.check()?;
        if k.group_uid != opened.conv_uid {
            return Err(Error::Invalid("group_event for another group"));
        }
        let held = self.group_row(&k.group_uid)?;
        // Not a member of this epoch: only our own leave reaches here (our other devices then
        // leave too); anything else is ignored.
        if !k.members.contains(&me) {
            if sender == me && held.is_some() {
                self.store_epoch(&k, &[], None, now_ms)?;
                self.store.db.execute(
                    "UPDATE groups SET left = 1, updated_ms = ?2 WHERE uid = ?1",
                    params![&k.group_uid[..], now_ms],
                )?;
                return Ok(Event::GroupChanged { group_hex: hex::encode(k.group_uid) });
            }
            return Ok(Event::Ignored);
        }
        if sender != me {
            // An approved contact, or a member of the epoch we hold (§4.8.7 step 3).
            let member = held.as_ref().is_some_and(|g| !g.left && g.members.contains(&sender));
            if !member && self.contact_state(&sender)? != Some(crate::ContactState::Approved) {
                return Err(Error::NotAllowed);
            }
            if self.is_blocked(&sender)? {
                return Err(Error::NotAllowed);
            }
            if let Some(g) = &held
                && !g.left
                && !g.members.contains(&sender)
            {
                return Err(Error::NotAllowed);
            }
            // After leaving, only a later epoch brings us back.
            if let Some(g) = &held
                && g.left
                && k.epoch <= g.epoch
            {
                return Ok(Event::Ignored);
            }
        }
        if k.members.len() > MAX_MEMBERS * 4 {
            return Err(Error::Invalid("group too large"));
        }
        // §4.8.7: judged against the newest epoch held, while we are in the group.
        let live = held.as_ref().filter(|g| !g.left);
        let held_state = live.map(Row::held);
        let verdict = judge(
            held_state.as_ref(),
            &Change {
                sender,
                epoch: k.epoch,
                members: &k.members,
                title: &k.title,
                admins: k.admins.as_deref(),
            },
        );
        let (admins, claim) = match verdict {
            Judge::Accept { admins, claim } => (admins, claim),
            Judge::Refuse => {
                self.refused(&k, &sender, held.as_ref(), now_ms)?;
                return Ok(Event::GroupChanged { group_hex: hex::encode(k.group_uid) });
            }
        };
        // A claim that wins a tie over our own: one of our devices sends one plain rekey, so
        // everyone ends up on one key (§4.8.7 "Healing after a tie").
        if claim
            && let Some(g) = live
            && k.epoch == g.epoch
            && g.claim_by == Some(me)
            && sender != me
        {
            self.store.db.execute(
                "UPDATE groups SET admins = ?2, claim_by = ?3 WHERE uid = ?1",
                params![&k.group_uid[..], members_json(&admins), &sender[..]],
            )?;
            let place = self.own_place(now_ms)?;
            self.schedule_heal(&k.group_uid, k.epoch, now_ms + 60_000 * place as i64)?;
            return Ok(Event::GroupChanged { group_hex: hex::encode(k.group_uid) });
        }
        if claim
            && let Some(g) = live
            && k.epoch == g.epoch
        {
            // The winner of a tie replaces the loser's claim: only the admins change.
            self.store.db.execute(
                "UPDATE groups SET admins = ?2, claim_by = ?3 WHERE uid = ?1",
                params![&k.group_uid[..], members_json(&admins), &sender[..]],
            )?;
            self.store.db.execute(
                "INSERT OR IGNORE INTO group_keys (uid, epoch, key) VALUES (?1, ?2, ?3)",
                params![&k.group_uid[..], k.epoch as i64, &k.key[..]],
            )?;
            return Ok(Event::GroupChanged { group_hex: hex::encode(k.group_uid) });
        }
        self.store_epoch(&k, &admins, claim.then_some(sender), now_ms)?;
        // Messages that came before their key open now; the app reloads the group on this event.
        self.retry_waiting(&k.group_uid, k.epoch, now_ms)?;
        Ok(Event::GroupChanged { group_hex: hex::encode(k.group_uid) })
    }

    /// Keeps the key of `k`'s epoch and, when it is at least the newest held, makes it current
    /// with `admins` (§4.8.2 steps 5–6).
    fn store_epoch(
        &mut self,
        k: &EpochKey,
        admins: &[PublicKey],
        claim_by: Option<PublicKey>,
        now_ms: i64,
    ) -> Result<()> {
        // The first key for an epoch stays (ImCloud opens an epoch with the first key it got).
        self.store.db.execute(
            "INSERT OR IGNORE INTO group_keys (uid, epoch, key) VALUES (?1, ?2, ?3)",
            params![&k.group_uid[..], k.epoch as i64, &k.key[..]],
        )?;
        let current = self.group_row(&k.group_uid)?;
        let claim: Option<Vec<u8>> = claim_by.map(|c| c.to_vec());
        match current {
            None => {
                self.store.db.execute(
                    "INSERT INTO groups (uid, title, epoch, members, admins, claim_by, created_ms, updated_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                    params![
                        &k.group_uid[..],
                        k.title,
                        k.epoch as i64,
                        members_json(&k.members),
                        members_json(admins),
                        claim,
                        now_ms
                    ],
                )?;
            }
            Some(g) if k.epoch >= g.epoch => {
                let title = if k.title.is_empty() { g.title } else { k.title.clone() };
                let back = g.left && k.epoch > g.epoch;
                self.store.db.execute(
                    "UPDATE groups SET title = ?2, epoch = ?3, members = ?4, updated_ms = ?5,
                     left = CASE WHEN ?8 THEN 0 ELSE left END, removed = CASE WHEN ?8 THEN 0 ELSE removed END,
                     admins = ?6, claim_by = ?7, notice = CASE WHEN ?3 > epoch THEN '' ELSE notice END
                     WHERE uid = ?1",
                    params![
                        &k.group_uid[..],
                        title,
                        k.epoch as i64,
                        members_json(&k.members),
                        now_ms,
                        members_json(admins),
                        claim,
                        back
                    ],
                )?;
            }
            Some(_) => {}
        }
        Ok(())
    }

    /// A group envelope (§4.8.3 "Opening"). Kept for later when its epoch key isn't here yet.
    pub(crate) fn receive_group(
        &mut self,
        env: &Envelope,
        uid: [u8; 32],
        epoch: u64,
        now_ms: i64,
    ) -> Result<Event> {
        let Some(g) = self.group_row(&uid)? else {
            self.keep_waiting(env, &uid, epoch, now_ms)?;
            return Ok(Event::Ignored);
        };
        let Some(key) = self.group_key(&uid, epoch)? else {
            self.keep_waiting(env, &uid, epoch, now_ms)?;
            return Ok(Event::Ignored);
        };
        let opened = env.open_group(&key, now_ms, &[])?;
        let sender = opened.sender_cert.user_root_pub;
        if !self.revocations(&sender)?.iter().all(|r| !r.revokes(&opened.sender_cert)) {
            return Err(veasna_proto::Error::Revoked.into());
        }
        if !g.members.contains(&sender) || self.is_blocked(&sender)? {
            return Err(Error::NotAllowed);
        }
        if g.left {
            return Ok(Event::Ignored);
        }
        if !self.pq_gate(env, &opened, now_ms)? {
            return Ok(Event::Ignored);
        }
        self.store_cert(&opened.sender_cert)?;
        self.store.db.execute(
            "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
            params![env.id, &uid[..], opened.hlc_ms, env.to_json()],
        )?;
        let body = Body::parse(&opened.body_json);
        if let Some(name) = body.sender_name.as_deref().filter(|n| !n.is_empty())
            && sender != self.root()
        {
            self.store.db.execute(
                "INSERT INTO group_names (root, name) VALUES (?1, ?2) ON CONFLICT(root) DO UPDATE SET name = ?2",
                params![&sender[..], name.chars().take(64).collect::<String>()],
            )?;
        }
        if opened.kind == Kind::Edit && body.edit_target_id.is_none() {
            // Notes in groups: only `device_caps` (§4.8.10).
            if let Some(c) = &body.device_caps {
                self.take_caps(&opened.sender_cert, c, opened.hlc_ms)?;
            }
            return Ok(Event::Ignored);
        }
        let me = self.root();
        self.apply(&sender, &uid, env, &body, sender == me)
    }

    fn keep_waiting(&mut self, env: &Envelope, uid: &[u8; 32], epoch: u64, now_ms: i64) -> Result<()> {
        self.store.db.execute("DELETE FROM group_waiting WHERE stored_ms < ?1", params![now_ms - WAIT_MS])?;
        let n: i64 = self.store.db.query_row(
            "SELECT count(*) FROM group_waiting WHERE uid = ?1",
            params![&uid[..]],
            |r| r.get(0),
        )?;
        let all: i64 = self.store.db.query_row("SELECT count(*) FROM group_waiting", [], |r| r.get(0))?;
        if n >= MAX_WAITING || all >= 4 * MAX_WAITING {
            return Ok(());
        }
        self.store.db.execute(
            "INSERT OR IGNORE INTO group_waiting (env_id, uid, epoch, json, stored_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![env.id, &uid[..], epoch as i64, env.to_json(), now_ms],
        )?;
        Ok(())
    }

    fn retry_waiting(&mut self, uid: &[u8; 32], epoch: u64, now_ms: i64) -> Result<Vec<Event>> {
        let rows: Vec<(String, String)> = {
            let mut st = self
                .store
                .db
                .prepare("SELECT env_id, json FROM group_waiting WHERE uid = ?1 AND epoch = ?2")?;
            st.query_map(params![&uid[..], epoch as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
                .filter_map(|r| r.ok())
                .collect()
        };
        let mut out = Vec::new();
        for (id, json) in rows {
            self.store.db.execute("DELETE FROM group_waiting WHERE env_id = ?1", params![id])?;
            let Ok(env) = Envelope::from_json(&json) else { continue };
            if let Ok(ev) = self.receive_group(&env, *uid, epoch, now_ms)
                && !matches!(ev, Event::Ignored | Event::Duplicate)
            {
                out.push(ev);
            }
        }
        Ok(out)
    }

    /// Every group this account is or was in, newest activity first.
    pub fn groups(&self) -> Result<Vec<Group>> {
        let uids: Vec<Vec<u8>> = {
            let mut st = self.store.db.prepare("SELECT uid FROM groups")?;
            st.query_map([], |r| r.get(0))?.filter_map(|r| r.ok()).collect()
        };
        let mut out = Vec::new();
        for u in uids {
            if let Some(g) = self.group(&key32(&u)?)? {
                out.push(g);
            }
        }
        out.sort_by_key(|g| std::cmp::Reverse(g.last.as_ref().map(|m| m.hlc_ms).unwrap_or(g.updated_ms)));
        Ok(out)
    }

    /// One group.
    pub fn group(&self, uid: &[u8; 32]) -> Result<Option<Group>> {
        let me = self.root();
        let Some(g) = self.group_row(uid)? else { return Ok(None) };
        let (updated_ms, read_ms, notice): (i64, i64, String) = self.store.db.query_row(
            "SELECT updated_ms, my_read_ms, notice FROM groups WHERE uid = ?1",
            params![&uid[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let admins = g.current_admins();
        let mut members = Vec::with_capacity(g.members.len());
        for m in &g.members {
            let contact: Option<(String, String)> = self
                .store
                .db
                .query_row("SELECT name, state FROM contacts WHERE root = ?1", params![&m[..]], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let sent: Option<String> = self
                .store
                .db
                .query_row("SELECT name FROM group_names WHERE root = ?1", params![&m[..]], |r| r.get(0))
                .optional()?;
            let is_contact = contact.as_ref().is_some_and(|c| c.1 == crate::ContactState::Approved.as_str());
            let name = if *m == me {
                self.name.clone()
            } else {
                contact.map(|c| c.0).filter(|n| !n.is_empty()).or(sent).unwrap_or_default()
            };
            members.push(GroupMember {
                root_hex: hex::encode(m),
                name,
                me: *m == me,
                contact: is_contact,
                admin: admins.contains(m),
                supports_admin: self.supports_group_admin(m)?,
            });
        }
        let last = self.messages(uid, 1)?.pop();
        let unread: u32 = self.store.db.query_row(
            "SELECT count(*) FROM messages WHERE conv = ?1 AND outgoing = 0 AND deleted = 0 AND hlc_ms > ?2",
            params![&uid[..], read_ms],
            |r| r.get(0),
        )?;
        Ok(Some(Group {
            uid_hex: hex::encode(uid),
            title: g.title,
            epoch: g.epoch,
            all_support_admin: members.iter().all(|m| m.supports_admin),
            members,
            left: g.left,
            removed: g.removed,
            i_admin: admins.contains(&me),
            admins: admins.iter().map(hex::encode).collect(),
            notice,
            last,
            unread,
            updated_ms,
        }))
    }

    /// Marks a group read on this device. Groups send no read notes (§4.8.3).
    pub(crate) fn mark_group_read(&mut self, uid: &[u8; 32]) -> Result<bool> {
        let newest: Option<i64> = self.store.db.query_row(
            "SELECT max(hlc_ms) FROM messages WHERE conv = ?1 AND outgoing = 0",
            params![&uid[..]],
            |r| r.get(0),
        )?;
        let Some(newest) = newest else { return Ok(false) };
        Ok(self.store.db.execute(
            "UPDATE groups SET my_read_ms = ?2 WHERE uid = ?1 AND my_read_ms < ?2",
            params![&uid[..], newest],
        )? > 0)
    }

    /// A member is in the group's current list (for delivery reports).
    pub(crate) fn is_member(&self, uid: &[u8; 32], root: &PublicKey) -> Result<bool> {
        Ok(self.group_row(uid)?.is_some_and(|g| g.members.contains(root)))
    }
}
