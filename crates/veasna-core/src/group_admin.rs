//! Group admins, invites, leaving and removal, and device capabilities (PROTOCOL §4.8.7–§4.8.10).
//!
//! The rule that takes or refuses a `group_event` lives in `veasna_proto::group_admin::judge`;
//! this module keeps what it needs (admins, claims, refusals waiting to heal, invites, the
//! capabilities of each device) and sends the notes.
//!
//! Loop safety (CODING-GUIDELINES): nothing here is sent because a note arrived, except one
//! healing rekey per refused epoch per device and the answer to an invite, which closes it.
//! Capability notes go at most once per group per epoch and per 24 hours, once per contact per
//! change, and to the own mailbox every 6 hours.

use crate::groups::{Group, Row, members_json, parse_members};
use crate::{Core, Error, Event, Result, key32};
use rand_core::{OsRng, RngCore};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use veasna_proto::body::Body;
use veasna_proto::envelope::{Kind, Opened};
use veasna_proto::group::{EpochKey, MAX_MEMBERS};
use veasna_proto::group_admin::{
    CAP_GROUP_ADMIN, CAP_GROUP_ADMIN_V2, DeviceCaps, GroupInvite, GroupInviteReply, GroupRemoved,
    HEALS_PER_DAY, INVITE_TTL_MS, REMOVED_TTL_MS, SILENT_MS, heal_delay_ms,
};
use veasna_proto::identity::{DeviceCert, PublicKey};

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;
/// Own capability notes go again after this (§4.8.10).
const CAPS_OWN_EVERY_MS: i64 = 6 * HOUR_MS;
/// At most one capability note per group in this time (§4.8.10).
const CAPS_GROUP_EVERY_MS: i64 = 24 * HOUR_MS;
const META_CAPS_OWN: &str = "caps_own_ms";

/// A stored invite received: uid, from, title, members, admins, received, expires.
type InviteInRow = (Vec<u8>, Vec<u8>, String, String, String, i64, i64);
/// A stored invite sent: uid, root, device, expires, answered.
type InviteOutRow = (Vec<u8>, Vec<u8>, Vec<u8>, i64, bool);
/// An invite due again: id, uid, root, tries.
type InviteDue = (Vec<u8>, Vec<u8>, Vec<u8>, i64);

/// An invite to a group, waiting for this account's answer (§4.8.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInviteView {
    pub group_hex: String,
    pub title: String,
    /// Who invites: an approved contact.
    pub from_hex: String,
    pub from_name: String,
    /// Members when the invite was sent (root hex), as the invite says; shown only.
    pub members: Vec<String>,
    pub admins: Vec<String>,
    pub received_ms: i64,
    pub expires_ms: i64,
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

/// Wait before an unanswered invite goes again: 1, 2, 4, 8, 16 hours, then daily (as §3.3).
fn invite_wait_ms(tries: i64) -> i64 {
    match tries {
        1..=5 => HOUR_MS << (tries - 1),
        _ => 24 * HOUR_MS,
    }
}

impl Core {
    // -----------------------------------------------------------------------------------------
    // Admins (§4.8.7)

    /// Claims an unmanaged group (§4.8.7): a rekey with the same members and title that makes
    /// this account its admin. Every member's app must support admins (§4.8.10).
    pub fn claim_group_admin(&mut self, uid: &[u8; 32], now_ms: i64) -> Result<Group> {
        let me = self.root();
        let g =
            self.group_row(uid)?.filter(|g| !g.left && g.members.contains(&me)).ok_or(Error::NotAContact)?;
        if !g.current_admins().is_empty() {
            return Err(Error::Invalid("this group already has an admin"));
        }
        let (members, title) = (g.members.clone(), g.title.clone());
        self.send_change(uid, &g, members, &title, Some(vec![me]), now_ms)?;
        self.group(uid)?.ok_or(Error::Invalid("group not stored"))
    }

    /// Makes members admins too (§4.8.7). Only an admin can.
    pub fn make_group_admins(&mut self, uid: &[u8; 32], add: &[PublicKey], now_ms: i64) -> Result<Group> {
        let g = self.group_row(uid)?.filter(|g| !g.left).ok_or(Error::NotAContact)?;
        if !g.state().in_charge(&self.root()) {
            return Err(Error::Invalid("only an admin can change this group"));
        }
        if add.iter().any(|a| !g.members.contains(a)) {
            return Err(Error::Invalid("only members can be admins"));
        }
        self.rotate_group(uid, None, None, Some(add), now_ms)
    }

    /// Takes the admin right from `who` (§4.8.7): an admin demotes another admin, or steps down
    /// when `who` is this account. They stay in the group. One admin must be left.
    pub fn remove_group_admin(&mut self, uid: &[u8; 32], who: &PublicKey, now_ms: i64) -> Result<Group> {
        let g = self.group_row(uid)?.filter(|g| !g.left).ok_or(Error::NotAContact)?;
        let st = g.state();
        if !st.in_charge(&self.root()) {
            return Err(Error::Invalid("only an admin can change this group"));
        }
        if !st.admins.contains(who) {
            return Err(Error::Invalid("they are not an admin"));
        }
        let admins: Vec<PublicKey> = st.admins.iter().filter(|a| *a != who).copied().collect();
        if admins.is_empty() {
            return Err(Error::Invalid("the last admin can't be removed; make someone else admin first"));
        }
        self.send_change(uid, &g, st.members.clone(), &st.title, Some(admins), now_ms)?;
        self.group(uid)?.ok_or(Error::Invalid("group not stored"))
    }

    /// Takes over a managed group whose admins have all been silent for 30 days (§4.8.7.1): this
    /// account becomes its admin, and the admins it replaces may take it back when they return.
    pub fn take_over_group(&mut self, uid: &[u8; 32], now_ms: i64) -> Result<Group> {
        let me = self.root();
        let g =
            self.group_row(uid)?.filter(|g| !g.left && g.members.contains(&me)).ok_or(Error::NotAContact)?;
        let st = g.state();
        if !st.managed() {
            return Err(Error::Invalid("this group has no admin: claim it instead"));
        }
        if st.in_charge(&me) {
            return Err(Error::Invalid("you are already in charge of this group"));
        }
        if !self.admins_silent(&st, now_ms)? {
            return Err(Error::Invalid("an admin was heard from in the last 30 days"));
        }
        self.send_change(uid, &g, st.members.clone(), &st.title, Some(vec![me]), now_ms)?;
        self.group(uid)?.ok_or(Error::Invalid("group not stored"))
    }

    /// Takes a group back after a takeover (§4.8.7.1): this displaced admin puts the displaced
    /// admins back as the group's admins, which ends the takeover.
    pub fn take_back_group(&mut self, uid: &[u8; 32], now_ms: i64) -> Result<Group> {
        let me = self.root();
        let g = self.group_row(uid)?.filter(|g| !g.left).ok_or(Error::NotAContact)?;
        let st = g.state();
        if !st.displaced.contains(&me) {
            return Err(Error::Invalid("nobody took this group over from you"));
        }
        let admins = st.displaced.clone();
        self.send_change(uid, &g, st.members.clone(), &st.title, Some(admins), now_ms)?;
        self.group(uid)?.ok_or(Error::Invalid("group not stored"))
    }

    /// No current admin has been heard from in [`SILENT_MS`] (§4.8.7.1).
    pub(crate) fn admins_silent(&self, st: &veasna_proto::group_admin::State, now_ms: i64) -> Result<bool> {
        for a in &st.admins {
            if now_ms - self.heard_ms(a)? < SILENT_MS {
                return Ok(false);
            }
        }
        Ok(!st.admins.is_empty())
    }

    /// Remembers that `root` signed an envelope at `hlc_ms` (its clock, at most ours).
    pub(crate) fn heard(&self, root: &PublicKey, hlc_ms: i64, now_ms: i64) -> Result<()> {
        let at = hlc_ms.min(now_ms);
        self.store.db.execute(
            "INSERT INTO heard (root, hlc_ms) VALUES (?1, ?2)
             ON CONFLICT(root) DO UPDATE SET hlc_ms = max(hlc_ms, ?2)",
            params![&root[..], at],
        )?;
        Ok(())
    }

    /// When `root` was last heard from; 0 when never. Our own root is always heard now.
    pub(crate) fn heard_ms(&self, root: &PublicKey) -> Result<i64> {
        if *root == self.root() {
            return Ok(i64::MAX / 2);
        }
        Ok(self
            .store
            .db
            .query_row("SELECT hlc_ms FROM heard WHERE root = ?1", params![&root[..]], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    }

    /// A `group_event` was refused (§4.8.7): say so, and if we are an admin, plan one healing
    /// rekey after our wait.
    pub(crate) fn refused(
        &mut self,
        k: &EpochKey,
        sender: &PublicKey,
        held: Option<&Row>,
        now_ms: i64,
    ) -> Result<()> {
        let name = self.display_name_of(sender)?;
        tracing::info!(
            "group {}: refused a change by {} for epoch {}",
            hex::encode(&k.group_uid[..4]),
            name,
            k.epoch
        );
        let notice = format!("{name} is on an older app and can't change this group. Ask them to update.");
        self.store
            .db
            .execute("UPDATE groups SET notice = ?2 WHERE uid = ?1", params![&k.group_uid[..], notice])?;
        let me = self.root();
        let Some(g) = held.filter(|g| !g.left) else { return Ok(()) };
        let mut admins = g.current_admins();
        admins.sort();
        if k.epoch > g.epoch
            && let Some(rank) = admins.iter().position(|a| *a == me)
        {
            let place = self.own_place(now_ms)?;
            self.schedule_heal(&k.group_uid, k.epoch, now_ms + heal_delay_ms(rank, place))?;
        }
        Ok(())
    }

    /// Plans one plain rekey after `epoch` (at most one per epoch, and 3 per group a day, §4.8.7).
    pub(crate) fn schedule_heal(&self, uid: &[u8; 32], epoch: u64, due_ms: i64) -> Result<()> {
        self.store.db.execute(
            "INSERT OR IGNORE INTO group_heals (uid, epoch, due_ms) VALUES (?1, ?2, ?3)",
            params![&uid[..], epoch as i64, due_ms],
        )?;
        Ok(())
    }

    /// This device's place among the account's devices, sorted by signing key.
    pub(crate) fn own_place(&self, now_ms: i64) -> Result<usize> {
        let mine = self.cert().device_sign_pub;
        let mut keys: Vec<PublicKey> =
            self.devices_of(&self.root(), now_ms)?.iter().map(|c| c.device_sign_pub).collect();
        if !keys.contains(&mine) {
            keys.push(mine);
        }
        keys.sort();
        Ok(keys.iter().position(|k| *k == mine).unwrap_or(0))
    }

    /// Sends the healing rekeys that are due, unless a later epoch arrived meanwhile.
    fn run_heals(&mut self, now_ms: i64) -> Result<usize> {
        let due: Vec<(Vec<u8>, i64)> = {
            let mut st = self
                .store
                .db
                .prepare("SELECT uid, epoch FROM group_heals WHERE done = 0 AND due_ms <= ?1")?;
            st.query_map(params![now_ms], |r| Ok((r.get(0)?, r.get(1)?)))?.filter_map(|r| r.ok()).collect()
        };
        let mut sent = 0;
        for (uid, epoch) in due {
            let uid = key32(&uid)?;
            self.store.db.execute(
                "UPDATE group_heals SET done = 1 WHERE uid = ?1 AND epoch = ?2",
                params![&uid[..], epoch],
            )?;
            let epoch = epoch as u64;
            let Some(g) = self.group_row(&uid)?.filter(|g| !g.left && g.members.contains(&self.root()))
            else {
                continue;
            };
            if self.highest_epoch(&uid)? > epoch {
                continue;
            }
            // At most 3 a day per group, whatever the reason (§4.8.7).
            let today: i64 = self.store.db.query_row(
                "SELECT count(*) FROM group_heals WHERE uid = ?1 AND sent_ms > ?2",
                params![&uid[..], now_ms - DAY_MS],
                |r| r.get(0),
            )?;
            if today >= HEALS_PER_DAY as i64 {
                tracing::info!("group {}: healing rekey skipped, 3 sent today", hex::encode(&uid[..4]));
                continue;
            }
            // A plain rekey: what we hold, nothing changed.
            let st = g.state();
            let admins = st.managed().then(|| st.admins.clone());
            self.send_change_after(&uid, &g, st.members.clone(), &st.title, admins, epoch, now_ms)?;
            self.store.db.execute(
                "UPDATE group_heals SET sent_ms = ?3 WHERE uid = ?1 AND epoch = ?2",
                params![&uid[..], epoch as i64, now_ms],
            )?;
            sent += 1;
        }
        Ok(sent)
    }

    pub(crate) fn display_name_of(&self, root: &PublicKey) -> Result<String> {
        let contact: Option<String> = self
            .store
            .db
            .query_row("SELECT name FROM contacts WHERE root = ?1", params![&root[..]], |r| r.get(0))
            .optional()?;
        let sent: Option<String> = self
            .store
            .db
            .query_row("SELECT name FROM group_names WHERE root = ?1", params![&root[..]], |r| r.get(0))
            .optional()?;
        Ok(contact
            .filter(|n| !n.is_empty())
            .or(sent)
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("Member {}", &hex::encode(root)[..8])))
    }

    // -----------------------------------------------------------------------------------------
    // Leaving and removal (§4.8.9)

    /// Tells `root` that its account is no longer in the group, in a `group_event` envelope to its
    /// mailbox (§4.8.9). `left`: our own leave, told to our other devices.
    pub(crate) fn send_removed(
        &mut self,
        uid: &[u8; 32],
        root: &PublicKey,
        epoch: u64,
        left: bool,
        now_ms: i64,
    ) -> Result<()> {
        if self.devices_of(root, now_ms)?.is_empty() && *root != self.root() {
            return Ok(());
        }
        let note = GroupRemoved { v: 1, group_uid_hex: hex::encode(uid), epoch, left };
        let body = Body { group_removed: Some(note), ..Body::default() };
        self.hand_out_one(uid, root, &body.to_json(), REMOVED_TTL_MS, now_ms)
    }

    /// A `group_removed` note (§4.8.9): from an admin of the epoch we hold, or from our own
    /// account, for a later epoch.
    pub(crate) fn take_group_removed(&mut self, opened: &Opened, r: &GroupRemoved) -> Result<Event> {
        let uid = r.group()?;
        if uid != opened.conv_uid {
            return Ok(Event::Ignored);
        }
        let sender = opened.sender_cert.user_root_pub;
        let me = self.root();
        let Some(g) = self.group_row(&uid)? else { return Ok(Event::Ignored) };
        if r.epoch <= g.epoch || (sender != me && !g.current_admins().contains(&sender)) {
            return Ok(Event::Ignored);
        }
        let removed = sender != me && !r.left;
        self.store
            .db
            .execute("UPDATE groups SET left = 1, removed = ?2 WHERE uid = ?1", params![&uid[..], removed])?;
        Ok(Event::GroupChanged { group_hex: hex::encode(uid) })
    }

    // -----------------------------------------------------------------------------------------
    // Invites (§4.8.8)

    /// Invites an approved contact into a group this account is an admin of. They are added
    /// only when they accept; no key goes out before that.
    pub fn invite_to_group(&mut self, uid: &[u8; 32], who: &PublicKey, now_ms: i64) -> Result<()> {
        let me = self.root();
        let g = self.group_row(uid)?.filter(|g| !g.left).ok_or(Error::NotAContact)?;
        if !g.current_admins().contains(&me) {
            return Err(Error::Invalid("only an admin can invite"));
        }
        if g.members.contains(who) {
            return Err(Error::Invalid("already in the group"));
        }
        if g.members.len() >= MAX_MEMBERS {
            return Err(Error::Invalid("a group has at most 50 members"));
        }
        if !self.is_approved(who)? || *who == me {
            return Err(Error::NotAContact);
        }
        if self.devices_of(who, now_ms)?.is_empty() {
            return Err(Error::Invalid("a member has no known device yet"));
        }
        let id = random32();
        self.store.db.execute(
            "INSERT INTO group_invites_out (invite_id, uid, root, dev, sent_ms, expires_ms, next_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &id[..],
                &uid[..],
                &who[..],
                &self.cert().device_sign_pub[..],
                now_ms,
                now_ms + INVITE_TTL_MS,
                now_ms + invite_wait_ms(1)
            ],
        )?;
        self.send_invite(&id, uid, who, &g, now_ms)
    }

    fn send_invite(
        &mut self,
        id: &[u8; 32],
        uid: &[u8; 32],
        who: &PublicKey,
        g: &Row,
        now_ms: i64,
    ) -> Result<()> {
        let inv = GroupInvite {
            v: 1,
            invite_id: hex::encode(id),
            group_uid_hex: hex::encode(uid),
            title: g.title.clone(),
            epoch: g.epoch,
            members_hex: g.members.iter().map(hex::encode).collect(),
            admins_hex: g.current_admins().iter().map(hex::encode).collect(),
        };
        let body = Body::note(|b| b.group_invite = Some(inv));
        self.send_ttl(who, Kind::Edit, &body, INVITE_TTL_MS, now_ms)?;
        Ok(())
    }

    /// Invites waiting for this account's answer, newest first.
    pub fn group_invites(&self, now_ms: i64) -> Result<Vec<GroupInviteView>> {
        let rows: Vec<InviteInRow> = {
            let mut st = self.store.db.prepare(
                "SELECT uid, from_root, title, members, admins, received_ms, expires_ms FROM group_invites_in
                 WHERE expires_ms > ?1 ORDER BY received_ms DESC",
            )?;
            st.query_map(params![now_ms], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
            })?
            .filter_map(|r| r.ok())
            .collect()
        };
        let mut out = Vec::new();
        for (uid, from, title, members, admins, received_ms, expires_ms) in rows {
            let from = key32(&from)?;
            out.push(GroupInviteView {
                group_hex: hex::encode(uid),
                title,
                from_hex: hex::encode(from),
                from_name: self.display_name_of(&from)?,
                members: parse_members(&members).iter().map(hex::encode).collect(),
                admins: parse_members(&admins).iter().map(hex::encode).collect(),
                received_ms,
                expires_ms,
            });
        }
        Ok(out)
    }

    /// Accepts or declines the invite to `uid` (§4.8.8). Either answer closes it. Accepting asks
    /// the inviter to add us; the key comes with that.
    pub fn answer_group_invite(&mut self, uid: &[u8; 32], accept: bool, now_ms: i64) -> Result<()> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .store
            .db
            .query_row(
                "SELECT invite_id, from_root FROM group_invites_in WHERE uid = ?1",
                params![&uid[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((id, from)) = row else { return Err(Error::Invalid("this invite is gone")) };
        let from = key32(&from)?;
        self.close_invite_in(uid, &id, now_ms)?;
        if self.is_approved(&from)? {
            let reply = GroupInviteReply {
                v: 1,
                invite_id: hex::encode(&id),
                group_uid_hex: hex::encode(uid),
                accept,
            };
            // To the inviter's devices, and (as every 1:1 envelope) to our own other devices.
            self.send_ttl(
                &from,
                Kind::Edit,
                &Body::note(|b| b.group_invite_reply = Some(reply)),
                INVITE_TTL_MS,
                now_ms,
            )?;
        }
        Ok(())
    }

    fn close_invite_in(&self, uid: &[u8; 32], id: &[u8], now_ms: i64) -> Result<()> {
        self.store.db.execute("DELETE FROM group_invites_in WHERE uid = ?1", params![&uid[..]])?;
        self.store.db.execute(
            "INSERT OR IGNORE INTO group_invites_closed (invite_id, closed_ms) VALUES (?1, ?2)",
            params![id, now_ms],
        )?;
        Ok(())
    }

    /// A `group_invite` note. From an approved contact: show it. Our own copy (from another of our
    /// devices, to `peer`): remember that it was sent, so an answer closes it here too.
    pub(crate) fn take_group_invite(
        &mut self,
        opened: &Opened,
        peer: &PublicKey,
        inv: &GroupInvite,
        now_ms: i64,
    ) -> Result<Event> {
        let (uid, id) = inv.ids()?;
        let sender = opened.sender_cert.user_root_pub;
        let expires = opened.hlc_ms.saturating_add(INVITE_TTL_MS);
        if sender == self.root() {
            self.store.db.execute(
                "INSERT OR IGNORE INTO group_invites_out (invite_id, uid, root, dev, sent_ms, expires_ms, next_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![&id[..], &uid[..], &peer[..], &opened.sender_cert.device_sign_pub[..], opened.hlc_ms, expires],
            )?;
            return Ok(Event::Ignored);
        }
        let closed: Option<i64> = self
            .store
            .db
            .query_row("SELECT 1 FROM group_invites_closed WHERE invite_id = ?1", params![&id[..]], |r| {
                r.get(0)
            })
            .optional()?;
        if closed.is_some() || expires <= now_ms || self.is_group(&uid)? {
            return Ok(Event::Ignored);
        }
        let members: Vec<PublicKey> = inv
            .members_hex
            .iter()
            .take(MAX_MEMBERS)
            .filter_map(|h| hex::decode(h).ok().and_then(|b| key32(&b).ok()))
            .collect();
        let admins: Vec<PublicKey> = inv
            .admins_hex
            .iter()
            .take(MAX_MEMBERS)
            .filter_map(|h| hex::decode(h).ok().and_then(|b| key32(&b).ok()))
            .collect();
        let title: String = inv.title.chars().take(veasna_proto::group::MAX_TITLE).collect();
        // One invite waits per group: a newer one replaces the older.
        self.store.db.execute(
            "INSERT INTO group_invites_in (uid, invite_id, from_root, title, members, admins, received_ms, expires_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(uid) DO UPDATE SET invite_id = ?2, from_root = ?3, title = ?4, members = ?5, admins = ?6,
             received_ms = ?7, expires_ms = ?8",
            params![&uid[..], &id[..], &sender[..], title, members_json(&members), members_json(&admins), now_ms, expires],
        )?;
        Ok(Event::GroupInvite { group_hex: hex::encode(uid), from_hex: hex::encode(sender), title })
    }

    /// A `group_invite_reply` note. From the invited contact: on the device that sent the invite,
    /// an accept adds them with one rekey. Our own answer from another device: close the invite.
    pub(crate) fn take_group_invite_reply(
        &mut self,
        opened: &Opened,
        r: &GroupInviteReply,
        now_ms: i64,
    ) -> Result<Event> {
        let (uid, id) = r.ids()?;
        let sender = opened.sender_cert.user_root_pub;
        let me = self.root();
        if sender == me {
            self.close_invite_in(&uid, &id, now_ms)?;
            return Ok(Event::GroupChanged { group_hex: hex::encode(uid) });
        }
        let row: Option<InviteOutRow> = self
            .store
            .db
            .query_row(
                "SELECT uid, root, dev, expires_ms, answered FROM group_invites_out WHERE invite_id = ?1",
                params![&id[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((row_uid, root, dev, expires, answered)) = row else { return Ok(Event::Ignored) };
        if row_uid != uid || root != sender || answered || expires <= now_ms {
            return Ok(Event::Ignored);
        }
        self.store
            .db
            .execute("UPDATE group_invites_out SET answered = 1 WHERE invite_id = ?1", params![&id[..]])?;
        if !r.accept || dev != self.cert().device_sign_pub {
            return Ok(Event::Ignored);
        }
        let Some(g) = self.group_row(&uid)?.filter(|g| !g.left) else { return Ok(Event::Ignored) };
        if !g.current_admins().contains(&me) || g.members.len() >= MAX_MEMBERS || g.members.contains(&sender)
        {
            return Ok(Event::Ignored);
        }
        let mut list = g.members.clone();
        list.push(sender);
        self.rotate_group(&uid, None, Some(&list), None, now_ms)?;
        Ok(Event::GroupChanged { group_hex: hex::encode(uid) })
    }

    /// Unanswered invites from this device go again, with the same id, until they expire.
    fn resend_invites(&mut self, now_ms: i64) -> Result<usize> {
        let mine = self.cert().device_sign_pub;
        let due: Vec<InviteDue> = {
            let mut st = self.store.db.prepare(
                "SELECT invite_id, uid, root, tries FROM group_invites_out
                 WHERE dev = ?1 AND answered = 0 AND expires_ms > ?2 AND next_ms <= ?2",
            )?;
            st.query_map(params![&mine[..], now_ms], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .filter_map(|r| r.ok())
                .collect()
        };
        let mut n = 0;
        for (id, uid, root, tries) in due {
            let (id, uid, root) = (key32(&id)?, key32(&uid)?, key32(&root)?);
            self.store.db.execute(
                "UPDATE group_invites_out SET tries = ?2, next_ms = ?3 WHERE invite_id = ?1",
                params![&id[..], tries + 1, now_ms + invite_wait_ms(tries + 1)],
            )?;
            let Some(g) = self.group_row(&uid)?.filter(|g| !g.left && !g.members.contains(&root)) else {
                continue;
            };
            if self.is_approved(&root)? {
                self.send_invite(&id, &uid, &root, &g, now_ms)?;
                n += 1;
            }
        }
        self.store.db.execute(
            "DELETE FROM group_invites_out WHERE expires_ms <= ?1",
            params![now_ms - INVITE_TTL_MS],
        )?;
        self.store.db.execute("DELETE FROM group_invites_in WHERE expires_ms <= ?1", params![now_ms])?;
        self.store.db.execute(
            "DELETE FROM group_invites_closed WHERE closed_ms <= ?1",
            params![now_ms - 2 * INVITE_TTL_MS],
        )?;
        Ok(n)
    }

    // -----------------------------------------------------------------------------------------
    // Device capabilities (§4.8.10)

    /// Keeps a device's capabilities, newest note (by `hlc_ms`) per device. The caller has checked
    /// that the sender may be kept: our own root, an approved contact, or a group member.
    pub(crate) fn take_caps(&mut self, cert: &DeviceCert, c: &DeviceCaps, hlc_ms: i64) -> Result<()> {
        if c.v != 1 {
            return Ok(());
        }
        let names = serde_json::to_string(&c.names()).unwrap_or_else(|_| "[]".into());
        self.store.db.execute(
            "INSERT INTO device_caps (device_sign, root, caps, hlc_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(device_sign) DO UPDATE SET caps = ?3, hlc_ms = ?4 WHERE ?4 > device_caps.hlc_ms",
            params![&cert.device_sign_pub[..], &cert.user_root_pub[..], names, hlc_ms],
        )?;
        Ok(())
    }

    /// A member supports group admins when every device certificate we hold for their root (at
    /// least one, revoked ones aside) has `group_admin` (§4.8.10). This device always does.
    pub(crate) fn supports_group_admin(&self, root: &PublicKey) -> Result<bool> {
        self.supports_cap(root, CAP_GROUP_ADMIN)
    }

    /// [`Core::supports_group_admin`] for `group_admin_v2`.
    pub(crate) fn supports_group_admin_v2(&self, root: &PublicKey) -> Result<bool> {
        self.supports_cap(root, CAP_GROUP_ADMIN_V2)
    }

    fn supports_cap(&self, root: &PublicKey, cap: &str) -> Result<bool> {
        let revs = {
            let mut st = self.store.db.prepare("SELECT raw FROM revocations WHERE root = ?1")?;
            let rows = st.query_map(params![&root[..]], |r| r.get::<_, Vec<u8>>(0))?;
            rows.filter_map(|r| r.ok())
                .filter_map(|raw| veasna_proto::identity::Revocation::verify(&raw).ok())
                .collect::<Vec<_>>()
        };
        let certs: Vec<DeviceCert> = {
            let mut st = self.store.db.prepare("SELECT cert FROM devices WHERE root = ?1")?;
            let rows = st.query_map(params![&root[..]], |r| r.get::<_, Vec<u8>>(0))?;
            rows.filter_map(|r| r.ok()).filter_map(|raw| DeviceCert::parse(&raw).ok()).collect()
        };
        let mine = self.cert().device_sign_pub;
        let mut any = *root == self.root();
        for c in certs.iter().filter(|c| !revs.iter().any(|r| r.revokes(c))) {
            if c.device_sign_pub == mine {
                continue;
            }
            any = true;
            let caps: Option<String> = self
                .store
                .db
                .query_row(
                    "SELECT caps FROM device_caps WHERE device_sign = ?1",
                    params![&c.device_sign_pub[..]],
                    |r| r.get(0),
                )
                .optional()?;
            let has = caps
                .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
                .is_some_and(|v| v.iter().any(|n| n == cap));
            if !has {
                return Ok(false);
            }
        }
        Ok(any)
    }

    fn caps_note() -> Body {
        Body::note(|b| b.device_caps = Some(DeviceCaps::ours()))
    }

    /// Sends this device's capabilities where they are due (§4.8.10): the own mailbox every 6 h,
    /// each approved contact once per change (ours, or a new device of theirs), and each group at
    /// most once per epoch and per 24 h.
    fn send_caps(&mut self, now_ms: i64) -> Result<usize> {
        let mut n = 0;
        let ours = serde_json::to_string(&DeviceCaps::ours().names()).unwrap_or_default();
        let last = self.store_meta_i64(META_CAPS_OWN)?;
        if last == 0 || now_ms - last >= CAPS_OWN_EVERY_MS || now_ms < last {
            self.send_own(&Self::caps_note(), now_ms)?;
            self.set_store_meta_i64(META_CAPS_OWN, now_ms)?;
            n += 1;
        }
        for root in self.approved_roots()? {
            let devices = self.devices_of(&root, now_ms)?.len() as i64;
            if devices == 0 {
                continue;
            }
            let sent: Option<(i64, String)> = self
                .store
                .db
                .query_row(
                    "SELECT devices, caps FROM caps_sent_contact WHERE root = ?1",
                    params![&root[..]],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if sent.as_ref().is_some_and(|(d, c)| *d >= devices && *c == ours) {
                continue;
            }
            self.send(&root, Kind::Edit, &Self::caps_note(), false, now_ms)?;
            self.store.db.execute(
                "INSERT INTO caps_sent_contact (root, devices, caps) VALUES (?1, ?2, ?3)
                 ON CONFLICT(root) DO UPDATE SET devices = ?2, caps = ?3",
                params![&root[..], devices, ours],
            )?;
            n += 1;
        }
        let me = self.root();
        let groups: Vec<(Vec<u8>, i64)> = {
            let mut st = self.store.db.prepare("SELECT uid, epoch FROM groups WHERE left = 0")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.filter_map(|r| r.ok()).collect()
        };
        for (uid, epoch) in groups {
            let uid = key32(&uid)?;
            if !self.is_group(&uid)? {
                continue;
            }
            let _ = me;
            let sent: Option<(i64, i64)> = self
                .store
                .db
                .query_row(
                    "SELECT epoch, at_ms FROM caps_sent_group WHERE uid = ?1",
                    params![&uid[..]],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let due = match sent {
                None => true,
                Some((e, at)) => e < epoch && (now_ms - at >= CAPS_GROUP_EVERY_MS || now_ms < at),
            };
            if !due {
                continue;
            }
            self.send_group(&uid, Kind::Edit, &Self::caps_note(), false, now_ms)?;
            self.store.db.execute(
                "INSERT INTO caps_sent_group (uid, epoch, at_ms) VALUES (?1, ?2, ?3)
                 ON CONFLICT(uid) DO UPDATE SET epoch = ?2, at_ms = ?3",
                params![&uid[..], epoch, now_ms],
            )?;
            n += 1;
        }
        Ok(n)
    }

    /// Group work on a timer: healing rekeys, invites going again, capability notes. Call it every
    /// round; it sends nothing when nothing is due.
    pub fn run_group_tasks(&mut self, now_ms: i64) -> Result<usize> {
        let a = self.run_heals(now_ms)?;
        let b = self.resend_invites(now_ms)?;
        let c = self.send_caps(now_ms)?;
        Ok(a + b + c)
    }
}

#[cfg(test)]
mod tests {
    use crate::{Core, Event, Store};
    use rusqlite::params;

    const T0: i64 = 1_767_225_600_000;
    const MIN: i64 = 60_000;

    fn core(name: &str) -> Core {
        Core::create(Store::open(":memory:", &[7; 32]).expect("store"), name, T0).expect("account")
    }

    /// Delivers everything due from `from` to `to`; returns the events and how many envelopes went.
    fn carry(from: &mut Core, to: &mut Core, now: i64) -> (Vec<Event>, usize) {
        let mut events = Vec::new();
        let mut n = 0;
        for o in from.due(now).expect("due") {
            if o.device_sign_pub != to.cert().device_sign_pub {
                continue;
            }
            let mut ids = Vec::new();
            for e in &o.envelopes {
                if let Ok(ev) = to.receive(e, now) {
                    events.push(ev);
                }
                ids.push(e.id.clone());
                n += 1;
            }
            from.delivered(&o.device_sign_pub, &ids).expect("delivered");
        }
        (events, n)
    }

    /// Carries between every pair until nothing is due; returns how many envelopes went.
    fn settle(all: &mut [&mut Core], now: i64) -> usize {
        let mut total = 0;
        for _ in 0..10 {
            let mut round = 0;
            for i in 0..all.len() {
                for j in 0..all.len() {
                    if i != j {
                        let (a, b) = if i < j {
                            let (l, r) = all.split_at_mut(j);
                            (&mut *l[i], &mut *r[0])
                        } else {
                            let (l, r) = all.split_at_mut(i);
                            (&mut *r[0], &mut *l[j])
                        };
                        round += carry(a, b, now).1;
                    }
                }
            }
            total += round;
            if round == 0 {
                return total;
            }
        }
        panic!("still sending after 10 rounds");
    }

    fn befriend(a: &mut Core, b: &mut Core, t: i64) {
        let link = b.card_link("", &[], t).expect("link");
        a.add_contact(&link, "", t).expect("add");
        carry(a, b, t + 1);
        b.accept_contact(&a.root(), t + 2).expect("accept");
        carry(b, a, t + 3);
        carry(a, b, t + 4);
    }

    fn uid_of(hex_uid: &str) -> [u8; 32] {
        hex::decode(hex_uid).expect("hex").try_into().expect("32")
    }

    #[test]
    fn admins_invites_and_leaving() {
        let (mut a, mut b, mut c, mut d) = (core("Alice"), core("Bob"), core("Chan"), core("Dara"));
        befriend(&mut a, &mut b, T0);
        befriend(&mut a, &mut c, T0 + 10);
        befriend(&mut a, &mut d, T0 + 20);
        let g = a.create_group("Trip", &[b.root(), c.root()], T0 + 30).expect("group");
        let uid = uid_of(&g.uid_hex);
        assert!(g.i_admin && g.admins == vec![hex::encode(a.root())]);
        let t = T0 + 40;
        settle(&mut [&mut a, &mut b, &mut c, &mut d], t);
        let bg = b.group(&uid).expect("g").expect("g");
        assert_eq!(bg.admins, vec![hex::encode(a.root())], "the creator is admin everywhere");
        assert!(!bg.i_admin);
        // A member can't change a managed group.
        assert!(b.update_group(&uid, Some("Mine"), None, t).is_err());
        assert!(b.invite_to_group(&uid, &a.root(), t).is_err());
        // Capabilities: nobody's are known before the notes go.
        assert!(!a.group_at(&uid, t + 1).expect("g").expect("g").all_support_admin);
        for x in [&mut a, &mut b, &mut c, &mut d] {
            x.run_group_tasks(t + 1).expect("tasks");
        }
        settle(&mut [&mut a, &mut b, &mut c, &mut d], t + 2);
        assert!(a.group_at(&uid, t + 2).expect("g").expect("g").all_support_admin);
        assert!(b.group_at(&uid, t + 2).expect("g").expect("g").all_support_admin);

        // Alice invites Dara; nothing is applied until Dara accepts.
        a.invite_to_group(&uid, &d.root(), t + 10).expect("invite");
        let (ev, _) = carry(&mut a, &mut d, t + 11);
        assert!(ev.iter().any(|e| matches!(e, Event::GroupInvite { .. })), "{ev:?}");
        let inv = d.group_invites(t + 11).expect("invites");
        assert_eq!((inv.len(), inv[0].title.as_str(), inv[0].from_name.as_str()), (1, "Trip", "Alice"));
        assert!(!d.is_group(&uid).expect("d"));
        d.answer_group_invite(&uid, true, t + 12).expect("accept");
        assert!(d.group_invites(t + 12).expect("i").is_empty());
        carry(&mut d, &mut a, t + 13);
        let ag = a.group(&uid).expect("g").expect("g");
        assert_eq!((ag.epoch, ag.members.len()), (2, 4));
        settle(&mut [&mut a, &mut b, &mut c, &mut d], t + 14);
        assert!(d.is_group(&uid).expect("d"));
        assert_eq!(d.group(&uid).expect("g").expect("g").admins, vec![hex::encode(a.root())]);
        // The same answer again changes nothing.
        assert!(d.answer_group_invite(&uid, true, t + 15).is_err());

        // The last admin can't leave; once Bob is admin too, Alice can.
        assert!(a.leave_group(&uid, t + 20).is_err());
        a.make_group_admins(&uid, &[b.root()], t + 21).expect("admin");
        settle(&mut [&mut a, &mut b, &mut c, &mut d], t + 22);
        assert!(b.group(&uid).expect("g").expect("g").i_admin);
        a.leave_group(&uid, t + 23).expect("leave");
        settle(&mut [&mut a, &mut b, &mut c, &mut d], t + 24);
        let bg = b.group(&uid).expect("g").expect("g");
        assert_eq!(bg.admins, vec![hex::encode(b.root())]);
        assert_eq!(bg.members.len(), 3);
        assert!(!a.is_group(&uid).expect("a"));
        // Bob, now the admin, takes Chan out: Chan is told.
        b.update_group(&uid, None, Some(&[b.root(), d.root()]), t + 30).expect("remove chan");
        settle(&mut [&mut a, &mut b, &mut c, &mut d], t + 31);
        let cg = c.group(&uid).expect("g").expect("g");
        assert!(cg.removed && cg.left);
    }

    #[test]
    fn a_refused_change_heals_with_one_rekey() {
        let (mut a, mut b, mut c) = (core("Alice"), core("Bob"), core("Chan"));
        befriend(&mut a, &mut b, T0);
        befriend(&mut a, &mut c, T0 + 10);
        let g = a.create_group("Trip", &[b.root(), c.root()], T0 + 20).expect("group");
        let uid = uid_of(&g.uid_hex);
        let t = T0 + 30;
        settle(&mut [&mut a, &mut b, &mut c], t);
        // Bob's app is from before admins: it thinks anyone may rename.
        b.store
            .db
            .execute("UPDATE groups SET admins = '[]' WHERE uid = ?1", params![&uid[..]])
            .expect("old app");
        b.update_group(&uid, Some("Bob's"), None, t + 1).expect("old app renames");
        settle(&mut [&mut a, &mut b, &mut c], t + 2);
        let ag = a.group(&uid).expect("g").expect("g");
        assert_eq!((ag.title.as_str(), ag.epoch), ("Trip", 1), "refused by Alice");
        assert!(ag.notice.contains("Bob"), "{}", ag.notice);
        assert_eq!(c.group(&uid).expect("g").expect("g").title, "Trip", "refused by Chan too");
        // Alice is the only admin: her wait is 0, so the healing rekey goes at once.
        assert!(a.run_group_tasks(t + 3).expect("tasks") >= 1);
        settle(&mut [&mut a, &mut b, &mut c], t + 4);
        let epochs: Vec<u64> =
            [&a, &b, &c].iter().map(|x| x.group(&uid).expect("g").expect("g").epoch).collect();
        assert_eq!(epochs, vec![3, 3, 3], "everyone on one key after epoch 2");
        assert_eq!(b.group(&uid).expect("g").expect("g").title, "Trip");
        assert!(a.group(&uid).expect("g").expect("g").notice.is_empty());
        // At most one heal per refused epoch: nothing more goes.
        assert_eq!(a.run_heals(t + 10 * MIN).expect("heals"), 0);
    }

    #[test]
    fn group_notes_settle() {
        // Loop check: after the first round of capability notes, running the timers again for a
        // day sends nothing new, and carrying everything stops.
        let (mut a, mut b, mut c) = (core("Alice"), core("Bob"), core("Chan"));
        befriend(&mut a, &mut b, T0);
        befriend(&mut a, &mut c, T0 + 10);
        a.create_group("Trip", &[b.root(), c.root()], T0 + 20).expect("group");
        let mut t = T0 + 30;
        settle(&mut [&mut a, &mut b, &mut c], t);
        for x in [&mut a, &mut b, &mut c] {
            x.run_group_tasks(t).expect("tasks");
        }
        settle(&mut [&mut a, &mut b, &mut c], t + 1);
        let mut sent = 0;
        for _ in 0..12 {
            t += 2 * 60 * MIN;
            for x in [&mut a, &mut b, &mut c] {
                sent += x.run_group_tasks(t).expect("tasks");
            }
            settle(&mut [&mut a, &mut b, &mut c], t + 1);
        }
        // Only the own-mailbox note every 6 hours per device: 3 devices × 4 in 24 h.
        assert_eq!(sent, 12);
    }

    /// Alice, Bob and Chan, friends with each other, in a group Alice made, with every device's
    /// capabilities known.
    fn three(t: i64) -> (Core, Core, Core, [u8; 32]) {
        let (mut a, mut b, mut c) = (core("Alice"), core("Bob"), core("Chan"));
        befriend(&mut a, &mut b, T0);
        befriend(&mut a, &mut c, T0 + 10);
        befriend(&mut b, &mut c, T0 + 20);
        let g = a.create_group("Trip", &[b.root(), c.root()], T0 + 30).expect("group");
        let uid = uid_of(&g.uid_hex);
        settle(&mut [&mut a, &mut b, &mut c], t);
        for x in [&mut a, &mut b, &mut c] {
            x.run_group_tasks(t + 1).expect("tasks");
        }
        settle(&mut [&mut a, &mut b, &mut c], t + 2);
        (a, b, c, uid)
    }

    fn view(x: &Core, uid: &[u8; 32], t: i64) -> crate::groups::Group {
        x.group_at(uid, t).expect("g").expect("g")
    }

    #[test]
    fn demote_step_down_and_the_last_admin() {
        let t = T0 + 100;
        let (mut a, mut b, mut c, uid) = three(t);
        assert!(view(&a, &uid, t + 3).all_support_admin_v2);
        // The last admin can't be removed or step down.
        assert!(a.remove_group_admin(&uid, &a.root(), t + 3).is_err());
        a.make_group_admins(&uid, &[b.root()], t + 4).expect("bob admin");
        settle(&mut [&mut a, &mut b, &mut c], t + 5);
        // Bob demotes Alice: she stays a member.
        b.remove_group_admin(&uid, &a.root(), t + 6).expect("demote");
        settle(&mut [&mut a, &mut b, &mut c], t + 7);
        for x in [&a, &b, &c] {
            let g = view(x, &uid, t + 8);
            assert_eq!((g.admins.clone(), g.members.len()), (vec![hex::encode(b.root())], 3));
        }
        // Chan (a member) can't demote; Bob can't remove the last admin, himself.
        assert!(c.remove_group_admin(&uid, &b.root(), t + 9).is_err());
        assert!(b.remove_group_admin(&uid, &b.root(), t + 9).is_err());
        // Bob makes Chan admin and steps down.
        b.make_group_admins(&uid, &[c.root()], t + 10).expect("chan admin");
        settle(&mut [&mut a, &mut b, &mut c], t + 11);
        b.remove_group_admin(&uid, &b.root(), t + 12).expect("step down");
        settle(&mut [&mut a, &mut b, &mut c], t + 13);
        for x in [&a, &b, &c] {
            assert_eq!(view(x, &uid, t + 14).admins, vec![hex::encode(c.root())]);
        }
    }

    /// Alice and Bob, both admins, demote each other at the same moment. Whatever order the events
    /// arrive in, every device ends with the same admin (the lower root), on one key, and the
    /// healing stops.
    #[test]
    fn crossing_demotes_settle_in_both_orders() {
        for a_first in [true, false] {
            let t = T0 + 100;
            let (mut a, mut b, mut c, uid) = three(t);
            a.make_group_admins(&uid, &[b.root()], t + 3).expect("bob admin");
            settle(&mut [&mut a, &mut b, &mut c], t + 4);
            a.remove_group_admin(&uid, &b.root(), t + 5).expect("a demotes b");
            b.remove_group_admin(&uid, &a.root(), t + 5).expect("b demotes a");
            // Chan gets them in one order, then everything is carried.
            if a_first {
                carry(&mut a, &mut c, t + 6);
                carry(&mut b, &mut c, t + 6);
            } else {
                carry(&mut b, &mut c, t + 6);
                carry(&mut a, &mut c, t + 6);
            }
            settle(&mut [&mut a, &mut b, &mut c], t + 7);
            let lower = a.root().min(b.root());
            for x in [&a, &b, &c] {
                assert_eq!(view(x, &uid, t + 8).admins, vec![hex::encode(lower)], "a_first={a_first}");
            }
            let loser = if lower == a.root() { &b } else { &a };
            assert!(
                view(loser, &uid, t + 8).notice.contains("crossed"),
                "{}",
                view(loser, &uid, t + 8).notice
            );
            // The loser heals with one plain rekey; after that, nothing more goes for a day.
            let mut sent = 0;
            for step in 1..=24 {
                let now = t + 8 + step * 60 * MIN;
                for x in [&mut a, &mut b, &mut c] {
                    sent += x.run_heals(now).expect("heals");
                }
                settle(&mut [&mut a, &mut b, &mut c], now + 1);
            }
            assert_eq!(sent, 1, "one healing rekey, a_first={a_first}");
            let epochs: Vec<u64> = [&a, &b, &c].iter().map(|x| view(x, &uid, t).epoch).collect();
            assert!(epochs.iter().all(|e| *e == epochs[0]), "{epochs:?}");
            let keys: Vec<Vec<u8>> = [&a, &b, &c]
                .iter()
                .map(|x| {
                    x.store
                        .db
                        .query_row(
                            "SELECT key FROM group_keys WHERE uid = ?1 AND epoch = ?2",
                            params![&uid[..], epochs[0] as i64],
                            |r| r.get(0),
                        )
                        .expect("key")
                })
                .collect();
            assert!(keys.iter().all(|k| *k == keys[0]), "one key for the newest epoch");
        }
    }

    #[test]
    fn takeover_after_silence_and_take_back() {
        let t = T0 + 100;
        let (mut a, mut b, mut c, uid) = three(t);
        // Alice was heard just now: no takeover.
        assert!(!view(&c, &uid, t + 3).can_take_over);
        assert!(c.take_over_group(&uid, t + 3).is_err());
        // 31 days of silence from Alice.
        let later = t + 31 * 24 * 60 * MIN;
        assert!(view(&c, &uid, later).can_take_over);
        c.take_over_group(&uid, later).expect("take over");
        // Alice is away: only Bob gets it.
        carry(&mut c, &mut b, later + 1);
        let bg = view(&b, &uid, later + 2);
        assert_eq!(
            (bg.admins.clone(), bg.displaced.clone()),
            (vec![hex::encode(c.root())], vec![hex::encode(a.root())])
        );
        // Chan can't take Alice out while she is displaced.
        assert!(c.update_group(&uid, None, Some(&[b.root(), c.root()]), later + 3).is_err());
        // Alice comes back, sees it, and takes it back.
        settle(&mut [&mut a, &mut b, &mut c], later + 4);
        let ag = view(&a, &uid, later + 5);
        assert!(ag.i_displaced && !ag.i_admin);
        a.take_back_group(&uid, later + 6).expect("take back");
        settle(&mut [&mut a, &mut b, &mut c], later + 7);
        for x in [&a, &b, &c] {
            let g = view(x, &uid, later + 8);
            assert_eq!((g.admins.clone(), g.displaced.len()), (vec![hex::encode(a.root())], 0));
        }
    }

    #[test]
    fn healing_is_capped_per_day() {
        let t = T0 + 100;
        let (mut a, mut b, mut c, uid) = three(t);
        // Bob's app keeps forgetting the admins (an older app), so Alice keeps refusing and healing.
        let mut heals = 0;
        for i in 0..6 {
            let now = t + 3 + i * 10 * MIN;
            b.store
                .db
                .execute("UPDATE groups SET admins = '[]' WHERE uid = ?1", params![&uid[..]])
                .expect("old");
            b.update_group(&uid, Some(&format!("Bob {i}")), None, now).expect("rename");
            settle(&mut [&mut a, &mut b, &mut c], now + 1);
            heals += a.run_heals(now + 2).expect("heals");
            settle(&mut [&mut a, &mut b, &mut c], now + 3);
        }
        assert_eq!(heals, 3, "at most 3 healing rekeys a day");
    }
}
