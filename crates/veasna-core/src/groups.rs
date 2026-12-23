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
use veasna_proto::group_admin::{SILENT_MS, SUCCESSION_WINDOW_MS, State, Succession};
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
    /// are shown only then. Admins count as supporting, and members silent for 30 days are left out.
    pub all_support_admin: bool,
    /// The same for `group_admin_v2`: Remove admin, Step down, Make owner and Claim back are shown
    /// only then (§4.8.10).
    pub all_support_admin_v2: bool,
    /// The owner (§4.8.7), root hex; empty in an unmanaged group.
    pub owner_hex: String,
    /// This account is the owner.
    pub i_owner: bool,
    /// The owner the members replaced (§4.8.7.1), root hex, while they may still claim the group
    /// back; empty otherwise.
    pub prev_owner_hex: String,
    /// Until when (ms) the replaced owner may claim the group back, and the owner made by the
    /// members can't hand ownership on; 0 when no succession is set.
    pub succession_until_ms: i64,
    /// This account may claim the group back (`claim_group_back`, §4.8.7.1).
    pub can_claim_back: bool,
    /// The owner hasn't been heard from for 30 days: the members' apps are replacing them (§4.8.7.1).
    pub owner_away: bool,
    /// The last change of this group that was refused, in plain words; empty when none.
    pub notice: String,
    pub last: Option<Message>,
    pub unread: u32,
    pub updated_ms: i64,
    /// Notifications for this group are muted until then (ms, §7.1.2); 0: not muted. The time may
    /// have passed (the mute ran out).
    #[serde(default)]
    pub muted_until_ms: i64,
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
    /// Their app also supports the owner rules (`group_admin_v2`, §4.8.10).
    pub supports_admin_v2: bool,
    /// The owner (§4.8.7).
    pub owner: bool,
    /// Their place in the order of joining, from 0 (§4.8.7).
    pub joined: u32,
    /// When this device last had an envelope signed by them (their own clock), 0 when never.
    pub heard_ms: i64,
}

pub(crate) struct Row {
    pub(crate) title: String,
    pub(crate) epoch: u64,
    pub(crate) members: Vec<PublicKey>,
    pub(crate) left: bool,
    /// As stored; only those who are members count (§4.8.7).
    pub(crate) admins: Vec<PublicKey>,
    /// Who sent the event whose state is held for `epoch` (§4.8.7.2).
    pub(crate) by: Option<PublicKey>,
    /// The state before that event; `None` when not known.
    pub(crate) before: Option<State>,
    /// The owner as stored; [`Row::state`] makes it an admin (§4.8.7).
    pub(crate) owner: Option<PublicKey>,
    /// The members in the order of joining, as stored (§4.8.7).
    pub(crate) order: Vec<PublicKey>,
    /// An owner the members replaced, and when (§4.8.7.1).
    pub(crate) succession: Option<Succession>,
    pub(crate) removed: bool,
}

impl Row {
    /// The admins of the newest epoch.
    pub(crate) fn current_admins(&self) -> Vec<PublicKey> {
        self.admins.iter().filter(|a| self.members.contains(a)).copied().collect()
    }

    /// The state of the newest epoch, as §4.8.7 compares it.
    pub(crate) fn state(&self) -> State {
        State {
            members: self.members.clone(),
            order: self.order.clone(),
            admins: self.admins.clone(),
            owner: self.owner,
            title: self.title.clone(),
            succession: self.succession,
        }
        .tidy()
    }

    pub(crate) fn held(&self) -> veasna_proto::group_admin::Held {
        veasna_proto::group_admin::Held {
            epoch: self.epoch,
            state: self.state(),
            by: self.by,
            before: self.before.clone(),
        }
    }
}

/// A change to send ([`Core::send_proposal`]).
pub(crate) struct Proposal<'a> {
    pub(crate) members: Vec<PublicKey>,
    pub(crate) title: &'a str,
    /// `admins_hex`; `None` leaves it out.
    pub(crate) admins: Option<Vec<PublicKey>>,
    /// `owner_hex` when it changes; `None` keeps the owner held.
    pub(crate) owner: Option<PublicKey>,
    /// Only on the event that replaces an owner (§4.8.7.1).
    pub(crate) votes: &'a [veasna_proto::group_admin::Vote],
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

pub(crate) fn members_json(m: &[PublicKey]) -> String {
    serde_json::to_string(&m.iter().map(hex::encode).collect::<Vec<_>>()).unwrap_or_else(|_| "[]".into())
}

/// A state as stored in `groups.before` (§4.8.7.2).
#[derive(Serialize, Deserialize)]
struct StoredState {
    members: Vec<String>,
    #[serde(default)]
    order: Vec<String>,
    admins: Vec<String>,
    #[serde(default)]
    owner: Option<String>,
    title: String,
    #[serde(default)]
    prev_owner: Option<String>,
    #[serde(default)]
    succeeded_ms: i64,
}

pub(crate) fn state_json(st: &State) -> String {
    let hexes = |l: &[PublicKey]| l.iter().map(hex::encode).collect::<Vec<_>>();
    serde_json::to_string(&StoredState {
        members: hexes(&st.members),
        order: hexes(&st.order),
        admins: hexes(&st.admins),
        owner: st.owner.map(hex::encode),
        title: st.title.clone(),
        prev_owner: st.succession.map(|s| hex::encode(s.prev_owner)),
        succeeded_ms: st.succession.map(|s| s.at_ms).unwrap_or(0),
    })
    .unwrap_or_default()
}

pub(crate) fn parse_state(s: &str) -> Option<State> {
    let st: StoredState = serde_json::from_str(s).ok()?;
    let keys = |l: &[String]| -> Vec<PublicKey> {
        l.iter().filter_map(|h| hex::decode(h).ok().and_then(|b| key32(&b).ok())).collect()
    };
    let one =
        |h: &Option<String>| h.as_deref().and_then(|h| hex::decode(h).ok()).and_then(|b| key32(&b).ok());
    let succession = one(&st.prev_owner).map(|p| Succession { prev_owner: p, at_ms: st.succeeded_ms });
    Some(
        State {
            members: keys(&st.members),
            order: keys(&st.order),
            admins: keys(&st.admins),
            owner: one(&st.owner),
            title: st.title,
            succession,
        }
        .tidy(),
    )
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
                "SELECT title, epoch, members, left, admins, by_root, removed, before, owner, ord, prev_owner,
                 succeeded_ms FROM groups WHERE uid = ?1",
                params![&uid[..]],
                |r| {
                    Ok(Row {
                        title: r.get(0)?,
                        epoch: r.get::<_, i64>(1)? as u64,
                        members: parse_members(&r.get::<_, String>(2)?),
                        left: r.get(3)?,
                        admins: parse_members(&r.get::<_, String>(4)?),
                        by: r.get::<_, Option<Vec<u8>>>(5)?.and_then(|b| key32(&b).ok()),
                        removed: r.get(6)?,
                        before: parse_state(&r.get::<_, String>(7)?),
                        owner: r.get::<_, Option<Vec<u8>>>(8)?.and_then(|b| key32(&b).ok()),
                        order: parse_members(&r.get::<_, String>(9)?),
                        succession: r
                            .get::<_, Option<Vec<u8>>>(10)?
                            .and_then(|b| key32(&b).ok())
                            .map(|p| Succession { prev_owner: p, at_ms: r.get(11).unwrap_or(0) }),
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
        // The creator is the first admin and the owner, and joined first (§4.8.5, §4.8.7).
        let mut order = me.to_vec();
        order.extend(list.iter().filter(|m| **m != me[0]));
        let st = State {
            members: list.clone(),
            order,
            admins: me.to_vec(),
            owner: Some(me[0]),
            title: title.clone(),
            succession: None,
        }
        .tidy();
        self.store.db.execute(
            "INSERT INTO groups (uid, title, epoch, members, admins, by_root, created_ms, updated_ms)
             VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?6)",
            params![&uid[..], title, members_json(&list), members_json(&me), &me[0][..], now_ms],
        )?;
        self.set_group_state(&uid, 1, &st, Some(me[0]), None, now_ms)?;
        self.store.db.execute(
            "INSERT INTO group_keys (uid, epoch, key) VALUES (?1, 1, ?2)",
            params![&uid[..], &key[..]],
        )?;
        self.hand_out_state(&uid, "init", &title, 1, &key, &st, true, None, &list, now_ms)?;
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
        let admins: Option<Vec<PublicKey>> = if cur.is_empty() {
            None
        } else {
            let mut a: Vec<PublicKey> = cur.iter().filter(|x| list.contains(x)).copied().collect();
            for x in add_admins.unwrap_or_default() {
                if list.contains(x) && !a.contains(x) {
                    a.push(*x);
                }
            }
            a.sort();
            Some(a)
        };
        self.send_change(uid, &g, list, &title, admins, now_ms)?;
        self.group(uid)?.ok_or(Error::Invalid("group not stored"))
    }

    /// Sends one `rotate_key` with these members, title and `admins_hex` (left out when `None`),
    /// after checking it against our own group with the rules every receiver uses (§4.8.7): a
    /// device never sends what its own group would refuse. Members taken out are told (§4.8.9).
    pub(crate) fn send_change(
        &mut self,
        uid: &[u8; 32],
        g: &Row,
        members: Vec<PublicKey>,
        title: &str,
        admins: Option<Vec<PublicKey>>,
        now_ms: i64,
    ) -> Result<()> {
        self.send_change_after(uid, g, members, title, admins, 0, now_ms)
    }

    /// [`Core::send_change`] for an epoch above `after` too (a healing rekey goes above the
    /// refused epoch, §4.8.7).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_change_after(
        &mut self,
        uid: &[u8; 32],
        g: &Row,
        members: Vec<PublicKey>,
        title: &str,
        admins: Option<Vec<PublicKey>>,
        after: u64,
        now_ms: i64,
    ) -> Result<()> {
        self.send_proposal(
            uid,
            g,
            Proposal { members, title, admins, owner: None, votes: &[] },
            after,
            now_ms,
        )
    }

    /// Sends a change after checking it with the rules every receiver uses (§4.8.7), for an epoch
    /// above `after` too.
    pub(crate) fn send_proposal(
        &mut self,
        uid: &[u8; 32],
        g: &Row,
        p: Proposal<'_>,
        after: u64,
        now_ms: i64,
    ) -> Result<()> {
        let me = self.root();
        let before = g.state();
        let members = p.members;
        let title = p.title;
        let admins = p.admins;
        let checked = if p.votes.is_empty() {
            None
        } else {
            Some(
                veasna_proto::group_admin::check_votes(uid, p.votes)
                    .map_err(|_| Error::Invalid("a vote doesn't check out"))?,
            )
        };
        let change = veasna_proto::group_admin::Change {
            sender: me,
            epoch: g.epoch + 1,
            hlc_ms: now_ms,
            members: &members,
            order: None,
            title,
            admins: admins.as_deref(),
            owner: p.owner,
            succession: None,
            votes: checked.as_ref(),
        };
        let Some((state, kind)) = veasna_proto::group_admin::rules(&before, &change) else {
            let st = before.clone().at(now_ms);
            return Err(Error::Invalid(if st.managed() && !st.admins.contains(&me) {
                "only an admin can change this group"
            } else if st.succession.is_some_and(|s| {
                !admins.as_ref().is_some_and(|a| a.contains(&s.prev_owner))
                    || !members.contains(&s.prev_owner)
            }) {
                "the owner the members replaced stays an admin for 6 months"
            } else if st.owner == Some(me) && admins.as_ref().is_some_and(|a| !a.contains(&me)) {
                "the owner can't step down: make another admin the owner first"
            } else if st.owner == Some(me) && p.owner.is_some_and(|o| o != me) && st.succession.is_some() {
                "for 6 months after the members made you owner you can't hand it on"
            } else if st.owner.is_some_and(|o| o != me) {
                "only the owner can remove an admin"
            } else {
                "a group with admins keeps at least one admin"
            }));
        };
        let epoch = self.highest_epoch(uid)?.max(after) + 1;
        let key = random32();
        self.store.db.execute(
            "INSERT OR REPLACE INTO group_keys (uid, epoch, key) VALUES (?1, ?2, ?3)",
            params![&uid[..], epoch as i64, &key[..]],
        )?;
        self.set_group_state(uid, epoch, &state, Some(me), Some(&before), now_ms)?;
        self.ownership_line(uid, kind, Some(&before), &state)?;
        let votes = (!p.votes.is_empty()).then_some(p.votes);
        self.hand_out_state(
            uid,
            "rotate_key",
            title,
            epoch,
            &key,
            &state,
            admins.is_some(),
            votes,
            &state.members,
            now_ms,
        )?;
        for gone in g.members.iter().filter(|m| !state.members.contains(m) && **m != me) {
            self.send_removed(uid, gone, epoch, false, now_ms)?;
        }
        Ok(())
    }

    /// Makes `st` the group's state at `epoch`, set by `by`, with the state before it (§4.8.7.2).
    pub(crate) fn set_group_state(
        &self,
        uid: &[u8; 32],
        epoch: u64,
        st: &State,
        by: Option<PublicKey>,
        before: Option<&State>,
        now_ms: i64,
    ) -> Result<()> {
        self.store.db.execute(
            "UPDATE groups SET title = ?2, epoch = ?3, members = ?4, admins = ?5, ord = ?6, by_root = ?7,
             before = ?8, updated_ms = ?9, notice = CASE WHEN ?3 > epoch THEN '' ELSE notice END,
             owner = ?10, prev_owner = ?11, succeeded_ms = ?12 WHERE uid = ?1",
            params![
                &uid[..],
                st.title,
                epoch as i64,
                members_json(&st.members),
                members_json(&st.admins),
                members_json(&st.order),
                by.map(|b| b.to_vec()),
                before.map(state_json).unwrap_or_default(),
                now_ms,
                st.owner.map(|o| o.to_vec()),
                st.succession.map(|s| s.prev_owner.to_vec()),
                st.succession.map(|s| s.at_ms).unwrap_or(0)
            ],
        )?;
        Ok(())
    }

    /// Leaves a group: the others get a new key without us (§4.8.5), so they stop sending to us.
    /// The history stays on this device.
    pub fn leave_group(&mut self, uid: &[u8; 32], now_ms: i64) -> Result<()> {
        let me = self.root();
        let Some(g) = self.group_row(uid)? else { return Ok(()) };
        if !g.left {
            let rest: Vec<PublicKey> = g.members.iter().filter(|m| **m != me).copied().collect();
            if !rest.is_empty() {
                // The rules say who holds the group after us (§4.8.7): the owner's place goes to the
                // successor, the last admin's to the earliest member.
                let before = g.state();
                let change = veasna_proto::group_admin::Change {
                    sender: me,
                    epoch: g.epoch + 1,
                    hlc_ms: now_ms,
                    members: &rest,
                    order: None,
                    title: "",
                    admins: None,
                    owner: None,
                    succession: None,
                    votes: None,
                };
                let (st, _) = veasna_proto::group_admin::rules(&before, &change)
                    .ok_or(Error::Invalid("this group can't be left now"))?;
                let epoch = self.highest_epoch(uid)? + 1;
                let key = random32();
                // Our own other devices get the new list too, so they leave as well.
                let mut to = rest.clone();
                to.push(me);
                self.hand_out_state(
                    uid,
                    "rotate_key",
                    "",
                    epoch,
                    &key,
                    &st,
                    st.managed(),
                    None,
                    &to,
                    now_ms,
                )?;
                self.set_group_state(uid, epoch, &st, Some(me), Some(&before), now_ms)?;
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
    fn hand_out_with(
        &mut self,
        uid: &[u8; 32],
        action: &str,
        title: &str,
        epoch: u64,
        key: &[u8; 32],
        members: &[PublicKey],
        admins: Option<&[PublicKey]>,
        st: Option<&State>,
        votes: Option<&[veasna_proto::group_admin::Vote]>,
        to: &[PublicKey],
        now_ms: i64,
    ) -> Result<()> {
        let mut ev = GroupEvent::new(action, uid, title, epoch, key, members);
        if let Some(a) = admins {
            ev = ev.with_admins(a);
        }
        if let Some(st) = st {
            ev = ev.with_owner(st);
        }
        ev.votes = votes.map(<[_]>::to_vec);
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

    /// [`Core::hand_out`] for a state: `admins_hex` when `with_admins`, the owner, the order and
    /// any succession (§4.8.7), and `votes` on the event that replaces an owner (§4.8.7.1).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn hand_out_state(
        &mut self,
        uid: &[u8; 32],
        action: &str,
        title: &str,
        epoch: u64,
        key: &[u8; 32],
        st: &State,
        with_admins: bool,
        votes: Option<&[veasna_proto::group_admin::Vote]>,
        to: &[PublicKey],
        now_ms: i64,
    ) -> Result<()> {
        let admins = with_admins.then_some(&st.admins[..]);
        self.hand_out_with(uid, action, title, epoch, key, &st.members, admins, Some(st), votes, to, now_ms)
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
                let st = State {
                    members: k.members.clone(),
                    order: k.order.clone().unwrap_or_default(),
                    admins: k.admins.clone().unwrap_or_default(),
                    owner: k.owner,
                    title: k.title.clone(),
                    succession: k.succession,
                }
                .tidy();
                self.store_epoch(&k, &st, sender, None, now_ms)?;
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
                hlc_ms: opened.hlc_ms,
                members: &k.members,
                order: k.order.as_deref(),
                title: &k.title,
                admins: k.admins.as_deref(),
                owner: k.owner,
                succession: k.succession,
                votes: k.votes.as_ref(),
            },
        );
        let uid = k.group_uid;
        let changed = Event::GroupChanged { group_hex: hex::encode(uid) };
        match verdict {
            Judge::Refuse => {
                self.refused(&k, &sender, held.as_ref(), now_ms)?;
                Ok(changed)
            }
            Judge::Lost => {
                tracing::info!(
                    "group {}: an event for epoch {} lost to the one held",
                    hex::encode(&uid[..4]),
                    k.epoch
                );
                Ok(Event::Ignored)
            }
            Judge::KeyOnly => {
                self.store.db.execute(
                    "INSERT OR IGNORE INTO group_keys (uid, epoch, key) VALUES (?1, ?2, ?3)",
                    params![&uid[..], k.epoch as i64, &k.key[..]],
                )?;
                self.retry_waiting(&uid, k.epoch, now_ms)?;
                Ok(changed)
            }
            Judge::Accept { state, kind, replaces: true } => {
                // Another event wins this epoch (§4.8.7.2): its state replaces the one held, the
                // key held stays. If the event it beat was our own account's, heal.
                let g = live.ok_or(Error::Invalid("group not held"))?;
                self.store.db.execute(
                    "INSERT OR IGNORE INTO group_keys (uid, epoch, key) VALUES (?1, ?2, ?3)",
                    params![&uid[..], k.epoch as i64, &k.key[..]],
                )?;
                self.set_group_state(&uid, k.epoch, &state, Some(sender), g.before.as_ref(), now_ms)?;
                self.ownership_line(&uid, kind, g.before.as_ref(), &state)?;
                if g.by == Some(me) && sender != me {
                    let place = self.own_place(now_ms)?;
                    self.schedule_heal(&uid, k.epoch, now_ms + 60_000 * place as i64)?;
                    if g.before.as_ref().is_some_and(|b| *b != g.state()) {
                        let name = self.display_name_of(&sender)?;
                        let notice = format!("Your change crossed with {name}'s and wasn't kept. Try again.");
                        self.store.db.execute(
                            "UPDATE groups SET notice = ?2 WHERE uid = ?1",
                            params![&uid[..], notice],
                        )?;
                    }
                }
                self.retry_waiting(&uid, k.epoch, now_ms)?;
                Ok(changed)
            }
            Judge::Accept { state, kind, replaces: false } => {
                let before = live.map(Row::state);
                self.store_epoch(&k, &state, sender, before.as_ref(), now_ms)?;
                self.ownership_line(&uid, kind, before.as_ref(), &state)?;
                // Messages that came before their key open now; the app reloads the group on this event.
                self.retry_waiting(&uid, k.epoch, now_ms)?;
                Ok(changed)
            }
        }
    }

    /// Keeps the key of `k`'s epoch and, when it is above the newest held (or the group is new or
    /// was left), makes `state` current, set by `by` (§4.8.2 steps 5–6, §4.8.7.2).
    fn store_epoch(
        &mut self,
        k: &EpochKey,
        state: &State,
        by: PublicKey,
        before: Option<&State>,
        now_ms: i64,
    ) -> Result<()> {
        // The first key for an epoch stays (ImCloud opens an epoch with the first key it got).
        self.store.db.execute(
            "INSERT OR IGNORE INTO group_keys (uid, epoch, key) VALUES (?1, ?2, ?3)",
            params![&k.group_uid[..], k.epoch as i64, &k.key[..]],
        )?;
        let title = if state.title.is_empty() { k.title.clone() } else { state.title.clone() };
        let state = State { title, ..state.clone() };
        match self.group_row(&k.group_uid)? {
            None => {
                self.store.db.execute(
                    "INSERT INTO groups (uid, title, epoch, members, admins, by_root, created_ms, updated_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                    params![
                        &k.group_uid[..],
                        state.title,
                        k.epoch as i64,
                        members_json(&state.members),
                        members_json(&state.admins),
                        &by[..],
                        now_ms
                    ],
                )?;
                self.set_group_state(&k.group_uid, k.epoch, &state, Some(by), None, now_ms)?;
            }
            Some(g) if k.epoch > g.epoch || (g.left && k.epoch >= g.epoch) => {
                let back = g.left && k.epoch > g.epoch;
                let title = if k.title.is_empty() { g.title.clone() } else { state.title.clone() };
                let st = State { title, ..state };
                self.set_group_state(&k.group_uid, k.epoch, &st, Some(by), before, now_ms)?;
                if back {
                    self.store.db.execute(
                        "UPDATE groups SET left = 0, removed = 0 WHERE uid = ?1",
                        params![&k.group_uid[..]],
                    )?;
                }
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
        self.heard(&sender, opened.hlc_ms, now_ms)?;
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
            // Notes in groups: `device_caps` (§4.8.10) and succession (§4.8.7.1).
            if let Some(c) = &body.device_caps {
                self.take_caps(&opened.sender_cert, c, opened.hlc_ms)?;
            }
            if body.group_succession_ask.is_some() || body.group_succession_vote.is_some() {
                self.take_succession_note(&uid, &sender, &body, now_ms)?;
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
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.group_at(uid, now)
    }

    /// [`Core::group`] as it looks at `now_ms` (the 30-day waits of §4.8.7.1 and §4.8.10).
    pub fn group_at(&self, uid: &[u8; 32], now_ms: i64) -> Result<Option<Group>> {
        let me = self.root();
        let Some(g) = self.group_row(uid)? else { return Ok(None) };
        let (updated_ms, read_ms, notice): (i64, i64, String) = self.store.db.query_row(
            "SELECT updated_ms, my_read_ms, notice FROM groups WHERE uid = ?1",
            params![&uid[..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let st = g.state().at(now_ms);
        let succession = st.succession;
        let admins = st.admins.clone();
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
                supports_admin_v2: self.supports_group_admin_v2(m)?,
                owner: st.owner == Some(*m),
                joined: st.order.iter().position(|x| x == m).unwrap_or(0) as u32,
                heard_ms: if *m == me { now_ms } else { self.heard_ms(m)? },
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
            // §4.8.10: admins count as supporting `group_admin`; members silent for 30 days are
            // left out, so an admin who is gone doesn't hide the tools that replace them.
            all_support_admin: members
                .iter()
                .filter(|m| m.me || now_ms - m.heard_ms < SILENT_MS)
                .all(|m| m.supports_admin || m.admin),
            all_support_admin_v2: members
                .iter()
                .filter(|m| m.me || now_ms - m.heard_ms < SILENT_MS)
                .all(|m| m.supports_admin_v2),
            owner_hex: st.owner.map(hex::encode).unwrap_or_default(),
            i_owner: st.owner == Some(me),
            prev_owner_hex: succession.map(|s| hex::encode(s.prev_owner)).unwrap_or_default(),
            succession_until_ms: succession.map(|s| s.at_ms + SUCCESSION_WINDOW_MS).unwrap_or(0),
            can_claim_back: !g.left && succession.is_some_and(|s| s.prev_owner == me),
            owner_away: !g.left && self.owner_gone(&st, now_ms)?,
            members,
            left: g.left,
            removed: g.removed,
            i_admin: admins.contains(&me),
            admins: admins.iter().map(hex::encode).collect(),
            notice,
            last,
            unread,
            updated_ms,
            muted_until_ms: self.muted_until(uid)?,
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
