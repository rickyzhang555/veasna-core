//! Group admins, invites, leaving and device capabilities (PROTOCOL §4.8.7–§4.8.10): the body
//! fields, and the one rule that says whether a `group_event` is taken.

use crate::identity::PublicKey;
use crate::util::hex_n;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

/// An invite waits this long for an answer (§4.8.8).
pub const INVITE_TTL_MS: i64 = 7 * 86_400_000;
/// A `group_removed` note lives this long (§4.8.9).
pub const REMOVED_TTL_MS: i64 = 30 * 86_400_000;
/// Names in one `device_caps` note, and the longest name (§4.8.10, §11).
pub const MAX_CAPS: usize = 16;
pub const MAX_CAP_LEN: usize = 32;
/// The capability of an app that follows §4.8.7–§4.8.9.
pub const CAP_GROUP_ADMIN: &str = "group_admin";
/// The capability of an app that also follows the owner, succession and same-epoch rules (§4.8.7,
/// §4.8.10).
pub const CAP_GROUP_ADMIN_V2: &str = "group_admin_v2";
/// How long a device waits without a word from the owner before it counts them as gone, and after
/// which a silent member no longer hides the admin tools (§4.8.7.1, §4.8.10).
pub const SILENT_MS: i64 = 30 * 86_400_000;
/// Healing rekeys a device sends per group in 24 hours, at most (§4.8.7).
pub const HEALS_PER_DAY: usize = 3;

/// `group_invite` (§4.8.8): asks an approved contact to join. It never holds a key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInvite {
    pub v: u32,
    pub invite_id: String,
    pub group_uid_hex: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub epoch: u64,
    #[serde(default)]
    pub members_hex: Vec<String>,
    #[serde(default)]
    pub admins_hex: Vec<String>,
}

/// `group_invite_reply` (§4.8.8): the invited person's answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInviteReply {
    pub v: u32,
    pub invite_id: String,
    pub group_uid_hex: String,
    pub accept: bool,
}

/// `group_removed` (§4.8.9): "your account is no longer in this group".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRemoved {
    pub v: u32,
    pub group_uid_hex: String,
    pub epoch: u64,
    #[serde(default)]
    pub left: bool,
}

/// `device_caps` (§4.8.10): what the app of the device that signed the envelope supports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCaps {
    pub v: u32,
    #[serde(default)]
    pub caps: Vec<String>,
}

impl DeviceCaps {
    /// This app's capabilities.
    pub fn ours() -> Self {
        Self { v: 1, caps: vec![CAP_GROUP_ADMIN.to_owned(), CAP_GROUP_ADMIN_V2.to_owned()] }
    }

    /// The names within the limits; unknown names are kept (a receiver ignores what it doesn't know).
    pub fn names(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for c in self.caps.iter().take(MAX_CAPS) {
            if !c.is_empty() && c.chars().count() <= MAX_CAP_LEN && !out.contains(c) {
                out.push(c.clone());
            }
        }
        out
    }
}

impl GroupInvite {
    /// The group and the invite id, checked.
    pub fn ids(&self) -> Result<([u8; 32], [u8; 32])> {
        if self.v != 1 {
            return Err(Error::Unsupported("group_invite version"));
        }
        Ok((hex_n(&self.group_uid_hex, "group_uid_hex")?, hex_n(&self.invite_id, "invite_id")?))
    }
}

impl GroupInviteReply {
    /// The group and the invite id, checked.
    pub fn ids(&self) -> Result<([u8; 32], [u8; 32])> {
        if self.v != 1 {
            return Err(Error::Unsupported("group_invite_reply version"));
        }
        Ok((hex_n(&self.group_uid_hex, "group_uid_hex")?, hex_n(&self.invite_id, "invite_id")?))
    }
}

impl GroupRemoved {
    /// The group, checked.
    pub fn group(&self) -> Result<[u8; 32]> {
        if self.v != 1 || self.epoch == 0 {
            return Err(Error::Malformed("group_removed"));
        }
        hex_n(&self.group_uid_hex, "group_uid_hex")
    }
}

/// After the members replaced an owner, how long the replaced owner may claim the group back,
/// and how long the new owner can't hand ownership on (§4.8.7.1): 6 months.
pub const SUCCESSION_WINDOW_MS: i64 = 183 * 86_400_000;
/// Votes on the event that replaces an owner may be this much older than the event (§4.8.7.1).
pub const VOTE_MAX_AGE_MS: i64 = 14 * 86_400_000;
/// The successor's app asks at most this often per group (§4.8.7.1).
pub const ASK_EVERY_MS: i64 = 86_400_000;

/// An owner replaced by the members, and when (§4.8.7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Succession {
    pub prev_owner: PublicKey,
    /// The `hlc_ms` of the event that replaced them.
    pub at_ms: i64,
}

/// A group's state at one epoch, as §4.8.7 compares it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Sorted.
    pub members: Vec<PublicKey>,
    /// The members from the earliest to join to the latest (§4.8.7, seniority).
    pub order: Vec<PublicKey>,
    /// Sorted, members only.
    pub admins: Vec<PublicKey>,
    /// The owner of a managed group; `None` when unmanaged. [`State::tidy`] makes it an admin.
    pub owner: Option<PublicKey>,
    pub title: String,
    /// Set while a replaced owner may still claim the group back (§4.8.7.1).
    pub succession: Option<Succession>,
}

impl State {
    /// The same state made whole: members sorted without doubles; the order of the members, those
    /// missing from it last (sorted); admins cut to members; the owner an admin (else the earliest
    /// admin); a succession only while its replaced owner is a member and not the owner.
    pub fn tidy(mut self) -> Self {
        self.members = sorted(&self.members);
        let mut order: Vec<PublicKey> = Vec::with_capacity(self.members.len());
        for m in &self.order {
            if self.members.contains(m) && !order.contains(m) {
                order.push(*m);
            }
        }
        for m in &self.members {
            if !order.contains(m) {
                order.push(*m);
            }
        }
        self.order = order;
        self.admins = sorted(&self.admins).into_iter().filter(|a| self.members.contains(a)).collect();
        self.owner = match self.owner {
            Some(o) if self.admins.contains(&o) => Some(o),
            _ => self.earliest(&self.admins, None),
        };
        if self
            .succession
            .is_some_and(|s| !self.members.contains(&s.prev_owner) || Some(s.prev_owner) == self.owner)
        {
            self.succession = None;
        }
        self
    }

    /// At least one admin.
    pub fn managed(&self) -> bool {
        !self.admins.is_empty()
    }

    /// The first of `among` in the order of joining, other than `except`.
    pub fn earliest(&self, among: &[PublicKey], except: Option<&PublicKey>) -> Option<PublicKey> {
        self.order.iter().find(|m| among.contains(m) && Some(*m) != except).copied()
    }

    /// Who comes after the owner (§4.8.7): the earliest other admin, else the earliest other
    /// member. `None` without an owner or with nobody else.
    pub fn successor(&self) -> Option<PublicKey> {
        let o = self.owner?;
        self.earliest(&self.admins, Some(&o)).or_else(|| self.earliest(&self.members, Some(&o)))
    }

    /// Votes needed to replace the owner: two thirds of the members other than the owner,
    /// rounded up (§4.8.7.1).
    pub fn votes_needed(&self) -> usize {
        let n = self.members.len().saturating_sub(1);
        (2 * n).div_ceil(3)
    }

    /// The same state with a succession that has run out (6 months after `at_ms`) cleared.
    pub fn at(mut self, now_ms: i64) -> Self {
        if self.succession.is_some_and(|s| now_ms - s.at_ms >= SUCCESSION_WINDOW_MS) {
            self.succession = None;
        }
        self
    }
}

/// What a device holds of a group, to judge an incoming `group_event` (§4.8.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// The newest epoch held.
    pub epoch: u64,
    /// Its state.
    pub state: State,
    /// The sender of the event whose state is held for `epoch` (§4.8.7.2), when known.
    pub by: Option<PublicKey>,
    /// The state just before that event; `None` when the group was first held at `epoch`.
    pub before: Option<State>,
}

impl Held {
    /// The admins of the newest epoch.
    pub fn current_admins(&self) -> Vec<PublicKey> {
        self.state.clone().tidy().admins
    }

    /// At least one admin.
    pub fn managed(&self) -> bool {
        !self.current_admins().is_empty()
    }
}

/// The votes of an event that replaces an owner, already checked one by one ([`check_votes`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Votes {
    pub owner: PublicKey,
    pub successor: PublicKey,
    pub at_ms: i64,
    /// The voters' roots, distinct.
    pub voters: Vec<PublicKey>,
}

/// The incoming event, as [`judge`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change<'a> {
    pub sender: PublicKey,
    pub epoch: u64,
    /// The envelope's `hlc_ms`.
    pub hlc_ms: i64,
    pub members: &'a [PublicKey],
    /// `order_hex`; `None` keeps the order held, new members last.
    pub order: Option<&'a [PublicKey]>,
    /// Empty means unchanged.
    pub title: &'a str,
    pub admins: Option<&'a [PublicKey]>,
    pub owner: Option<PublicKey>,
    /// `prev_owner_hex` and `succeeded_ms`; read only for a group not held yet.
    pub succession: Option<Succession>,
    /// `votes`, checked; `None` when the event has none or they didn't check out.
    pub votes: Option<&'a Votes>,
}

/// Which row of §4.8.7 took an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Nothing but the key and the epoch changes.
    Rekey,
    /// Members, order, admins, owner or title change.
    Change,
    /// A claim of an unmanaged group.
    Claim,
    /// The members replaced the owner (§4.8.7.1).
    Succession,
    /// A replaced owner claimed the group back (§4.8.7.1).
    ClaimBack,
}

/// What to do with a `group_event` (§4.8.7, §4.8.7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judge {
    /// Take its key and make `state` the group's state at its epoch. `replaces` is set when it wins
    /// over the event held for the same epoch: keep the key already held for that epoch.
    Accept { state: State, kind: Kind, replaces: bool },
    /// Keep only its key (an epoch below the one held, or a plain rekey for the epoch held).
    KeyOnly,
    /// It lost to the event held for its epoch, or was refused against the state before it: keep
    /// nothing, heal nothing (its sender heals, §4.8.7.2).
    Lost,
    /// Refuse the whole event: no key is kept, nothing changes.
    Refuse,
}

fn minus(list: &[PublicKey], who: &PublicKey) -> Vec<PublicKey> {
    list.iter().filter(|m| *m != who).copied().collect()
}

fn sorted(list: &[PublicKey]) -> Vec<PublicKey> {
    let mut v = list.to_vec();
    v.sort();
    v.dedup();
    v
}

fn with(list: &[PublicKey], who: &PublicKey) -> Vec<PublicKey> {
    let mut v = list.to_vec();
    v.push(*who);
    sorted(&v)
}

/// The order an event leaves: the held order without those who left, the new members after, in
/// the event's order when it gives one. `None`: the event's order moves members held.
fn next_order(h: &State, members: &[PublicKey], given: Option<&[PublicKey]>) -> Option<Vec<PublicKey>> {
    let kept: Vec<PublicKey> = h.order.iter().filter(|m| members.contains(m)).copied().collect();
    let Some(g) = given else {
        let mut o = kept;
        o.extend(members.iter().filter(|m| !h.members.contains(m)));
        return Some(o);
    };
    let g: Vec<PublicKey> = g.iter().filter(|m| members.contains(m)).copied().collect();
    let old: Vec<PublicKey> = g.iter().filter(|m| h.members.contains(m)).copied().collect();
    if old != kept {
        return None;
    }
    // Members held come first, in their order; new ones after.
    let mut o = kept;
    o.extend(g.iter().filter(|m| !h.members.contains(m)));
    Some(o)
}

/// The rows of §4.8.7 against one state: the state the event leaves, and which row took it.
/// `None`: refused.
pub fn rules(h: &State, c: &Change<'_>) -> Option<(State, Kind)> {
    let h = h.clone().tidy().at(c.hlc_ms);
    let s = c.sender;
    if !h.members.contains(&s) {
        return None;
    }
    let members = sorted(c.members);
    let order = next_order(&h, &members, c.order)?;
    let given: Option<Vec<PublicKey>> =
        c.admins.map(|a| sorted(a).into_iter().filter(|x| members.contains(x)).collect());
    let same_members = members == h.members;
    let same_title = c.title.is_empty() || c.title == h.title;
    let title = if c.title.is_empty() { h.title.clone() } else { c.title.to_owned() };
    let kind_of = |st: State| {
        let kind = if st == h { Kind::Rekey } else { Kind::Change };
        Some((st, kind))
    };
    let base =
        State { members: members.clone(), order, admins: Vec::new(), owner: None, title, succession: None };
    if !h.managed() {
        if same_members && same_title && given.as_deref() == Some(&[s][..]) {
            let st = State { admins: vec![s], owner: Some(s), ..h.clone() }.tidy();
            return Some((st, Kind::Claim));
        }
        // As before §4.8.7: `admins_hex` is left out, the group stays unmanaged.
        return kind_of(base.tidy());
    }
    let owner = h.owner?;
    if c.owner.is_some_and(|o| !members.contains(&o)) {
        return None;
    }
    let admins =
        given.clone().unwrap_or_else(|| h.admins.iter().filter(|a| members.contains(a)).copied().collect());
    let next_owner = c.owner.filter(|o| admins.contains(o)).or(Some(owner).filter(|o| admins.contains(o)));
    let next = State { admins: admins.clone(), owner: next_owner, succession: h.succession, ..base.clone() };

    // Leaving: the sender goes, nothing else changes; the owner's place passes on by itself.
    if same_title && members == minus(&h.members, &s) {
        let rest = minus(&h.admins, &s);
        let st = if members.is_empty() {
            base
        } else if s == owner {
            let succ = h.successor()?;
            State { admins: with(&rest, &succ), owner: Some(succ), succession: h.succession, ..base }
        } else {
            State { admins: rest, owner: Some(owner), succession: h.succession, ..base }
        }
        .tidy();
        // An event without admins_hex and owner_hex (an older app) is read as this; one that says
        // something else is refused.
        let says_else =
            given.as_ref().is_some_and(|g| *g != st.admins) || c.owner.is_some_and(|o| Some(o) != st.owner);
        return if says_else { None } else { kind_of(st) };
    }
    let next = next.tidy();
    // An owner named who isn't an admin of the event: refused.
    if c.owner.is_some_and(|o| !next.admins.contains(&o)) {
        return None;
    }
    // The members replace an owner who is gone (§4.8.7.1).
    if let Some(v) = c.votes
        && s != owner
        && c.owner.is_some()
    {
        let succ = h.successor()?;
        let ok = s == succ
            && v.owner == owner
            && v.successor == succ
            && c.owner == Some(succ)
            && same_members
            && same_title
            && next.admins == with(&h.admins, &succ)
            && next.order == h.order
            && v.voters.iter().all(|r| h.members.contains(r) && *r != owner)
            && v.voters.len() >= h.votes_needed()
            && v.at_ms <= c.hlc_ms
            && c.hlc_ms - v.at_ms <= VOTE_MAX_AGE_MS;
        if !ok {
            return None;
        }
        let st = State { succession: Some(Succession { prev_owner: owner, at_ms: c.hlc_ms }), ..next };
        return Some((st, Kind::Succession));
    }
    // A replaced owner claims the group back within 6 months (§4.8.7.1).
    if let Some(sc) = h.succession
        && s == sc.prev_owner
        && c.owner == Some(s)
    {
        let ok = same_members
            && same_title
            && next.admins == with(&h.admins, &s)
            && next.order == h.order
            && next.owner == Some(s);
        return ok.then(|| (State { succession: None, ..next }.tidy(), Kind::ClaimBack));
    }
    // The owner: anything, but stays an admin unless it hands ownership to another admin of the
    // held group (not while a succession is set), and keeps a replaced owner in.
    if s == owner {
        let hands_over = next.owner != Some(owner);
        if hands_over && (c.owner.is_none() || h.succession.is_some()) {
            return None;
        }
        if !hands_over && !next.admins.contains(&owner) {
            return None;
        }
        if let Some(sc) = h.succession
            && !next.admins.contains(&sc.prev_owner)
        {
            return None;
        }
        return kind_of(next);
    }
    // An admin: rename, add and remove members who are no admin, make admins, step down.
    if h.admins.contains(&s) {
        let keeps = h.admins.iter().all(|a| *a == s || (next.admins.contains(a) && next.members.contains(a)));
        if next.owner == Some(owner) && keeps && next.members.contains(&s) {
            return kind_of(next);
        }
        return None;
    }
    // Any member may rekey with nothing changed.
    if next == h {
        return Some((h, Kind::Rekey));
    }
    None
}

/// Whether `a` (sender `sa`) wins over `b` (sender `sb`) for one epoch (§4.8.7.2): a change beats a
/// plain rekey, then the lower sender root.
pub fn wins(a: Kind, sa: &PublicKey, b: Kind, sb: &PublicKey) -> bool {
    let ca = a != Kind::Rekey;
    let cb = b != Kind::Rekey;
    if ca != cb {
        return ca;
    }
    sa < sb
}

/// §4.8.7 and §4.8.7.2: what to do with a `group_event`, compared with what is held. `held` is
/// `None` for a group this device doesn't hold yet, whose state is then the event's.
pub fn judge(held: Option<&Held>, c: &Change<'_>) -> Judge {
    let Some(h) = held else {
        let state = State {
            members: c.members.to_vec(),
            order: c.order.map(<[PublicKey]>::to_vec).unwrap_or_default(),
            admins: c.admins.map(<[PublicKey]>::to_vec).unwrap_or_default(),
            owner: c.owner,
            title: c.title.to_owned(),
            succession: c.succession,
        }
        .tidy()
        .at(c.hlc_ms);
        return Judge::Accept { state, kind: Kind::Change, replaces: false };
    };
    if c.epoch < h.epoch {
        return Judge::KeyOnly;
    }
    if c.epoch > h.epoch {
        return match rules(&h.state, c) {
            Some((state, kind)) => Judge::Accept { state, kind, replaces: false },
            None => Judge::Refuse,
        };
    }
    // The same epoch (§4.8.7.2).
    let (Some(before), Some(by)) = (&h.before, h.by) else { return Judge::KeyOnly };
    if c.sender == by {
        return Judge::KeyOnly;
    }
    let Some((state, kind)) = rules(before, c) else { return Judge::Lost };
    let held_kind = if h.state.clone().tidy() == before.clone().tidy() { Kind::Rekey } else { Kind::Change };
    if wins(kind, &c.sender, held_kind, &by) {
        return Judge::Accept { state, kind, replaces: true };
    }
    if kind == Kind::Rekey { Judge::KeyOnly } else { Judge::Lost }
}

// ---------------------------------------------------------------------------------------------
// §4.8.7.1 Succession notes and votes

/// `group_succession_ask`: the successor asks the members to replace an owner who is gone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSuccessionAsk {
    pub v: u32,
    pub group_uid_hex: String,
    pub owner_hex: String,
    pub successor_hex: String,
    pub at_ms: i64,
}

/// One member's signed vote, as carried in an event's `votes` (§4.8.7.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vote {
    pub owner_hex: String,
    pub successor_hex: String,
    pub at_ms: i64,
    pub root_hex: String,
    pub cert_hex: String,
    pub sig_hex: String,
}

/// `group_succession_vote`: a vote, as a note to the group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSuccessionVote {
    pub v: u32,
    pub group_uid_hex: String,
    #[serde(flatten)]
    pub vote: Vote,
}

/// What a vote signs (§4.8.7.1).
pub fn vote_input(uid: &[u8; 32], owner: &PublicKey, successor: &PublicKey, at_ms: i64) -> Vec<u8> {
    let mut m = b"veasna-group-succession-v1\0".to_vec();
    m.extend_from_slice(uid);
    m.extend_from_slice(owner);
    m.extend_from_slice(successor);
    m.extend_from_slice(&at_ms.to_be_bytes());
    m
}

impl Vote {
    /// This device's vote for `successor` in place of `owner`, for the ask made at `at_ms`.
    pub fn sign(
        keys: &crate::identity::DeviceKeys,
        cert: &crate::identity::DeviceCert,
        uid: &[u8; 32],
        owner: &PublicKey,
        successor: &PublicKey,
        at_ms: i64,
    ) -> Self {
        use ed25519_dalek::Signer;
        let sig = keys.signing_key().sign(&vote_input(uid, owner, successor, at_ms));
        Self {
            owner_hex: hex::encode(owner),
            successor_hex: hex::encode(successor),
            at_ms,
            root_hex: hex::encode(cert.user_root_pub),
            cert_hex: hex::encode(cert.to_bytes()),
            sig_hex: hex::encode(sig.to_bytes()),
        }
    }

    /// The voter's root, when the certificate names it and the signature checks out.
    pub fn check(&self, uid: &[u8; 32]) -> Result<PublicKey> {
        let root: PublicKey = hex_n(&self.root_hex, "root_hex")?;
        let owner: PublicKey = hex_n(&self.owner_hex, "owner_hex")?;
        let successor: PublicKey = hex_n(&self.successor_hex, "successor_hex")?;
        let sig: [u8; 64] = hex_n(&self.sig_hex, "sig_hex")?;
        let cert_bytes = hex::decode(&self.cert_hex).map_err(|_| Error::Malformed("cert_hex"))?;
        let cert = crate::identity::DeviceCert::parse(&cert_bytes)?;
        if cert.user_root_pub != root {
            return Err(Error::Malformed("vote root"));
        }
        crate::util::verify_strict(
            &cert.device_sign_pub,
            &vote_input(uid, &owner, &successor, self.at_ms),
            &sig,
        )?;
        Ok(root)
    }
}

/// Checks an event's `votes` (§4.8.7.1): every vote verifies, all name one owner, successor and
/// `at_ms`, and the voters are distinct. Membership and the count are the rules' ([`rules`]).
pub fn check_votes(uid: &[u8; 32], votes: &[Vote]) -> Result<Votes> {
    let first = votes.first().ok_or(Error::Malformed("votes"))?;
    let owner: PublicKey = hex_n(&first.owner_hex, "owner_hex")?;
    let successor: PublicKey = hex_n(&first.successor_hex, "successor_hex")?;
    let mut voters = Vec::with_capacity(votes.len());
    for v in votes.iter().take(crate::group::MAX_MEMBERS) {
        if v.owner_hex != first.owner_hex || v.successor_hex != first.successor_hex || v.at_ms != first.at_ms
        {
            return Err(Error::Malformed("votes"));
        }
        let root = v.check(uid)?;
        if voters.contains(&root) {
            return Err(Error::Malformed("votes"));
        }
        voters.push(root);
    }
    Ok(Votes { owner, successor, at_ms: first.at_ms, voters })
}

/// How long an admin device waits before it sends the healing rekey after a refusal (§4.8.7):
/// 2 minutes per place in the sorted admin list, plus 1 minute per place among that admin's
/// devices sorted by key.
pub fn heal_delay_ms(admin_rank: usize, device_place: usize) -> i64 {
    (admin_rank as i64) * 120_000 + (device_place as i64) * 60_000
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_800_000_000_000;

    fn k(b: u8) -> PublicKey {
        [b; 32]
    }

    fn ks(b: &[u8]) -> Vec<PublicKey> {
        b.iter().map(|x| k(*x)).collect()
    }

    /// Members joined in the order given; `owner` 0 = the earliest admin.
    fn st(order: &[u8], admins: &[u8], owner: u8) -> State {
        State {
            members: ks(order),
            order: ks(order),
            admins: ks(admins),
            owner: (owner != 0).then(|| k(owner)),
            title: "Trip".into(),
            succession: None,
        }
        .tidy()
    }

    fn held(s: State) -> Held {
        Held { epoch: 3, state: s, by: None, before: None }
    }

    struct Ev {
        sender: u8,
        members: Vec<PublicKey>,
        title: &'static str,
        admins: Option<Vec<PublicKey>>,
        owner: Option<PublicKey>,
        votes: Option<Votes>,
        hlc: i64,
        epoch: u64,
    }

    fn ev(sender: u8, members: &[u8]) -> Ev {
        Ev {
            sender,
            members: ks(members),
            title: "",
            admins: None,
            owner: None,
            votes: None,
            hlc: T,
            epoch: 4,
        }
    }

    impl Ev {
        fn admins(mut self, a: &[u8]) -> Self {
            self.admins = Some(ks(a));
            self
        }
        fn owner(mut self, o: u8) -> Self {
            self.owner = Some(k(o));
            self
        }
        fn title(mut self, t: &'static str) -> Self {
            self.title = t;
            self
        }
        fn change(&self) -> Change<'_> {
            Change {
                sender: k(self.sender),
                epoch: self.epoch,
                hlc_ms: self.hlc,
                members: &self.members,
                order: None,
                title: self.title,
                admins: self.admins.as_deref(),
                owner: self.owner,
                succession: None,
                votes: self.votes.as_ref(),
            }
        }
    }

    fn after(h: &Held, e: &Ev) -> Option<State> {
        match judge(Some(h), &e.change()) {
            Judge::Accept { state, .. } => Some(state),
            _ => None,
        }
    }

    #[test]
    fn the_owner_is_the_earliest_admin_when_none_is_named() {
        let s = st(&[3, 1, 2], &[1, 2], 0);
        assert_eq!(s.owner, Some(k(1)));
        let s = st(&[3, 2, 1], &[1, 2], 0);
        assert_eq!(s.owner, Some(k(2)));
        assert_eq!(s.successor(), Some(k(1)));
        // With one admin, the successor is the earliest other member.
        assert_eq!(st(&[3, 2, 1], &[1], 0).successor(), Some(k(3)));
    }

    #[test]
    fn only_the_owner_removes_admins() {
        // Alice (owner), Bob (admin), Chan, Dara.
        let h = held(st(&[1, 2, 3, 4], &[1, 2], 1));
        // Bob can't remove Alice as admin, nor take her out; Alice can do both to Bob.
        assert!(after(&h, &ev(2, &[1, 2, 3, 4]).admins(&[2])).is_none());
        assert!(after(&h, &ev(2, &[2, 3, 4])).is_none());
        assert_eq!(after(&h, &ev(1, &[1, 2, 3, 4]).admins(&[1])).map(|s| s.admins), Some(ks(&[1])));
        assert_eq!(after(&h, &ev(1, &[1, 3, 4])).map(|s| s.admins), Some(ks(&[1])));
        // Bob (admin) takes Chan out, makes Dara admin, renames, steps down.
        assert!(after(&h, &ev(2, &[1, 2, 4])).is_some());
        assert_eq!(
            after(&h, &ev(2, &[1, 2, 3, 4]).admins(&[1, 2, 4])).map(|s| s.admins),
            Some(ks(&[1, 2, 4]))
        );
        assert!(after(&h, &ev(2, &[1, 2, 3, 4]).title("Beach")).is_some());
        assert_eq!(after(&h, &ev(2, &[1, 2, 3, 4]).admins(&[1])).map(|s| s.admins), Some(ks(&[1])));
        // Bob can't make himself owner; Chan (member) can't rename or take anyone out.
        assert!(after(&h, &ev(2, &[1, 2, 3, 4]).owner(2)).is_none());
        assert!(after(&h, &ev(3, &[1, 2, 3, 4]).title("X")).is_none());
        assert!(after(&h, &ev(3, &[1, 2, 3])).is_none());
        // The owner can't step down without handing over, and hands over only to an admin.
        assert!(after(&h, &ev(1, &[1, 2, 3, 4]).admins(&[2])).is_none());
        assert_eq!(after(&h, &ev(1, &[1, 2, 3, 4]).owner(2)).and_then(|s| s.owner), Some(k(2)));
        assert!(after(&h, &ev(1, &[1, 2, 3, 4]).owner(3)).is_none());
    }

    #[test]
    fn leaving_passes_the_group_on() {
        let h = held(st(&[1, 2, 3, 4], &[1, 2], 1));
        // The owner leaves: Bob (earliest other admin) is owner.
        let s = after(&h, &ev(1, &[2, 3, 4])).expect("owner leaves");
        assert_eq!((s.owner, s.admins), (Some(k(2)), ks(&[2])));
        // The last admin leaves: Chan (earliest member) is admin and owner, also from an older app.
        let h1 = held(st(&[1, 2, 3, 4], &[1], 1));
        let s = after(&h1, &ev(1, &[2, 3, 4])).expect("last admin leaves");
        assert_eq!((s.owner, s.admins), (Some(k(2)), ks(&[2])));
        let s = after(&h1, &ev(1, &[2, 3, 4]).admins(&[2]).owner(2)).expect("said so");
        assert_eq!(s.owner, Some(k(2)));
        // An event that names someone else is refused.
        assert!(after(&h1, &ev(1, &[2, 3, 4]).admins(&[4]).owner(4)).is_none());
        // A member leaves.
        assert_eq!(after(&h, &ev(3, &[1, 2, 4])).map(|s| s.members), Some(ks(&[1, 2, 4])));
        // Down to nobody: the last member leaves.
        let solo = held(st(&[1], &[1], 1));
        assert_eq!(after(&solo, &ev(1, &[])).map(|s| (s.members.len(), s.owner)), Some((0, None)));
    }

    fn votes(owner: u8, successor: u8, voters: &[u8], at: i64) -> Votes {
        Votes { owner: k(owner), successor: k(successor), at_ms: at, voters: ks(voters) }
    }

    #[test]
    fn the_members_replace_an_owner_who_is_gone() {
        // Alice (owner) gone; Bob admin, Chan, Dara: n = 3 other members, 2 votes needed.
        let h = held(st(&[1, 2, 3, 4], &[1, 2], 1));
        assert_eq!(h.state.votes_needed(), 2);
        let mut e = ev(2, &[1, 2, 3, 4]).owner(2);
        e.votes = Some(votes(1, 2, &[2, 3], T - 1000));
        let s = after(&h, &e).expect("succession");
        assert_eq!((s.owner, s.admins.clone()), (Some(k(2)), ks(&[1, 2])));
        assert_eq!(s.succession, Some(Succession { prev_owner: k(1), at_ms: T }));
        // Too few votes, the owner's own vote, the wrong successor, old votes: refused.
        e.votes = Some(votes(1, 2, &[2], T - 1000));
        assert!(after(&h, &e).is_none());
        e.votes = Some(votes(1, 2, &[1, 2], T - 1000));
        assert!(after(&h, &e).is_none());
        let mut wrong = ev(3, &[1, 2, 3, 4]).owner(3);
        wrong.votes = Some(votes(1, 3, &[2, 3, 4], T - 1000));
        assert!(after(&h, &wrong).is_none());
        e.votes = Some(votes(1, 2, &[2, 3], T - VOTE_MAX_AGE_MS - 1));
        assert!(after(&h, &e).is_none());
        // Without votes, Bob can't make himself owner.
        assert!(after(&h, &ev(2, &[1, 2, 3, 4]).owner(2)).is_none());

        // Bob (owner by vote) can't hand on or remove Alice for 6 months; Alice claims back.
        let replaced = Held { epoch: 4, state: s, by: Some(k(2)), before: Some(h.state.clone()) };
        let mut hand = ev(2, &[1, 2, 3, 4]).owner(4).admins(&[1, 2, 4]);
        hand.epoch = 5;
        assert!(after(&replaced, &hand).is_none());
        let mut drop_alice = ev(2, &[1, 2, 3, 4]).admins(&[2]);
        drop_alice.epoch = 5;
        assert!(after(&replaced, &drop_alice).is_none());
        let mut back = ev(1, &[1, 2, 3, 4]).owner(1);
        back.epoch = 5;
        back.hlc = T + 10 * 86_400_000;
        let s = after(&replaced, &back).expect("claim back");
        assert_eq!((s.owner, s.admins, s.succession), (Some(k(1)), ks(&[1, 2]), None));
        // After 6 months: no claim back, and Bob may hand on.
        back.hlc = T + SUCCESSION_WINDOW_MS;
        assert!(after(&replaced, &back).is_none());
        hand.hlc = T + SUCCESSION_WINDOW_MS;
        assert!(after(&replaced, &hand).is_some());
    }

    #[test]
    fn a_vote_signs_and_checks() {
        use crate::identity::{DeviceCert, DeviceKeys, RootKey};
        let root = RootKey::generate();
        let dev = DeviceKeys::generate();
        let cert = DeviceCert::issue(&root, dev.sign_public(), dev.enc_public(), 1, T, 0);
        let uid = [7u8; 32];
        let v = Vote::sign(&dev, &cert, &uid, &k(1), &k(2), T);
        assert_eq!(v.check(&uid).ok(), Some(root.public()));
        assert!(v.check(&[8u8; 32]).is_err());
        let checked = check_votes(&uid, std::slice::from_ref(&v)).expect("checks");
        assert_eq!(checked.voters, vec![root.public()]);
        assert!(check_votes(&uid, &[v.clone(), v.clone()]).is_err());
        let mut forged = v;
        forged.successor_hex = hex::encode(k(3));
        assert!(check_votes(&uid, &[forged]).is_err());
    }

    #[test]
    fn same_epoch_settles_the_same_in_both_orders() {
        // Alice (owner) removes Bob as admin while Bob renames: both for epoch 4.
        let base = st(&[1, 2, 3], &[1, 2], 1);
        let h3 = held(base.clone());
        let a = ev(1, &[1, 2, 3]).admins(&[1]);
        let b = ev(2, &[1, 2, 3]).title("Beach");
        let finish = |first: &Ev, second: &Ev| -> State {
            let Judge::Accept { state, .. } = judge(Some(&h3), &first.change()) else { panic!("first") };
            let h4 = Held { epoch: 4, state, by: Some(k(first.sender)), before: Some(base.clone()) };
            match judge(Some(&h4), &second.change()) {
                Judge::Accept { state, replaces: true, .. } => state,
                Judge::Lost | Judge::KeyOnly => h4.state,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(finish(&a, &b), finish(&b, &a));
        assert_eq!(finish(&a, &b).admins, ks(&[1]));
        // A change beats a plain rekey; two rekeys: the lower root.
        let plain = ev(3, &[1, 2, 3]);
        assert_eq!(finish(&plain, &b), finish(&b, &plain));
        assert_eq!(finish(&plain, &b).title, "Beach");
    }

    #[test]
    fn unmanaged_groups_and_claims() {
        let u = held(st(&[1, 2, 3], &[], 0));
        let s = after(&u, &ev(2, &[1, 2, 3]).admins(&[2])).expect("claim");
        assert_eq!((s.owner, s.admins), (Some(k(2)), ks(&[2])));
        // An app without admins changes an unmanaged group as before.
        assert_eq!(after(&u, &ev(3, &[1, 3]).title("X")).map(|s| s.admins.len()), Some(0));
    }

    #[test]
    fn new_members_join_last() {
        let h = held(st(&[3, 1, 2], &[1], 1));
        let s = after(&h, &ev(1, &[1, 2, 3, 9])).expect("add");
        assert_eq!(s.order, ks(&[3, 1, 2, 9]));
        // An order that moves members held is refused.
        let e = ev(1, &[1, 2, 3]);
        let moved = ks(&[1, 2, 3]);
        let c = Change { order: Some(&moved), ..e.change() };
        assert_eq!(judge(Some(&h), &c), Judge::Refuse);
    }

    #[test]
    fn heal_waits() {
        assert_eq!(heal_delay_ms(0, 0), 0);
        assert_eq!(heal_delay_ms(1, 2), 240_000);
    }

    #[test]
    fn caps_are_bounded() {
        let c = DeviceCaps { v: 1, caps: (0..40).map(|i| format!("c{i}")).chain(["x".repeat(33)]).collect() };
        assert_eq!(c.names().len(), MAX_CAPS);
        let ours = DeviceCaps::ours().names();
        assert!(
            ours.contains(&CAP_GROUP_ADMIN.to_string()) && ours.contains(&CAP_GROUP_ADMIN_V2.to_string())
        );
    }
}
