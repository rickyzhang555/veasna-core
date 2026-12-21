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
/// The capability of an app that also follows demote, takeover and the same-epoch rules (§4.8.7,
/// §4.8.10).
pub const CAP_GROUP_ADMIN_V2: &str = "group_admin_v2";
/// How long a device waits without a word from any admin before it offers a takeover, and after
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

/// A group's state at one epoch, as §4.8.7 compares it: members (sorted), admins and displaced
/// admins (sorted, members only) and the title.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub members: Vec<PublicKey>,
    pub admins: Vec<PublicKey>,
    pub title: String,
    /// Admins a takeover put aside (§4.8.7.1); empty when there was none.
    pub displaced: Vec<PublicKey>,
}

impl State {
    /// The same state with every list sorted, without doubles, and admins and displaced cut to
    /// members.
    pub fn tidy(mut self) -> Self {
        self.members = sorted(&self.members);
        self.admins = sorted(&self.admins).into_iter().filter(|a| self.members.contains(a)).collect();
        self.displaced = sorted(&self.displaced)
            .into_iter()
            .filter(|a| self.members.contains(a) && !self.admins.contains(a))
            .collect();
        self
    }

    /// At least one admin.
    pub fn managed(&self) -> bool {
        !self.admins.is_empty()
    }

    /// An admin or a displaced admin (§4.8.7).
    pub fn in_charge(&self, root: &PublicKey) -> bool {
        self.admins.contains(root) || self.displaced.contains(root)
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

/// The incoming event, as [`judge`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change<'a> {
    pub sender: PublicKey,
    pub epoch: u64,
    pub members: &'a [PublicKey],
    /// Empty means unchanged.
    pub title: &'a str,
    pub admins: Option<&'a [PublicKey]>,
    /// `displaced_hex`; read only for a group not held yet (§4.8.7.1).
    pub displaced: &'a [PublicKey],
}

/// Which row of §4.8.7 took an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Nothing but the key and the epoch changes.
    Rekey,
    /// Members, admins, displaced or title change.
    Change,
    /// A claim of an unmanaged group.
    Claim,
    /// A takeover of a managed group (§4.8.7.1).
    Takeover,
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

/// The rows of §4.8.7 against one state: the state the event leaves, and which row took it.
/// `None`: refused.
pub fn rules(h: &State, c: &Change<'_>) -> Option<(State, Kind)> {
    let h = h.clone().tidy();
    let members = sorted(c.members);
    let given: Option<Vec<PublicKey>> =
        c.admins.map(|a| sorted(a).into_iter().filter(|x| members.contains(x)).collect());
    let s = c.sender;
    if !h.members.contains(&s) {
        return None;
    }
    let same_members = members == h.members;
    let same_title = c.title.is_empty() || c.title == h.title;
    let title = if c.title.is_empty() { h.title.clone() } else { c.title.to_owned() };
    let only_sender = given.as_deref() == Some(&[s][..]);
    let unchanged = |st: &State| {
        let kind = if *st == h { Kind::Rekey } else { Kind::Change };
        Some((st.clone(), kind))
    };
    if !h.managed() {
        if same_members && same_title && only_sender {
            return Some((State { admins: vec![s], displaced: Vec::new(), ..h.clone() }, Kind::Claim));
        }
        // As before §4.8.7: `admins_hex` is left out, the group stays unmanaged.
        return unchanged(&State { members, admins: Vec::new(), title, displaced: Vec::new() }.tidy());
    }
    // Leaving: the sender goes, nothing else changes.
    let leave_admins_ok = match &given {
        None => true,
        Some(a) => *a == h.admins || *a == minus(&h.admins, &s),
    };
    if same_title && members == minus(&h.members, &s) && leave_admins_ok {
        let st = State { members, admins: minus(&h.admins, &s), title, displaced: minus(&h.displaced, &s) };
        return unchanged(&st.tidy());
    }
    // In charge: anything that leaves an admin and keeps the displaced in.
    if h.in_charge(&s) {
        let next = given
            .clone()
            .unwrap_or_else(|| h.admins.iter().filter(|a| members.contains(a)).copied().collect());
        let displaced_sender = h.displaced.contains(&s);
        let keeps_displaced = displaced_sender || h.displaced.iter().all(|d| members.contains(d));
        if !next.is_empty() && keeps_displaced {
            let displaced = if displaced_sender { Vec::new() } else { h.displaced.clone() };
            return unchanged(&State { members, admins: next, title, displaced }.tidy());
        }
        return None;
    }
    // A takeover.
    if same_members && same_title && only_sender {
        let mut displaced = h.displaced.clone();
        displaced.extend(h.admins.iter().copied());
        return Some((State { admins: vec![s], displaced, ..h.clone() }.tidy(), Kind::Takeover));
    }
    // Any member may rekey with nothing changed.
    if same_members && same_title && given.as_ref().is_none_or(|a| *a == h.admins) {
        return Some((h.clone(), Kind::Rekey));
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
/// `None` for a group this device doesn't hold yet, whose admins are then the event's (members
/// only).
pub fn judge(held: Option<&Held>, c: &Change<'_>) -> Judge {
    let Some(h) = held else {
        let members = sorted(c.members);
        let admins = c.admins.map(<[PublicKey]>::to_vec).unwrap_or_default();
        let state =
            State { members, admins, title: c.title.to_owned(), displaced: c.displaced.to_vec() }.tidy();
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

/// How long an admin device waits before it sends the healing rekey after a refusal (§4.8.7):
/// 2 minutes per place in the sorted admin list, plus 1 minute per place among that admin's
/// devices sorted by key.
pub fn heal_delay_ms(admin_rank: usize, device_place: usize) -> i64 {
    (admin_rank as i64) * 120_000 + (device_place as i64) * 60_000
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(b: u8) -> PublicKey {
        [b; 32]
    }

    fn ks(b: &[u8]) -> Vec<PublicKey> {
        b.iter().map(|x| k(*x)).collect()
    }

    fn st(members: &[u8], admins: &[u8], displaced: &[u8]) -> State {
        State { members: ks(members), admins: ks(admins), title: "Trip".into(), displaced: ks(displaced) }
    }

    fn held(members: &[u8], admins: &[u8]) -> Held {
        Held { epoch: 3, state: st(members, admins, &[]), by: None, before: None }
    }

    fn ch<'a>(
        sender: u8,
        epoch: u64,
        members: &'a [PublicKey],
        title: &'a str,
        admins: Option<&'a [PublicKey]>,
    ) -> Change<'a> {
        Change { sender: k(sender), epoch, members, title, admins, displaced: &[] }
    }

    fn admins_of(j: Judge) -> Option<Vec<PublicKey>> {
        match j {
            Judge::Accept { state, .. } => Some(state.admins),
            _ => None,
        }
    }

    #[test]
    fn the_rows_of_4_8_7() {
        let abc = ks(&[1, 2, 3]);
        let ab = ks(&[1, 2]);
        let ac = ks(&[1, 3]);
        let bc = ks(&[2, 3]);
        let h = held(&[1, 2, 3], &[1]);
        // Alice (admin) renames; Bob (member) can't.
        assert_eq!(admins_of(judge(Some(&h), &ch(1, 4, &abc, "Beach", None))), Some(ks(&[1])));
        assert_eq!(judge(Some(&h), &ch(2, 4, &abc, "Beach", None)), Judge::Refuse);
        // Bob rekeys with the same state: a plain rekey.
        assert!(matches!(
            judge(Some(&h), &ch(2, 4, &abc, "", None)),
            Judge::Accept { kind: Kind::Rekey, .. }
        ));
        // Bob leaves; Bob can't take Carol out.
        assert_eq!(admins_of(judge(Some(&h), &ch(2, 4, &ac, "", None))), Some(ks(&[1])));
        assert_eq!(judge(Some(&h), &ch(2, 4, &ab, "", None)), Judge::Refuse);
        // Alice takes Carol out and makes Bob admin.
        assert_eq!(admins_of(judge(Some(&h), &ch(1, 4, &ab, "", Some(&ab)))), Some(ks(&[1, 2])));
        // The only admin leaves from an app without admins_hex: unmanaged after.
        assert_eq!(admins_of(judge(Some(&h), &ch(1, 4, &bc, "", None))), Some(vec![]));
        // Unmanaged: a claim; an older app's change.
        let u = held(&[1, 2, 3], &[]);
        let only_b = ks(&[2]);
        assert!(matches!(
            judge(Some(&u), &ch(2, 4, &abc, "", Some(&only_b))),
            Judge::Accept { kind: Kind::Claim, .. }
        ));
        assert_eq!(admins_of(judge(Some(&u), &ch(3, 4, &ab, "X", None))), Some(vec![]));
    }

    #[test]
    fn demote_step_down_and_the_last_admin() {
        let abc = ks(&[1, 2, 3]);
        let ab = ks(&[1, 2]);
        let h = held(&[1, 2, 3], &[1, 2]);
        // Alice demotes Bob; Bob steps down; Alice takes Bob (an admin) out.
        assert_eq!(admins_of(judge(Some(&h), &ch(1, 4, &abc, "", Some(&ks(&[1]))))), Some(ks(&[1])));
        assert_eq!(admins_of(judge(Some(&h), &ch(2, 4, &abc, "", Some(&ks(&[1]))))), Some(ks(&[1])));
        assert_eq!(admins_of(judge(Some(&h), &ch(1, 4, &ks(&[1, 3]), "", None))), Some(ks(&[1])));
        // No admin left: refused, whoever sends it.
        assert_eq!(judge(Some(&h), &ch(1, 4, &abc, "", Some(&[]))), Judge::Refuse);
        let one = held(&[1, 2, 3], &[1]);
        assert_eq!(judge(Some(&one), &ch(1, 4, &abc, "", Some(&ks(&[9])))), Judge::Refuse);
        // Carol (member) can't demote.
        assert_eq!(judge(Some(&h), &ch(3, 4, &abc, "", Some(&ks(&[1])))), Judge::Refuse);
        let _ = ab;
    }

    #[test]
    fn takeover_and_take_back() {
        let abc = ks(&[1, 2, 3]);
        let h = held(&[1, 2, 3], &[1]);
        let Judge::Accept { state, kind: Kind::Takeover, .. } =
            judge(Some(&h), &ch(3, 4, &abc, "", Some(&ks(&[3]))))
        else {
            panic!("takeover")
        };
        assert_eq!((state.admins.clone(), state.displaced.clone()), (ks(&[3]), ks(&[1])));
        let after = Held { epoch: 4, state, by: Some(k(3)), before: Some(h.state.clone()) };
        // Carol (admin now) can't take Alice (displaced) out, but may rename.
        assert_eq!(judge(Some(&after), &ch(3, 5, &ks(&[2, 3]), "", None)), Judge::Refuse);
        assert!(matches!(judge(Some(&after), &ch(3, 5, &abc, "Beach", None)), Judge::Accept { .. }));
        // Alice takes it back and the takeover ends.
        let Judge::Accept { state, .. } = judge(Some(&after), &ch(1, 5, &abc, "", Some(&ks(&[1])))) else {
            panic!("take back")
        };
        assert_eq!((state.admins, state.displaced), (ks(&[1]), vec![]));
        // Alice leaves while displaced: no longer displaced.
        let Judge::Accept { state, .. } = judge(Some(&after), &ch(1, 5, &ks(&[2, 3]), "", None)) else {
            panic!("leave")
        };
        assert_eq!((state.admins, state.displaced), (ks(&[3]), vec![]));
    }

    #[test]
    fn same_epoch_settles_the_same_in_both_orders() {
        let abc = ks(&[1, 2, 3]);
        let base = st(&[1, 2, 3], &[1, 2], &[]);
        let h3 = Held { epoch: 3, state: base.clone(), by: None, before: None };
        // Alice demotes Bob and Bob demotes Alice, both for epoch 4.
        let a_admins = [k(1)];
        let a_ev = ch(1, 4, &abc, "", Some(&a_admins));
        let b_admins = [k(2)];
        let b_ev = ch(2, 4, &abc, "", Some(&b_admins));
        let finish = |first: &Change<'_>, second: &Change<'_>| -> State {
            let Judge::Accept { state, .. } = judge(Some(&h3), first) else { panic!("first") };
            let h4 = Held { epoch: 4, state, by: Some(first.sender), before: Some(base.clone()) };
            match judge(Some(&h4), second) {
                Judge::Accept { state, replaces: true, .. } => state,
                Judge::Lost | Judge::KeyOnly => h4.state,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(finish(&a_ev, &b_ev), finish(&b_ev, &a_ev));
        assert_eq!(finish(&a_ev, &b_ev).admins, ks(&[1]));
        // A change beats a plain rekey, from a higher root too.
        let plain = ch(1, 4, &abc, "", None);
        let rename = ch(3, 4, &abc, "Beach", None);
        let h_admin3 = Held { epoch: 3, state: st(&[1, 2, 3], &[3], &[]), by: None, before: None };
        let Judge::Accept { state, .. } = judge(Some(&h_admin3), &plain) else { panic!() };
        let h4 = Held { epoch: 4, state, by: Some(k(1)), before: Some(h_admin3.state.clone()) };
        assert!(matches!(judge(Some(&h4), &rename), Judge::Accept { replaces: true, .. }));
        // The other way round, the plain rekey keeps only its key.
        let Judge::Accept { state, .. } = judge(Some(&h_admin3), &rename) else { panic!() };
        let h4 = Held { epoch: 4, state, by: Some(k(3)), before: Some(h_admin3.state.clone()) };
        assert_eq!(judge(Some(&h4), &plain), Judge::KeyOnly);
        // Refused against the state before: lost, quietly.
        let bob_rename = ch(2, 4, &abc, "X", None);
        assert_eq!(judge(Some(&h4), &bob_rename), Judge::Lost);
        // Unknown before: key only.
        let blind = Held { before: None, ..h4.clone() };
        assert_eq!(judge(Some(&blind), &bob_rename), Judge::KeyOnly);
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
