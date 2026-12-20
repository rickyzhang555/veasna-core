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
        Self { v: 1, caps: vec![CAP_GROUP_ADMIN.to_owned()] }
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

/// What a device holds of a group, to judge an incoming `group_event` (§4.8.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// The newest epoch held.
    pub epoch: u64,
    /// Its members, sorted.
    pub members: Vec<PublicKey>,
    /// Its admins as stored (only those who are members count).
    pub admins: Vec<PublicKey>,
    pub title: String,
    /// Who claimed the group at `epoch`, when that epoch came from a claim.
    pub claim_by: Option<PublicKey>,
}

impl Held {
    /// The admins of the newest epoch: in `admins` and in `members`.
    pub fn current_admins(&self) -> Vec<PublicKey> {
        self.admins.iter().filter(|a| self.members.contains(a)).copied().collect()
    }

    /// At least one admin.
    pub fn managed(&self) -> bool {
        !self.current_admins().is_empty()
    }
}

/// The incoming event, as [`Judge`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change<'a> {
    pub sender: PublicKey,
    pub epoch: u64,
    pub members: &'a [PublicKey],
    /// Empty means unchanged.
    pub title: &'a str,
    pub admins: Option<&'a [PublicKey]>,
}

/// What to do with a `group_event` (§4.8.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judge {
    /// Take it. `admins` are the group's admins from this epoch on (empty: unmanaged); `claim` is
    /// set when the event is a claim, whose sender is kept to settle a tie.
    Accept { admins: Vec<PublicKey>, claim: bool },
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

/// The rule of §4.8.7: compares a `group_event` with the newest epoch held. `held` is `None` for a
/// group this device doesn't hold yet, whose admins are then the event's (members only).
pub fn judge(held: Option<&Held>, c: &Change<'_>) -> Judge {
    let members = sorted(c.members);
    let given: Option<Vec<PublicKey>> =
        c.admins.map(|a| sorted(a).into_iter().filter(|x| members.contains(x)).collect());
    let Some(h) = held else {
        return Judge::Accept { admins: given.unwrap_or_default(), claim: false };
    };
    let held_members = sorted(&h.members);
    let cur = sorted(&h.current_admins());
    let same_members = members == held_members;
    let same_title = c.title.is_empty() || c.title == h.title;
    let is_member = held_members.contains(&c.sender);
    let claim_shape = same_members && same_title && is_member && given.as_deref() == Some(&[c.sender][..]);
    let leave_shape = is_member && members == minus(&held_members, &c.sender) && same_title;

    // A claim below the newest epoch held changes no admins; only its key is kept.
    if claim_shape && c.epoch < h.epoch {
        return Judge::Accept { admins: cur, claim: false };
    }
    // Two claims for one epoch: the lower sender root wins, in whichever order they arrive.
    if claim_shape
        && c.epoch == h.epoch
        && let Some(by) = h.claim_by
        && cur == [by]
    {
        return if c.sender <= by {
            Judge::Accept { admins: vec![c.sender], claim: true }
        } else {
            Judge::Refuse
        };
    }
    if cur.is_empty() {
        // Unmanaged: a claim makes it managed; anything else is taken as before §4.8.7.
        if claim_shape {
            return Judge::Accept { admins: vec![c.sender], claim: true };
        }
        return Judge::Accept { admins: Vec::new(), claim: false };
    }
    let leave_admins_ok = |a: &Option<Vec<PublicKey>>| match a {
        None => true,
        Some(a) => *a == cur || *a == minus(&cur, &c.sender),
    };
    if leave_shape && leave_admins_ok(&given) {
        return Judge::Accept { admins: minus(&cur, &c.sender), claim: false };
    }
    if cur.contains(&c.sender) {
        let next = given.unwrap_or_else(|| cur.iter().filter(|a| members.contains(a)).copied().collect());
        if cur.iter().all(|a| members.contains(a) && next.contains(a)) {
            return Judge::Accept { admins: next, claim: false };
        }
        return Judge::Refuse;
    }
    if same_members && same_title && given.as_ref().is_none_or(|a| *a == cur) {
        return Judge::Accept { admins: cur, claim: false };
    }
    Judge::Refuse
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

    fn held(members: &[u8], admins: &[u8]) -> Held {
        Held {
            epoch: 3,
            members: members.iter().map(|b| k(*b)).collect(),
            admins: admins.iter().map(|b| k(*b)).collect(),
            title: "Trip".into(),
            claim_by: None,
        }
    }

    fn ch<'a>(
        sender: u8,
        epoch: u64,
        members: &'a [PublicKey],
        title: &'a str,
        admins: Option<&'a [PublicKey]>,
    ) -> Change<'a> {
        Change { sender: k(sender), epoch, members, title, admins }
    }

    #[test]
    fn the_table_of_4_8_7() {
        let abc = [k(1), k(2), k(3)];
        let ab = [k(1), k(2)];
        let bc = [k(2), k(3)];
        let ac = [k(1), k(3)];
        let only_a = [k(1)];
        let only_b = [k(2)];
        let h = held(&[1, 2, 3], &[1]);
        // Alice (admin) renames.
        assert_eq!(
            judge(Some(&h), &ch(1, 4, &abc, "Beach", None)),
            Judge::Accept { admins: vec![k(1)], claim: false }
        );
        // Bob (member) renames: refused.
        assert_eq!(judge(Some(&h), &ch(2, 4, &abc, "Beach", None)), Judge::Refuse);
        // Bob rekeys with the same state: key only.
        assert_eq!(
            judge(Some(&h), &ch(2, 4, &abc, "", None)),
            Judge::Accept { admins: vec![k(1)], claim: false }
        );
        // Bob leaves.
        assert_eq!(
            judge(Some(&h), &ch(2, 4, &ac, "", None)),
            Judge::Accept { admins: vec![k(1)], claim: false }
        );
        // Bob removes Carol: refused.
        assert_eq!(judge(Some(&h), &ch(2, 4, &ab, "", None)), Judge::Refuse);
        // Alice removes Carol and makes Bob admin.
        assert_eq!(
            judge(Some(&h), &ch(1, 4, &ab, "", Some(&ab))),
            Judge::Accept { admins: vec![k(1), k(2)], claim: false }
        );
        // An admin's event that drops another admin is refused.
        let h2 = held(&[1, 2, 3], &[1, 2]);
        assert_eq!(judge(Some(&h2), &ch(1, 4, &abc, "", Some(&only_a))), Judge::Refuse);
        assert_eq!(judge(Some(&h2), &ch(1, 4, &ac, "", None)), Judge::Refuse);
        // The only admin leaves from an app that leaves admins_hex out: unmanaged after.
        assert_eq!(judge(Some(&h), &ch(1, 4, &bc, "", None)), Judge::Accept { admins: vec![], claim: false });
        // admins_hex naming a root that isn't a member: that root is not an admin.
        assert_eq!(
            judge(Some(&h), &ch(1, 4, &abc, "", Some(&[k(1), k(9)]))),
            Judge::Accept { admins: vec![k(1)], claim: false }
        );
        // Unmanaged: a claim, and an older app's change.
        let u = held(&[1, 2, 3], &[]);
        assert_eq!(
            judge(Some(&u), &ch(2, 4, &abc, "", Some(&only_b))),
            Judge::Accept { admins: vec![k(2)], claim: true }
        );
        assert_eq!(
            judge(Some(&u), &ch(3, 4, &ab, "X", None)),
            Judge::Accept { admins: vec![], claim: false }
        );
        // A new group takes the event's admins.
        assert_eq!(
            judge(None, &ch(1, 1, &abc, "Trip", Some(&only_a))),
            Judge::Accept { admins: vec![k(1)], claim: false }
        );
    }

    #[test]
    fn two_claims_for_one_epoch_lower_root_wins_both_ways() {
        let abc = [k(1), k(2), k(3)];
        let (a, b) = ([k(1)], [k(2)]);
        let u = held(&[1, 2, 3], &[]);
        // Bob's claim first, then Alice's (lower): Alice wins.
        let Judge::Accept { admins, claim: true } = judge(Some(&u), &ch(2, 4, &abc, "", Some(&b))) else {
            panic!()
        };
        let after_b = Held { epoch: 4, admins, claim_by: Some(k(2)), ..u.clone() };
        assert_eq!(
            judge(Some(&after_b), &ch(1, 4, &abc, "", Some(&a))),
            Judge::Accept { admins: vec![k(1)], claim: true }
        );
        // Alice's first, then Bob's: Bob's is refused.
        let after_a = Held { epoch: 4, admins: vec![k(1)], claim_by: Some(k(1)), ..u };
        assert_eq!(judge(Some(&after_a), &ch(2, 4, &abc, "", Some(&b))), Judge::Refuse);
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
        assert!(DeviceCaps::ours().names().contains(&CAP_GROUP_ADMIN.to_string()));
    }
}
