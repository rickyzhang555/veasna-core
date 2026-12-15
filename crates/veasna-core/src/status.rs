//! Online, away and last seen for contacts, through their relay mailboxes (PROTOCOL §9.8).
//!
//! The parts that need the database or the device keys live here on [`Core`]; the network side
//! (sending beats in mailbox sessions, asking relays) is on [`crate::net::Node`].

use crate::Core;
use crate::error::Result;
use veasna_proto::identity::PublicKey;
use veasna_proto::mailbox::{self, Beat, BeatState};

/// Meta key: who may see this person's online status.
const META_VISIBILITY: &str = "status_visibility";
/// Meta key: the last beat `seq` this device used (it must only grow).
const META_BEAT_SEQ: &str = "status_beat_seq";

/// Who may see this person's online status (PROTOCOL §9.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Visibility {
    /// Anyone who knows the mailbox.
    Everybody,
    /// Contacts, who prove it with the pass we gave them.
    #[default]
    Contacts,
    /// Nobody, and we then see nobody's status either.
    Nobody,
}

impl Visibility {
    /// The word the relay reads in `register.visibility`.
    pub fn wire(self) -> &'static str {
        match self {
            Self::Everybody => "public",
            Self::Contacts => "contacts",
            Self::Nobody => "none",
        }
    }

    /// Reads the wire word (or the setting's own words); anything else is `Contacts`.
    pub fn parse(s: &str) -> Self {
        match s {
            "public" | "everybody" => Self::Everybody,
            "none" | "nobody" => Self::Nobody,
            _ => Self::Contacts,
        }
    }
}

/// How a contact is, as the app shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContactStatus {
    pub state: mailbox::PersonState,
    /// When they were last online (ms; 0 when unknown).
    pub last_seen_ms: u64,
}

impl ContactStatus {
    /// What we show when we can't tell: "last seen recently".
    pub const RECENTLY: Self = Self { state: mailbox::PersonState::Recently, last_seen_ms: 0 };

    /// The better of two answers (two relays): online, then away, then offline with the newer
    /// last seen, then recently.
    pub fn best(self, other: Self) -> Self {
        use mailbox::PersonState::*;
        let rank = |s: mailbox::PersonState| match s {
            Online => 3,
            Away => 2,
            Offline => 1,
            Recently => 0,
        };
        match rank(self.state).cmp(&rank(other.state)) {
            std::cmp::Ordering::Greater => self,
            std::cmp::Ordering::Less => other,
            std::cmp::Ordering::Equal if other.last_seen_ms > self.last_seen_ms => other,
            std::cmp::Ordering::Equal => self,
        }
    }
}

impl Core {
    /// Who may see this person's online status (default: contacts).
    pub fn status_visibility(&self) -> Result<Visibility> {
        Ok(self
            .store
            .meta(META_VISIBILITY)?
            .map(|v| Visibility::parse(&String::from_utf8_lossy(&v)))
            .unwrap_or_default())
    }

    /// Sets who may see this person's online status; relays learn it at the next registration.
    pub fn set_status_visibility(&self, v: Visibility) -> Result<()> {
        self.store.set_meta(META_VISIBILITY, v.wire().as_bytes())
    }

    /// A signed beat for this device on its own mailbox. `seq` is the time, kept above every
    /// earlier one, so a later beat always wins.
    pub fn sign_beat(&self, state: BeatState, now_ms: i64) -> Result<Beat> {
        let now = u64::try_from(now_ms).unwrap_or(0);
        let last = u64::try_from(self.store_meta_i64(META_BEAT_SEQ)?).unwrap_or(0);
        let seq = now.max(last + 1);
        self.set_store_meta_i64(META_BEAT_SEQ, i64::try_from(seq).unwrap_or(i64::MAX))?;
        let tag = veasna_proto::identity::mailbox_tag(&self.root());
        Ok(mailbox::beat(&self.dev, &tag, state, seq, now))
    }

    /// A status question about `root`, signed with the pass they gave us, and the relays to ask
    /// (their relay mailboxes, at most 2). None when we have no pass or mailbox for them.
    pub fn status_ask(
        &self,
        root: &PublicKey,
        now_ms: i64,
    ) -> Result<Option<(mailbox::StatusAsk, Vec<mailbox::MailboxAddr>)>> {
        let Some((places, seed)) = self.contact_mailboxes(root)? else { return Ok(None) };
        let tag = veasna_proto::identity::mailbox_tag(root);
        let at_ms = u64::try_from(now_ms).unwrap_or(0);
        let ask = mailbox::StatusAsk {
            mailbox: hex::encode(tag),
            at_ms,
            pass_pub: hex::encode(mailbox::pass_public(&seed)),
            sig: hex::encode(mailbox::presence_lookup_sig(&seed, &tag, at_ms)),
        };
        Ok(Some((ask, places.into_iter().take(mailbox::MAX_MAILBOXES).collect())))
    }
}

/// When the next beat to a relay is due: at once for a new state, else every 5 minutes while
/// active and every 15 while away (PROTOCOL §9.8).
pub fn beat_due(last: Option<(BeatState, std::time::Instant)>, state: BeatState) -> bool {
    match last {
        None => true,
        Some((s, _)) if s != state => true,
        Some((s, at)) => {
            let every = if s == BeatState::Away { 15 * 60 } else { 5 * 60 };
            at.elapsed() >= std::time::Duration::from_secs(every)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mailbox::PersonState::*;

    #[test]
    fn visibility_reads_and_writes() {
        for v in [Visibility::Everybody, Visibility::Contacts, Visibility::Nobody] {
            assert_eq!(Visibility::parse(v.wire()), v);
        }
        assert_eq!(Visibility::parse("whatever"), Visibility::Contacts);
    }

    #[test]
    fn beats_are_due_on_a_change_or_after_their_interval() {
        let now = std::time::Instant::now();
        assert!(beat_due(None, BeatState::Active));
        assert!(!beat_due(Some((BeatState::Active, now)), BeatState::Active));
        assert!(beat_due(Some((BeatState::Active, now)), BeatState::Away));
        assert!(beat_due(Some((BeatState::Active, now)), BeatState::Offline));
        if let Some(old) = now.checked_sub(std::time::Duration::from_secs(6 * 60)) {
            assert!(beat_due(Some((BeatState::Active, old)), BeatState::Active));
            assert!(!beat_due(Some((BeatState::Away, old)), BeatState::Away));
        }
    }

    #[test]
    fn the_best_answer_wins() {
        let s = |state, last_seen_ms| ContactStatus { state, last_seen_ms };
        assert_eq!(s(Offline, 5).best(s(Online, 0)).state, Online);
        assert_eq!(s(Away, 5).best(s(Offline, 9)).state, Away);
        assert_eq!(s(Offline, 5).best(s(Offline, 9)).last_seen_ms, 9);
        assert_eq!(ContactStatus::RECENTLY.best(s(Offline, 1)).state, Offline);
    }
}
