//! Endorsing contacts (PROTOCOL §2.7): signing an endorsement, keeping the ones given and
//! received, and the `endorsement` note that carries them.

use crate::{ContactState, Core, Event, Result};
use rusqlite::{OptionalExtension, params};
use veasna_proto::body::{Body, EndorsementNote};
use veasna_proto::envelope::Kind;
use veasna_proto::identity::PublicKey;
use veasna_proto::rep::Endorsement;

/// An approved contact can be endorsed after this long (§2.7.1).
pub const ENDORSE_AFTER_MS: i64 = 3 * 86_400_000;

/// Whether this account may endorse a person now, and if not, why.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum EndorseState {
    /// Not an approved contact.
    NotContact,
    /// Approved, but not 3 days ago yet.
    TooSoon { from_ms: i64 },
    /// Already endorsed by this account.
    Done,
    /// Below Trusted and without a badge: endorsements wouldn't count yet.
    NeedTrusted,
    /// May endorse.
    Yes,
}

/// An endorsement this account received.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Received {
    pub endorser_hex: String,
    pub reason: String,
    pub issued_ms: i64,
}

impl Core {
    /// May this account endorse `subject` now (§2.7.1)?
    pub fn endorse_state(&self, subject: &PublicKey, now_ms: i64) -> Result<EndorseState> {
        let row: Option<(String, i64)> = self
            .store
            .db
            .query_row(
                "SELECT state, approved_ms FROM contacts WHERE root = ?1",
                params![&subject[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((state, approved_ms)) = row else { return Ok(EndorseState::NotContact) };
        if state != ContactState::Approved.as_str() {
            return Ok(EndorseState::NotContact);
        }
        if self.endorsed(&self.root(), subject)? {
            return Ok(EndorseState::Done);
        }
        if approved_ms + ENDORSE_AFTER_MS > now_ms {
            return Ok(EndorseState::TooSoon { from_ms: approved_ms + ENDORSE_AFTER_MS });
        }
        let me = self.root();
        let level = self.reputation(&me, now_ms)?.map(|r| r.level).unwrap_or(0);
        if level == 0 && self.badges(&me)? & veasna_proto::honour::bits::RANKED == 0 {
            return Ok(EndorseState::NeedTrusted);
        }
        Ok(EndorseState::Yes)
    }

    fn endorsed(&self, endorser: &PublicKey, subject: &PublicKey) -> Result<bool> {
        Ok(self
            .store
            .db
            .query_row(
                "SELECT 1 FROM endorsements WHERE endorser = ?1 AND subject = ?2",
                params![&endorser[..], &subject[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Signs an endorsement of an approved contact, with the evidence a relay needs (§2.7.5):
    /// our own stamp and badge certificates. Nothing is kept or sent until
    /// [`Core::endorsement_taken`] (after a relay took it).
    pub fn prepare_endorsement(
        &self,
        subject: &PublicKey,
        reason: &str,
        now_ms: i64,
    ) -> Result<EndorsementNote> {
        match self.endorse_state(subject, now_ms)? {
            EndorseState::Yes => {}
            EndorseState::NotContact => return Err(crate::Error::NotAContact),
            EndorseState::TooSoon { .. } => {
                return Err(crate::Error::Invalid("endorse after 3 days as contacts"));
            }
            EndorseState::Done => return Err(crate::Error::Invalid("already endorsed")),
            EndorseState::NeedTrusted => {
                return Err(crate::Error::Invalid("endorsing needs Trusted or a badge"));
            }
        }
        let e = Endorsement::sign(&self.root, subject, now_ms.max(0) as u64, reason)?;
        let stamp = self.own_stamp_hex(now_ms)?;
        let badges = self.own_honour_hex()?;
        Ok(EndorsementNote {
            e: hex::encode(&e.raw),
            stamp,
            badges: if badges.is_empty() { None } else { Some(badges) },
        })
    }

    /// A relay took the endorsement: keep it and tell the subject and our other devices.
    pub fn endorsement_taken(&mut self, note: &EndorsementNote, now_ms: i64) -> Result<()> {
        let raw = hex::decode(&note.e).map_err(|_| crate::Error::Invalid("endorsement hex"))?;
        let e = Endorsement::verify(&raw)?;
        self.keep_endorsement(&e)?;
        self.send(
            &e.subject,
            Kind::Edit,
            &Body::note(|b| b.endorsement = Some(note.clone())),
            false,
            now_ms,
        )?;
        self.send_own(&Body::note(|b| b.endorsement = Some(note.clone())), now_ms)?;
        Ok(())
    }

    fn keep_endorsement(&self, e: &Endorsement) -> Result<bool> {
        let n = self.store.db.execute(
            "INSERT OR IGNORE INTO endorsements (endorser, subject, raw, issued_ms) VALUES (?1, ?2, ?3, ?4)",
            params![&e.endorser[..], &e.subject[..], &e.raw, e.issued_at_ms as i64],
        )?;
        Ok(n > 0)
    }

    /// An `endorsement` note: a contact endorsed us, or another of our devices endorsed someone.
    pub(crate) fn take_endorsement(
        &mut self,
        sender: &PublicKey,
        n: &EndorsementNote,
        _now_ms: i64,
    ) -> Result<Event> {
        let Ok(raw) = hex::decode(&n.e) else { return Ok(Event::Ignored) };
        let Ok(e) = Endorsement::verify(&raw) else { return Ok(Event::Ignored) };
        let me = self.root();
        let ours = e.endorser == *sender && (e.subject == me || e.endorser == me);
        if !ours || !self.keep_endorsement(&e)? {
            return Ok(Event::Ignored);
        }
        Ok(Event::BadgesChanged {
            root_hex: hex::encode(if e.subject == me { e.endorser } else { e.subject }),
        })
    }

    /// Endorsements this account received, newest first.
    pub fn endorsements_received(&self) -> Result<Vec<Received>> {
        let me = self.root();
        let mut st = self
            .store
            .db
            .prepare("SELECT raw FROM endorsements WHERE subject = ?1 ORDER BY issued_ms DESC")?;
        let rows: Vec<Vec<u8>> =
            st.query_map(params![&me[..]], |r| r.get(0))?.filter_map(|r| r.ok()).collect();
        Ok(rows
            .iter()
            .filter_map(|raw| Endorsement::verify(raw).ok())
            .map(|e| Received {
                endorser_hex: hex::encode(e.endorser),
                reason: e.reason,
                issued_ms: e.issued_at_ms as i64,
            })
            .collect())
    }

    /// The signature of a `@@name` request by our root (§2.7.2).
    pub fn name_request_sig(&self, name: &str, seq: u16, kind: u8) -> Result<[u8; 64]> {
        Ok(veasna_proto::rep::name_request_sig(&self.root, name, seq, kind)?)
    }

    /// Our stamp, to pass on to every approved contact after it changed (a new `@@name`).
    pub fn rep_changed(&mut self, now_ms: i64) -> Result<()> {
        for root in self.approved_roots()? {
            self.send_rep(&root, now_ms)?;
        }
        Ok(())
    }
}
