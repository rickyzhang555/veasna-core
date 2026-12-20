//! Pinned messages that follow the account's devices (PROTOCOL §7.4).
//!
//! A pin is keyed by conversation, author root and the message's `random_id`; the larger
//! `(clock, dev)` wins and an unpin stays as a tombstone. A pin or unpin made here marks its row
//! *to send*; [`Core::send_own_pins`] sends those rows, one note per conversation. Applying a
//! note never marks a row, a snapshot is only sent to answer an `ask`, and a snapshot is never
//! answered, so the notes can't loop.

use crate::{Core, Error, Event, Message, Result, key32};
use rusqlite::{OptionalExtension, params};
use veasna_proto::body::Body;
use veasna_proto::identity::PublicKey;
use veasna_proto::pins::{CheckedPin, MAX_ITEMS_PER_ANSWER, MAX_SHOWN, OwnPins};

/// A device asks for a snapshot at most this often (§7.4).
const ASK_EVERY_MS: i64 = 86_400_000;
/// A device answers a given device's ask at most this often (§7.4).
const ANSWER_EVERY_MS: i64 = 30 * 60_000;
const META_ASKED: &str = "own_pins_asked_ms";
const META_DROPPED: &str = "own_pins_dropped";

type PinRow = (Vec<u8>, Vec<u8>, i64, bool, i64, Vec<u8>);

fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn checked(r: PinRow) -> Result<CheckedPin> {
    Ok(CheckedPin {
        conv: key32(&r.0)?,
        author: key32(&r.1)?,
        random_id: r.2,
        pinned: r.3,
        clock: r.4,
        dev: key32(&r.5)?,
    })
}

impl Core {
    /// Pins a message in `chat`, on this device and (by a note) on the account's other devices.
    pub fn pin_message(&mut self, chat: &PublicKey, message_id: i64, now_ms: i64) -> Result<()> {
        self.set_pin(chat, message_id, true, now_ms)
    }

    /// Unpins a message in `chat`, on every own device. Takes the time from the system clock;
    /// [`Core::unpin_message_at`] takes it from the caller.
    pub fn unpin_message(&mut self, chat: &PublicKey, message_id: i64) -> Result<()> {
        self.set_pin(chat, message_id, false, wall_ms())
    }

    /// Unpins a message in `chat` at `now_ms`, on every own device.
    pub fn unpin_message_at(&mut self, chat: &PublicKey, message_id: i64, now_ms: i64) -> Result<()> {
        self.set_pin(chat, message_id, false, now_ms)
    }

    fn set_pin(&mut self, chat: &PublicKey, message_id: i64, pinned: bool, now_ms: i64) -> Result<()> {
        let conv = self.conv_of(chat)?;
        let msg: Option<(Vec<u8>, i64, bool)> = self
            .store
            .db
            .query_row(
                "SELECT sender_root, random_id, deleted FROM messages WHERE id = ?1 AND conv = ?2",
                params![message_id, &conv[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((author, random_id, deleted)) = msg else {
            return if pinned { Err(Error::Invalid("no such message in this chat")) } else { Ok(()) };
        };
        if pinned && deleted {
            return Err(Error::Invalid("no such message in this chat"));
        }
        let held: Option<(i64, bool)> = self
            .store
            .db
            .query_row(
                "SELECT clock, pinned FROM own_pins WHERE conv = ?1 AND author = ?2 AND random_id = ?3",
                params![&conv[..], &author, random_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if !pinned && held.is_none_or(|(_, p)| !p) {
            return Ok(());
        }
        // A local change always moves past what is held (§7.4 "Order").
        let clock = now_ms.max(held.map_or(0, |(c, _)| c.saturating_add(1)));
        self.store.db.execute(
            "INSERT INTO own_pins (conv, author, random_id, pinned, clock, dev, to_send)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)
             ON CONFLICT(conv, author, random_id)
             DO UPDATE SET pinned = ?4, clock = ?5, dev = ?6, to_send = 1",
            params![&conv[..], &author, random_id, pinned, clock, &self.cert().device_sign_pub[..]],
        )?;
        Ok(())
    }

    /// Pinned messages for `chat`: the newest 100 by `(clock, dev)` whose message is here and not
    /// deleted, newest first.
    pub fn pinned_messages(&self, chat: &PublicKey) -> Result<Vec<Message>> {
        let conv = self.conv_of(chat)?;
        let mut stmt = self.store.db.prepare(
            "SELECT m.id FROM own_pins p
             JOIN messages m ON m.conv = p.conv AND m.sender_root = p.author AND m.random_id = p.random_id
             WHERE p.conv = ?1 AND p.pinned = 1 AND m.deleted = 0
             ORDER BY p.clock DESC, p.dev DESC LIMIT ?2",
        )?;
        let ids: Vec<i64> = stmt
            .query_map(params![&conv[..], MAX_SHOWN as i64], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(m) = self.message(id)? {
                out.push(m);
            }
        }
        Ok(out)
    }

    /// How many local pins the upgrade to account-wide pins dropped because their message is
    /// no longer on this device (§7.4), so the app can say so.
    pub fn pins_dropped_by_upgrade(&self) -> Result<i64> {
        Ok(self
            .store
            .meta(META_DROPPED)?
            .and_then(|v| String::from_utf8(v).ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0))
    }

    /// Sends every pin row marked *to send*, one note per conversation with each row once in its
    /// latest state (§7.4). A row stays marked until its note is queued. Call it every few
    /// seconds; returns the notes queued.
    pub fn send_own_pins(&mut self, now_ms: i64) -> Result<usize> {
        let rows: Vec<PinRow> = {
            let mut st = self.store.db.prepare(
                "SELECT conv, author, random_id, pinned, clock, dev FROM own_pins
                 WHERE to_send = 1 ORDER BY conv, clock DESC",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
                .collect::<std::result::Result<_, _>>()?
        };
        let mut sent = 0;
        let mut i = 0;
        while i < rows.len() {
            let conv = rows[i].0.clone();
            let mut batch = Vec::new();
            while i < rows.len() && rows[i].0 == conv {
                batch.push(checked(rows[i].clone())?);
                i += 1;
            }
            let items: Vec<_> = batch.iter().map(CheckedPin::to_item).collect();
            for note in OwnPins::deltas(&items) {
                sent += self.send_pins_note(note, now_ms)?;
            }
            // Only rows not changed again meanwhile are done.
            for p in &batch {
                self.store.db.execute(
                    "UPDATE own_pins SET to_send = 0
                     WHERE conv = ?1 AND author = ?2 AND random_id = ?3 AND clock = ?4 AND dev = ?5",
                    params![&p.conv[..], &p.author[..], p.random_id, p.clock, &p.dev[..]],
                )?;
            }
        }
        Ok(sent)
    }

    /// Seals one `own_pins` note to the own devices; a note too large for an envelope goes as two
    /// halves. Returns the notes queued.
    fn send_pins_note(&mut self, note: OwnPins, now_ms: i64) -> Result<usize> {
        let body = Body::note(|b| b.own_pins = Some(note.clone()));
        match self.send_own(&body, now_ms) {
            Ok(_) => Ok(1),
            Err(Error::Protocol(veasna_proto::Error::TooLarge)) if note.items.len() > 1 => {
                let half = note.items.len() / 2;
                let (a, b) = note.items.split_at(half);
                let part =
                    |items: &[veasna_proto::pins::PinItem]| OwnPins { items: items.to_vec(), ..note.clone() };
                Ok(self.send_pins_note(part(a), now_ms)? + self.send_pins_note(part(b), now_ms)?)
            }
            Err(e) => Err(e),
        }
    }

    /// Asks the account's other devices for a pins snapshot, when the last ask is more than 24 h
    /// old (§7.4). Call it at start and on coming back online. Returns true when it asked.
    pub fn ask_own_pins(&mut self, now_ms: i64) -> Result<bool> {
        let last = self.store_meta_i64(META_ASKED)?;
        if last > 0 && now_ms - last < ASK_EVERY_MS && last <= now_ms {
            return Ok(false);
        }
        self.send_own(&Body::note(|b| b.own_pins = Some(OwnPins::ask())), now_ms)?;
        self.set_store_meta_i64(META_ASKED, now_ms)?;
        Ok(true)
    }

    /// An `own_pins` note from another device of this account (§7.4).
    pub(crate) fn take_own_pins(&mut self, note: &OwnPins, from: &PublicKey, now_ms: i64) -> Result<Event> {
        if *from == self.cert().device_sign_pub {
            return Ok(Event::Ignored);
        }
        if note.ask && !note.snapshot {
            self.answer_pins_ask(from, now_ms)?;
            return Ok(Event::Ignored);
        }
        let mut changed = false;
        for item in &note.items {
            let Some(p) = item.check(now_ms) else { continue };
            changed |= self.merge_pin(&p)?;
        }
        // Pins live in the chat screen, which reloads on this event (as wallpapers do).
        Ok(if changed { Event::ContactsChanged } else { Event::Ignored })
    }

    /// Keeps `p` when it beats what is held for its key. Never marks anything to send.
    fn merge_pin(&mut self, p: &CheckedPin) -> Result<bool> {
        let held: Option<(i64, Vec<u8>)> = self
            .store
            .db
            .query_row(
                "SELECT clock, dev FROM own_pins WHERE conv = ?1 AND author = ?2 AND random_id = ?3",
                params![&p.conv[..], &p.author[..], p.random_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if !p.beats(held.as_ref().map(|(c, d)| (*c, d.as_slice()))) {
            return Ok(false);
        }
        // A newer state from another device replaces ours, and ours no longer needs sending.
        self.store.db.execute(
            "INSERT INTO own_pins (conv, author, random_id, pinned, clock, dev, to_send)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)
             ON CONFLICT(conv, author, random_id)
             DO UPDATE SET pinned = ?4, clock = ?5, dev = ?6, to_send = 0",
            params![&p.conv[..], &p.author[..], p.random_id, p.pinned, p.clock, &p.dev[..]],
        )?;
        Ok(true)
    }

    /// Answers an ask with everything held, tombstones too, newest first and at most 2,000
    /// items; even when nothing is held. At most once per 30 minutes per asking device.
    fn answer_pins_ask(&mut self, from: &PublicKey, now_ms: i64) -> Result<()> {
        let last: Option<i64> = self
            .store
            .db
            .query_row("SELECT at_ms FROM own_pins_answered WHERE device = ?1", params![&from[..]], |r| {
                r.get(0)
            })
            .optional()?;
        if last.is_some_and(|t| now_ms - t < ANSWER_EVERY_MS && t <= now_ms) {
            return Ok(());
        }
        let rows: Vec<PinRow> = {
            let mut st = self.store.db.prepare(
                "SELECT conv, author, random_id, pinned, clock, dev FROM own_pins
                 ORDER BY clock DESC, dev DESC LIMIT ?1",
            )?;
            st.query_map(params![MAX_ITEMS_PER_ANSWER as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })?
            .collect::<std::result::Result<_, _>>()?
        };
        let items = rows.into_iter().map(|r| checked(r).map(|p| p.to_item())).collect::<Result<Vec<_>>>()?;
        self.store.db.execute(
            "INSERT INTO own_pins_answered (device, at_ms) VALUES (?1, ?2)
             ON CONFLICT(device) DO UPDATE SET at_ms = ?2",
            params![&from[..], now_ms],
        )?;
        for note in OwnPins::snapshot(&items, now_ms) {
            self.send_pins_note(note, now_ms)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{Core, Store};
    use rusqlite::params;

    const T0: i64 = 1_767_225_600_000;

    #[test]
    fn old_local_pins_convert_once() {
        let mut a = Core::create(Store::open(":memory:", &[1; 32]).expect("store"), "Alice", T0).expect("a");
        let mut b = Core::create(Store::open(":memory:", &[2; 32]).expect("store"), "Bob", T0).expect("b");
        let link = b.card_link("https://relay.example.org/", &[], T0).expect("link");
        a.add_contact(&link, "", T0).expect("add");
        for o in a.due(T0).expect("due") {
            for e in &o.envelopes {
                let _ = b.receive(e, T0); // Some envelopes are for other devices; only the request matters.
            }
        }
        b.accept_contact(&a.root(), T0 + 1).expect("accept");
        for o in b.due(T0 + 1).expect("due") {
            for e in &o.envelopes {
                let _ = a.receive(e, T0 + 1); // As above.
            }
        }
        let m1 = a.send_text(&b.root(), "one", None, T0 + 2).expect("m1");
        let m2 = a.send_text(&b.root(), "two", None, T0 + 3).expect("m2");
        let conv = a.conv_of(&b.root()).expect("conv");
        // Pins as builds before §7.4 kept them: by local row id, one row gone.
        a.store.db.execute("DELETE FROM own_pins", []).expect("clear");
        for (id, at) in [(m1.id, T0 + 10), (m2.id, T0 + 20), (9_999, T0 + 30)] {
            a.store
                .db
                .execute(
                    "INSERT INTO pinned_messages (conv, message_id, pinned_ms) VALUES (?1, ?2, ?3)",
                    params![&conv[..], id, at],
                )
                .expect("old row");
        }
        let migration = crate::store::MIGRATIONS[17];
        a.store.db.execute_batch(migration).expect("convert");
        let pins = a.pinned_messages(&b.root()).expect("pins");
        assert_eq!(pins.iter().map(|m| m.id).collect::<Vec<_>>(), vec![m2.id, m1.id]);
        assert_eq!(a.pins_dropped_by_upgrade().expect("dropped"), 1);
        let dev: Vec<u8> = a
            .store
            .db
            .query_row("SELECT dev FROM own_pins WHERE random_id = ?1", params![m1.random_id], |r| r.get(0))
            .expect("dev");
        assert_eq!(dev, a.cert().device_sign_pub.to_vec(), "this device pinned them");
        // Converted pins reach the other devices once, and running it again changes nothing.
        assert_eq!(a.send_own_pins(T0 + 40).expect("send"), 1);
        assert_eq!(a.send_own_pins(T0 + 41).expect("nothing left"), 0);
        a.store.db.execute_batch(migration).expect("again");
        assert_eq!(a.pinned_messages(&b.root()).expect("pins").len(), 2);
        assert_eq!(a.pins_dropped_by_upgrade().expect("dropped"), 1);
    }
}
