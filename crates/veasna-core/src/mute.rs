//! Chat notification mutes (PROTOCOL §7.1.2): muted chats stay quiet on every device of the
//! account. The mute travels in the own-device contact snapshot; per chat, the newest change wins.
use crate::{Core, Result};
use rusqlite::{OptionalExtension, params};
use veasna_proto::{body::MuteEntry, identity::PublicKey};

/// "Until I turn it back on": 9999-01-01.
pub const MUTE_FOREVER_MS: i64 = 253_370_764_800_000;
/// Most mute entries one snapshot carries (the newest changes).
const MAX_ENTRIES: usize = 500;
/// A change dated further ahead than this is ignored (§7.1).
const MAX_AHEAD_MS: i64 = 600_000;

fn valid_chat_id(id: u64) -> bool {
    (1_200_000_000_000_000..1_300_000_000_000_000).contains(&id)
        || (1_400_000_000_000_000..1_500_000_000_000_000).contains(&id)
}

impl Core {
    /// Until when (ms) a chat (a contact's root or a group's id) is muted; 0 when it isn't.
    /// The time may have passed: the mute ran out.
    pub fn muted_until(&self, chat: &PublicKey) -> Result<i64> {
        let id = self.sync_chat_id(chat)?;
        Ok(self
            .store
            .db
            .query_row("SELECT until_ms FROM mutes WHERE chat_id = ?1", [id as i64], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    }

    /// Whether a chat is muted at `now_ms`: no notifications for it.
    pub fn is_muted(&self, chat: &PublicKey, now_ms: i64) -> Result<bool> {
        Ok(self.muted_until(chat)? > now_ms)
    }

    /// Mutes a chat until `until_ms`, or unmutes it (`None`, or a time already past). The account's
    /// other devices follow through the next contact snapshot (§7.1.2).
    pub fn set_mute(&mut self, chat: &PublicKey, until_ms: Option<i64>, now_ms: i64) -> Result<()> {
        let id = self.sync_chat_id(chat)?;
        let until = until_ms.filter(|&u| u > now_ms).unwrap_or(0);
        let last: Option<i64> = self
            .store
            .db
            .query_row("SELECT updated_ms FROM mutes WHERE chat_id = ?1", [id as i64], |r| r.get(0))
            .optional()?;
        // Always later than what this device knew, so this change wins over every older one.
        let updated = last.map_or(now_ms, |l| now_ms.max(l.saturating_add(1)));
        self.store.db.execute(
            "INSERT OR REPLACE INTO mutes (chat_id, until_ms, updated_ms, here) VALUES (?1, ?2, ?3, 1)",
            params![id as i64, until, updated],
        )?;
        Ok(())
    }

    /// The mutes for the snapshot: unmutes and mutes that haven't run out, newest first.
    pub(crate) fn mute_entries(&self, now_ms: i64) -> Result<Vec<MuteEntry>> {
        let mut st = self.store.db.prepare(
            "SELECT chat_id, until_ms, updated_ms FROM mutes WHERE until_ms = 0 OR until_ms > ?1
             ORDER BY updated_ms DESC LIMIT ?2",
        )?;
        let rows = st.query_map(params![now_ms, MAX_ENTRIES as i64], |r| {
            Ok(MuteEntry { chat_id: r.get::<_, i64>(0)? as u64, until_ms: r.get(1)?, updated_ms: r.get(2)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest mute change made on this device, for the snapshot fingerprint. Changes taken
    /// from other devices don't count, so taking one never sends a snapshot back.
    pub(crate) fn newest_own_mute(&self) -> Result<i64> {
        Ok(self.store.db.query_row(
            "SELECT coalesce(max(updated_ms), 0) FROM mutes WHERE here = 1",
            [],
            |r| r.get(0),
        )?)
    }

    /// Takes the mutes from another own device's snapshot: per chat, the newer change wins.
    /// Returns true when a chat's mute changed here. Never marks anything to send.
    pub(crate) fn take_mutes(&mut self, entries: &[MuteEntry], now_ms: i64) -> Result<bool> {
        let mut changed = false;
        for e in entries.iter().take(MAX_ENTRIES) {
            if !valid_chat_id(e.chat_id) || e.updated_ms <= 0 || e.updated_ms > now_ms + MAX_AHEAD_MS {
                continue;
            }
            let old: Option<(i64, i64)> = self
                .store
                .db
                .query_row(
                    "SELECT until_ms, updated_ms FROM mutes WHERE chat_id = ?1",
                    [e.chat_id as i64],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if old.is_some_and(|(_, at)| at >= e.updated_ms) {
                continue;
            }
            let until = e.until_ms.max(0);
            self.store.db.execute(
                "INSERT OR REPLACE INTO mutes (chat_id, until_ms, updated_ms, here) VALUES (?1, ?2, ?3, 0)",
                params![e.chat_id as i64, until, e.updated_ms],
            )?;
            let was = old.is_some_and(|(u, _)| u > now_ms);
            if was != (until > now_ms) || (was && old.map(|(u, _)| u) != Some(until)) {
                changed = true;
            }
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use crate::{Core, Store};

    fn core(name: &str, t: i64) -> Core {
        Core::create(Store::open(":memory:", &[1; 32]).expect("store"), name, t).expect("core")
    }

    #[test]
    fn a_mute_follows_the_newest_change_and_settles() {
        let t0 = 1_767_225_600_000;
        let bob = core("Bob", t0);
        // Two devices of one account: the same root, so the same chat ids.
        let mut phone = core("Ana", t0);
        let mut laptop =
            Core::restore(Store::open(":memory:", &[2; 32]).expect("store"), &phone.phrase(), "Ana", t0)
                .expect("laptop");
        let chat = bob.root();
        phone.set_mute(&chat, Some(t0 + 3_600_000), t0 + 10).expect("mute");
        assert!(phone.is_muted(&chat, t0 + 20).expect("muted"));

        let snap = phone.mute_entries(t0 + 20).expect("entries");
        assert!(laptop.take_mutes(&snap, t0 + 30).expect("take"), "the laptop mutes it");
        assert!(laptop.is_muted(&chat, t0 + 40).expect("muted"));
        assert!(!laptop.take_mutes(&snap, t0 + 40).expect("again"), "taking again changes nothing");
        assert_eq!(laptop.newest_own_mute().expect("fp"), 0, "a taken mute never sends a snapshot back");

        laptop.set_mute(&chat, None, t0 + 50).expect("unmute");
        assert!(!laptop.take_mutes(&snap, t0 + 60).expect("old"), "the older mute doesn't win");
        let back = laptop.mute_entries(t0 + 60).expect("entries");
        assert!(phone.take_mutes(&back, t0 + 70).expect("take"), "the unmute follows");
        assert!(!phone.is_muted(&chat, t0 + 80).expect("muted"));

        // Passing the snapshots back and forth settles at once.
        for round in 0..3 {
            let a = phone.mute_entries(t0 + 90).expect("a");
            let b = laptop.mute_entries(t0 + 90).expect("b");
            assert!(!phone.take_mutes(&b, t0 + 90).expect("pa"), "phone settles ({round})");
            assert!(!laptop.take_mutes(&a, t0 + 90).expect("lb"), "laptop settles ({round})");
        }

        // A mute that ran out reads as not muted and leaves the snapshot.
        phone.set_mute(&chat, Some(t0 + 1_000), t0 + 100).expect("short");
        assert!(!phone.is_muted(&chat, t0 + 2_000).expect("ran out"));
        assert!(phone.mute_entries(t0 + 2_000).expect("e").is_empty());
    }

    #[test]
    fn bad_entries_are_ignored() {
        let t0 = 1_767_225_600_000;
        let mut a = core("Ana", t0);
        let bad = [
            veasna_proto::body::MuteEntry { chat_id: 7, until_ms: t0 + 1, updated_ms: t0 },
            veasna_proto::body::MuteEntry {
                chat_id: 1_200_000_000_000_001,
                until_ms: t0 + 1,
                updated_ms: t0 + 3_600_000,
            },
        ];
        assert!(!a.take_mutes(&bad, t0).expect("take"));
    }
}
