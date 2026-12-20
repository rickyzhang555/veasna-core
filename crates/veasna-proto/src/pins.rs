//! Personal pins on all of an account's devices: the `own_pins` note. PROTOCOL §7.4.
//!
//! The note travels alone (§4.5) in the account's own conversation. This module holds its shape,
//! the checks on one item and the `(clock, dev)` order; the engine keeps the table.

use serde::{Deserialize, Deserializer, Serialize};

/// Items in one `own_pins` note, at most (§11).
pub const MAX_ITEMS_PER_NOTE: usize = 200;
/// Items in one snapshot answer, over all its notes, at most (§11).
pub const MAX_ITEMS_PER_ANSWER: usize = 2_000;
/// Pinned items shown per conversation: the newest by `(clock, dev)` (§11).
pub const MAX_SHOWN: usize = 100;
/// An item dated further ahead than this is ignored (§7.4, §12).
pub const MAX_AHEAD_MS: i64 = 10 * 60_000;
/// Body JSON per note kept under this, so the sealed envelope (hex ciphertext, wraps for every
/// own device, the ML-DSA signature) stays inside 64 KiB (§11).
pub const MAX_NOTE_JSON: usize = 20 * 1024;

/// One pin or unpin. `(conv, author, target_id)` names the message; the larger `(clock, dev)`
/// wins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinItem {
    /// The conversation: DM conversation id or `group_uid`, 64 hex.
    pub conv: String,
    /// The message author's root, 64 hex.
    pub author: String,
    /// The message's `random_id` as a decimal string.
    pub target_id: String,
    pub pinned: bool,
    pub clock: i64,
    /// The device that pinned or unpinned: its signing key, 64 hex.
    pub dev: String,
}

/// An item that passed [`PinItem::check`], with its keys decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedPin {
    pub conv: [u8; 32],
    pub author: [u8; 32],
    pub random_id: i64,
    pub pinned: bool,
    pub clock: i64,
    pub dev: [u8; 32],
}

impl CheckedPin {
    /// True when this item wins over what is held for its key (§7.4 "Order"): a greater
    /// `(clock, dev)`. `dev` bytes compare as their lowercase hex does.
    pub fn beats(&self, held: Option<(i64, &[u8])>) -> bool {
        held.is_none_or(|(clock, dev)| (self.clock, &self.dev[..]) > (clock, dev))
    }

    /// The wire form.
    pub fn to_item(&self) -> PinItem {
        PinItem {
            conv: hex::encode(self.conv),
            author: hex::encode(self.author),
            target_id: self.random_id.to_string(),
            pinned: self.pinned,
            clock: self.clock,
            dev: hex::encode(self.dev),
        }
    }
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || s.bytes().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

impl PinItem {
    /// The item's keys decoded, or `None` when it must be ignored: a malformed key or
    /// `target_id`, a clock that is not positive, or one more than 10 minutes ahead of `now_ms`.
    pub fn check(&self, now_ms: i64) -> Option<CheckedPin> {
        if self.clock <= 0 || self.clock > now_ms.saturating_add(MAX_AHEAD_MS) {
            return None;
        }
        let random_id: i64 = self.target_id.parse().ok()?;
        if random_id.to_string() != self.target_id {
            return None;
        }
        Some(CheckedPin {
            conv: hex32(&self.conv)?,
            author: hex32(&self.author)?,
            random_id,
            pinned: self.pinned,
            clock: self.clock,
            dev: hex32(&self.dev)?,
        })
    }
}

fn one() -> u32 {
    1
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Items one by one: an item of the wrong shape is skipped, not the whole note.
fn items<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PinItem>, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    let serde_json::Value::Array(list) = v else { return Ok(Vec::new()) };
    Ok(list.into_iter().filter_map(|i| serde_json::from_value(i).ok()).collect())
}

/// The `own_pins` body field (§7.4): changes (`items`), an `ask` for a snapshot, or a
/// `snapshot` answer with `as_of`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnPins {
    #[serde(default = "one")]
    pub v: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ask: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub snapshot: bool,
    /// The answering device's clock, on a snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<i64>,
    #[serde(default, deserialize_with = "items", skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<PinItem>,
}

impl OwnPins {
    /// An ask for a snapshot.
    pub fn ask() -> Self {
        Self { v: 1, ask: true, snapshot: false, as_of: None, items: Vec::new() }
    }

    /// Changes, cut into notes of at most [`MAX_ITEMS_PER_NOTE`] items and [`MAX_NOTE_JSON`]
    /// bytes. No notes when there is nothing to send.
    pub fn deltas(items: &[PinItem]) -> Vec<Self> {
        chunks(items)
            .into_iter()
            .map(|items| Self { v: 1, ask: false, snapshot: false, as_of: None, items })
            .collect()
    }

    /// A snapshot answer: the newest [`MAX_ITEMS_PER_ANSWER`] of `items` (pass them newest
    /// first), in as many notes as that takes. Always at least one note, even when empty.
    pub fn snapshot(items: &[PinItem], as_of: i64) -> Vec<Self> {
        let items = &items[..items.len().min(MAX_ITEMS_PER_ANSWER)];
        let mut parts = chunks(items);
        if parts.is_empty() {
            parts.push(Vec::new());
        }
        parts
            .into_iter()
            .map(|items| Self { v: 1, ask: false, snapshot: true, as_of: Some(as_of), items })
            .collect()
    }
}

fn chunks(items: &[PinItem]) -> Vec<Vec<PinItem>> {
    let mut out: Vec<Vec<PinItem>> = Vec::new();
    let mut cur: Vec<PinItem> = Vec::new();
    let mut size = 0;
    for it in items {
        let n = serde_json::to_string(it).map_or(MAX_NOTE_JSON, |j| j.len() + 1);
        if !cur.is_empty() && (cur.len() >= MAX_ITEMS_PER_NOTE || size + n > MAX_NOTE_JSON) {
            out.push(std::mem::take(&mut cur));
            size = 0;
        }
        size += n;
        cur.push(it.clone());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(clock: i64, dev: u8) -> PinItem {
        PinItem {
            conv: "aa".repeat(32),
            author: "bb".repeat(32),
            target_id: "-4611686018427387903".into(),
            pinned: true,
            clock,
            dev: hex::encode([dev; 32]),
        }
    }

    #[test]
    fn checks_and_order() {
        let now = 1_767_225_600_000;
        let ok = item(now, 1).check(now).expect("valid");
        assert_eq!(ok.random_id, -4_611_686_018_427_387_903);
        assert!(item(now + MAX_AHEAD_MS, 1).check(now).is_some());
        assert!(item(now + MAX_AHEAD_MS + 1, 1).check(now).is_none(), "too far ahead");
        assert!(item(0, 1).check(now).is_none());
        for bad in ["", "+5", "05", "1.0", "x", "99999999999999999999"] {
            let mut i = item(now, 1);
            i.target_id = bad.into();
            assert!(i.check(now).is_none(), "{bad}");
        }
        let mut upper = item(now, 1);
        upper.conv = "AA".repeat(32);
        assert!(upper.check(now).is_none());

        let hi = item(now, 2).check(now).expect("hi");
        assert!(hi.beats(None));
        assert!(hi.beats(Some((now, &[1; 32]))), "same clock, higher dev");
        assert!(!ok.beats(Some((now, &[2; 32]))));
        assert!(!ok.beats(Some((now, &[1; 32]))), "equal is already known");
        assert!(ok.beats(Some((now - 1, &[9; 32]))), "clock first");
        assert_eq!(ok.to_item(), item(now, 1));
    }

    #[test]
    fn lenient_parsing_and_sizes() {
        let b = crate::body::Body::parse(
            r#"{"own_pins":{"v":1,"items":[{"conv":"x"},{"conv":"aa","author":"bb","target_id":"1","pinned":true,"clock":5,"dev":"cc"}]}}"#,
        );
        assert_eq!(b.own_pins.expect("field").items.len(), 1, "the bad item is skipped");
        let b = crate::body::Body::parse(r#"{"own_pins":{"items":7,"ask":"yes"}}"#);
        assert_eq!(b.own_pins, None, "a malformed field reads as absent");
        let b = crate::body::Body::parse(r#"{"own_pins":{"ask":true}}"#);
        assert_eq!(b.own_pins, Some(OwnPins::ask()));
        assert_eq!(serde_json::to_string(&OwnPins::ask()).expect("json"), r#"{"v":1,"ask":true}"#);

        let many: Vec<PinItem> = (0..2_500).map(|i| item(1_000 + i, 1)).collect();
        let notes = OwnPins::deltas(&many);
        assert!(notes.iter().all(|n| n.items.len() <= MAX_ITEMS_PER_NOTE));
        assert!(notes.iter().all(|n| serde_json::to_string(n).expect("json").len() <= MAX_NOTE_JSON + 64));
        assert_eq!(notes.iter().map(|n| n.items.len()).sum::<usize>(), 2_500);
        let snap = OwnPins::snapshot(&many, 9);
        assert_eq!(snap.iter().map(|n| n.items.len()).sum::<usize>(), MAX_ITEMS_PER_ANSWER);
        assert!(snap.iter().all(|n| n.snapshot && n.as_of == Some(9)));
        assert_eq!(OwnPins::snapshot(&[], 9).len(), 1, "answered even when empty");
        assert!(OwnPins::deltas(&[]).is_empty());
    }
}
