//! Media sent as media: the shared profile's numbers, the preview a `blob` may carry, and where a
//! byte of a file sits in its blobs, for playing while it downloads. PROTOCOL §5.4 and §5.5.

use crate::blob::{CHUNK, PART_PLAIN};
use crate::body::BlobRef;
use base64::Engine;

/// A photo's long side, at most (§5.4).
pub const PHOTO_MAX_SIDE: u32 = 2048;
/// A photo's JPEG quality (§5.4).
pub const PHOTO_QUALITY: u8 = 85;
/// A video's short side, at most (§5.4).
pub const VIDEO_MAX_SHORT_SIDE: u32 = 720;
/// A video's frames per second, at most (§5.4).
pub const VIDEO_MAX_FPS: u32 = 30;
/// A video's bit rate, about (§5.4).
pub const VIDEO_BITRATE: u32 = 2_000_000;
/// A video's sound bit rate (§5.4).
pub const VIDEO_AUDIO_BITRATE: u32 = 96_000;
/// Seconds between a video's keyframes, at most (§5.4).
pub const VIDEO_KEYFRAME_SECS: u32 = 2;
/// A voice message's or audio clip's bit rate, about (§5.4).
pub const VOICE_BITRATE: u32 = 32_000;

/// A preview's width or height, at most (§5.4).
pub const MAX_SIDE: u32 = 16_384;
/// A preview's length, at most: a day (§5.4).
pub const MAX_DURATION_MS: u64 = 86_400_000;
/// A preview thumbnail's long side, at most (§5.4).
pub const THUMB_MAX_SIDE: u32 = 96;
/// A preview thumbnail's bytes before base64, at most (§5.4, §11).
pub const THUMB_MAX_BYTES: usize = 4096;

/// What a chat can show of a photo, video or audio clip before its file has arrived (§5.4).
/// Every field is optional; an invalid one reads as absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    /// A JPEG, its long side at most [`THUMB_MAX_SIDE`].
    pub thumb: Option<Vec<u8>>,
}

impl Preview {
    /// Nothing to show.
    pub fn is_empty(&self) -> bool {
        self.width.is_none() && self.height.is_none() && self.duration_ms.is_none() && self.thumb.is_none()
    }

    /// The valid fields of a `blob`, each checked on its own (§5.4).
    pub fn of(b: &BlobRef) -> Self {
        Self {
            width: b.width.filter(|v| side_ok(*v)),
            height: b.height.filter(|v| side_ok(*v)),
            duration_ms: b.duration_ms.filter(|v| duration_ok(*v)),
            thumb: b.thumb_b64.as_deref().and_then(thumb_of),
        }
    }

    /// Puts the valid fields on a `blob`, leaving out the rest, so a sender never sends a value
    /// receivers would ignore.
    pub fn apply(&self, b: &mut BlobRef) {
        b.width = self.width.filter(|v| side_ok(*v));
        b.height = self.height.filter(|v| side_ok(*v));
        b.duration_ms = self.duration_ms.filter(|v| duration_ok(*v));
        b.thumb_b64 = self
            .thumb
            .as_deref()
            .filter(|t| thumb_ok(t))
            .map(|t| base64::engine::general_purpose::STANDARD.encode(t));
    }
}

fn side_ok(v: u32) -> bool {
    (1..=MAX_SIDE).contains(&v)
}

fn duration_ok(v: u64) -> bool {
    (1..=MAX_DURATION_MS).contains(&v)
}

/// A thumbnail is a JPEG of at most [`THUMB_MAX_BYTES`].
fn thumb_ok(t: &[u8]) -> bool {
    t.len() <= THUMB_MAX_BYTES && t.starts_with(&[0xFF, 0xD8, 0xFF])
}

fn thumb_of(b64: &str) -> Option<Vec<u8>> {
    // Base64 of 4096 bytes is 5464 characters: anything longer is too big before decoding it.
    if b64.len() > THUMB_MAX_BYTES.div_ceil(3) * 4 {
        return None;
    }
    let t = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    thumb_ok(&t).then_some(t)
}

/// Where plaintext byte `offset` of a file of `size` bytes is (§5.5): the part it is in, and the
/// chunk inside that part's blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spot {
    /// The part (0 for a file of one blob).
    pub part: u32,
    /// The chunk inside the part's blob.
    pub chunk: u64,
    /// The byte inside the chunk's plaintext.
    pub within: usize,
}

/// Finds plaintext byte `offset` of a file (§5.5). None past the end.
pub fn spot(size: u64, offset: u64) -> Option<Spot> {
    if offset >= size {
        return None;
    }
    let (part, q) = if size <= PART_PLAIN as u64 {
        (0, offset)
    } else {
        ((offset / PART_PLAIN as u64) as u32, offset % PART_PLAIN as u64)
    };
    Some(Spot { part, chunk: q / CHUNK as u64, within: (q % CHUNK as u64) as usize })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn jpeg(n: usize) -> Vec<u8> {
        let mut t = vec![0xFF, 0xD8, 0xFF, 0xE0];
        t.resize(n, 7);
        t
    }

    #[test]
    fn a_preview_goes_on_a_blob_and_comes_back() {
        let p =
            Preview { width: Some(1280), height: Some(720), duration_ms: Some(4250), thumb: Some(jpeg(900)) };
        let mut b = BlobRef::default();
        p.apply(&mut b);
        let json = serde_json::to_string(&b).unwrap();
        let back: BlobRef = serde_json::from_str(&json).unwrap();
        assert_eq!(Preview::of(&back), p);
    }

    #[test]
    fn each_bad_field_is_left_out_on_its_own() {
        let b: BlobRef = serde_json::from_value(serde_json::json!({
            "sha256_hex": "00", "file_key_hex": "11", "size": 5,
            "width": 0, "height": 720, "duration_ms": "long",
            "thumb_b64": base64::engine::general_purpose::STANDARD.encode(jpeg(THUMB_MAX_BYTES + 1)),
        }))
        .unwrap();
        // The file itself still counts.
        assert_eq!(b.size, 5);
        assert_eq!(Preview::of(&b), Preview { height: Some(720), ..Default::default() });
        let not_jpeg = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG....");
        let b = BlobRef { thumb_b64: Some(not_jpeg), width: Some(MAX_SIDE + 1), ..Default::default() };
        assert!(Preview::of(&b).is_empty());
    }

    #[test]
    fn a_sender_never_puts_a_value_receivers_would_ignore() {
        let p = Preview { width: Some(0), height: Some(10), duration_ms: Some(0), thumb: Some(jpeg(5000)) };
        let mut b = BlobRef::default();
        p.apply(&mut b);
        assert_eq!((b.width, b.height, b.duration_ms, b.thumb_b64.clone()), (None, Some(10), None, None));
        let json = serde_json::to_value(&b).unwrap();
        assert!(json.get("width").is_none() && json.get("thumb_b64").is_none());
    }

    #[test]
    fn where_a_byte_is() {
        let small = 1_000_000;
        assert_eq!(spot(small, 0), Some(Spot { part: 0, chunk: 0, within: 0 }));
        assert_eq!(spot(small, 65_537), Some(Spot { part: 0, chunk: 1, within: 1 }));
        assert_eq!(spot(small, small), None);
        // Exactly 32 MiB is still one blob.
        let one = PART_PLAIN as u64;
        assert_eq!(spot(one, one - 1).map(|s| s.part), Some(0));
        let big = 3 * PART_PLAIN as u64 + 10;
        assert_eq!(
            spot(big, PART_PLAIN as u64 * 2 + 65_536 * 3 + 5),
            Some(Spot { part: 2, chunk: 3, within: 5 })
        );
        assert_eq!(spot(big, big - 1), Some(Spot { part: 3, chunk: 0, within: 9 }));
    }
}
