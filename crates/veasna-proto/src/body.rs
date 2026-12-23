//! Body fields of an envelope. PROTOCOL §4.5, §3.3 and §4.6.
//!
//! Parsing is lenient: unknown fields are ignored, and a field of the wrong type is treated as
//! absent instead of refusing the whole body. Writing leaves out every empty field.

use serde::{Deserialize, Deserializer, Serialize};

fn lenient<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let v = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(v).ok())
}

/// An attachment pointer. PROTOCOL §5.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    pub sha256_hex: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mime_type: String,
    #[serde(default)]
    pub file_name: String,
    pub file_key_hex: String,
    /// The other parts of a file over 32 MiB, in order, after `sha256_hex` (part 0). PROTOCOL §5.3.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub parts: Option<Vec<String>>,
    /// Preview of a photo, video or audio clip sent as media (PROTOCOL §5.4); check them with
    /// [`crate::media::Preview::of`]. A field of the wrong type reads as absent.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub duration_ms: Option<u64>,
    /// A tiny JPEG, standard base64.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub thumb_b64: Option<String>,
}

/// A voice message's extra facts, next to its audio `blob`. PROTOCOL §5.1.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceNote {
    #[serde(default)]
    pub duration_ms: u64,
    /// [`WAVE_SAMPLES`] loudness samples of 0..=31, packed 5 bits each, LSB first, as hex.
    #[serde(default)]
    pub waveform_hex: String,
}

/// Samples in a voice waveform (§5.1).
pub const WAVE_SAMPLES: usize = 100;
/// Bytes of a packed waveform: 100 × 5 bits, rounded up.
pub const WAVE_BYTES: usize = (WAVE_SAMPLES * 5).div_ceil(8);
/// Voice messages last 1 s to 1 h (§5.1).
pub const VOICE_MIN_MS: u64 = 1_000;
pub const VOICE_MAX_MS: u64 = 3_600_000;
/// Played voice messages listed in one `voice_played` note, at most.
pub const MAX_PLAYED: usize = 100;

/// Packs waveform samples (0..=31; larger values count as 31) 5 bits each, LSB first: sample `i`
/// starts at bit `5·i`. Always [`WAVE_SAMPLES`] samples: missing ones are 0, extra ones dropped.
pub fn pack_waveform(samples: &[u8]) -> [u8; WAVE_BYTES] {
    let mut out = [0u8; WAVE_BYTES];
    for i in 0..WAVE_SAMPLES {
        let v = u16::from(samples.get(i).copied().unwrap_or(0).min(31));
        let bit = i * 5;
        let (byte, shift) = (bit / 8, bit % 8);
        let w = v << shift;
        out[byte] |= (w & 0xff) as u8;
        if byte + 1 < WAVE_BYTES {
            out[byte + 1] |= (w >> 8) as u8;
        }
    }
    out
}

/// Unpacks a waveform: [`WAVE_SAMPLES`] values of 0..=31. Short input reads as zeros.
pub fn unpack_waveform(packed: &[u8]) -> Vec<u8> {
    (0..WAVE_SAMPLES)
        .map(|i| {
            let bit = i * 5;
            let (byte, shift) = (bit / 8, bit % 8);
            let lo = u16::from(packed.get(byte).copied().unwrap_or(0));
            let hi = u16::from(packed.get(byte + 1).copied().unwrap_or(0));
            (((lo | hi << 8) >> shift) & 31) as u8
        })
        .collect()
}

/// Reduces loudness levels (any scale) to [`WAVE_SAMPLES`] samples of 0..=31: the loudest level
/// in each bucket, with the loudest bucket at 31.
pub fn resample_waveform(levels: &[f32]) -> Vec<u8> {
    if levels.is_empty() {
        return vec![0; WAVE_SAMPLES];
    }
    let buckets: Vec<f32> = (0..WAVE_SAMPLES)
        .map(|i| {
            let a = i * levels.len() / WAVE_SAMPLES;
            let b = ((i + 1) * levels.len() / WAVE_SAMPLES).max(a + 1).min(levels.len());
            levels[a.min(levels.len() - 1)..b].iter().copied().filter(|v| v.is_finite()).fold(0f32, f32::max)
        })
        .collect();
    let top = buckets.iter().copied().fold(0f32, f32::max);
    buckets
        .iter()
        .map(|v| if top > 0.0 { ((v / top) * 31.0).round().clamp(0.0, 31.0) as u8 } else { 0 })
        .collect()
}

/// A contact request. PROTOCOL §3.3.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRequest {
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub certs_hex: Vec<String>,
}

/// A contact accept. PROTOCOL §3.3.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactAccept {
    #[serde(default)]
    pub certs_hex: Vec<String>,
}

/// A profile. PROTOCOL §4.6. `username` is reserved and never sent while empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub avatar: Option<BlobRef>,
    #[serde(default)]
    pub updated_ms: i64,
}

/// One item of a delivery report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryItem {
    pub env_id: String,
    #[serde(default)]
    pub random_id: i64,
    #[serde(default)]
    pub via: String,
    #[serde(default)]
    pub at_ms: i64,
}

/// "These reached this device". At most 200 items.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReport {
    pub device: String,
    #[serde(default)]
    pub items: Vec<DeliveryItem>,
}

/// The `rep` note (PROTOCOL §2.7.5): the sender's score stamp, and their name certificate with its
/// witnesses. Lite reads only the stamp.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepNote {
    pub stamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witnesses: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<String>,
}

/// The `endorsement` note (PROTOCOL §2.7.5): an endorsement record with the endorser's evidence.
/// Sent to the subject, who keeps it, and to the endorser's own devices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorsementNote {
    pub e: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badges: Option<Vec<String>>,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// One person in an own-device contact snapshot. PROTOCOL §7.1.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSyncEntry {
    pub root_hex: String,
    /// The name they gave themselves.
    #[serde(default)]
    pub display_name: String,
    /// The name this account gave them (empty: none).
    #[serde(default)]
    pub contact_name: String,
    /// In this account's contacts.
    #[serde(default)]
    pub contact: bool,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub approved: bool,
    #[serde(default)]
    pub certs_hex: Vec<String>,
    #[serde(default)]
    pub updated_ms: i64,
    /// When a request from them was declined on one of the devices (0: never).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub declined_ms: i64,
}

/// The own-device contact snapshot. PROTOCOL §7.1. Chat archive marks (`archived`) are not read
/// by Lite.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSync {
    #[serde(default)]
    pub entries: Vec<P2pSyncEntry>,
    /// Chat notification mutes (§7.1.2). Left out when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub muted: Vec<MuteEntry>,
}

/// One chat's notification mute in the own-device snapshot. PROTOCOL §7.1.2.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuteEntry {
    /// The chat id of §7.1.1.
    pub chat_id: u64,
    /// Muted until then (ms); 0: not muted.
    #[serde(default)]
    pub until_ms: i64,
    /// When the account changed it, on the device that did.
    pub updated_ms: i64,
}

/// A private per-conversation background (§7.1.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wallpaper {
    pub chat_id: u64,
    pub updated_ms: i64,
    pub value: String,
}

/// The body fields Lite v0.1 sends or reads. Everything else is ignored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Body {
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub reply_to_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub sender_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub p2p_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub blob: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub edit_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub delete_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub reaction_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub reaction_emoji: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub read_up_to_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub profile: Option<Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub contact_request: Option<ContactRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub contact_accept: Option<ContactAccept>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub honour_certs: Option<Vec<String>>,
    /// The sending device's ML-KEM key record, hex (§2.4). Alone in a note.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub pq_key: Option<String>,
    /// A root's ML-DSA attestation of one device certificate, hex (§2.4.1). Alone in a note.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub pq_cert: Option<String>,
    /// A device's claim to its ML-DSA key, hex (§2.4.1). Alone in a note to own devices.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub pq_device_claim: Option<String>,
    /// A group key hand-out (§4.8.2). Only in `group_event` envelopes.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub group_event: Option<crate::group::GroupEvent>,
    /// Lite: group members' devices and relays (§4.8.6). Alone in a `group_event` envelope.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub group_devices: Option<crate::group::GroupDevices>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub delivery_report: Option<DeliveryReport>,
    /// Blob hashes of a file sent in several parts by another app (§5). Lite only reads it, to
    /// show such a file as unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub parts: Option<Vec<String>>,
    /// Where the sender's offline mail waits, and the pass to leave it (§9.3).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub mailbox_helper: Option<crate::mailbox::MailboxHelper>,
    /// The sender's score stamp (§2.7.5).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub rep: Option<RepNote>,
    /// An endorsement given (§2.7.5).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub endorsement: Option<EndorsementNote>,
    /// A voice message: duration and waveform of the audio `blob` (§5.1).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub voice_note: Option<VoiceNote>,
    /// "I played these voice messages" (envelope ids, §5.1). Alone in a note.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub voice_played: Option<Vec<String>>,
    /// A sticker: a reference to a file in a pack, on a `message` whose `text` is its emoji (§5.6).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub sticker: Option<crate::sticker::Sticker>,
    /// Private background for one chat on linked devices.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub wallpaper: Option<Wallpaper>,
    /// Contacts on all own devices (§7.1).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub p2p_sync: Option<P2pSync>,
    /// Asks an approved contact to join a group (§4.8.8). Alone in a 1:1 note.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub group_invite: Option<crate::group_admin::GroupInvite>,
    /// The answer to a `group_invite` (§4.8.8). Alone in a 1:1 note.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub group_invite_reply: Option<crate::group_admin::GroupInviteReply>,
    /// "Your account is no longer in this group" (§4.8.9). Alone in a note.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub group_removed: Option<crate::group_admin::GroupRemoved>,
    /// What the sending device's app supports (§4.8.10). Alone in a note.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub device_caps: Option<crate::group_admin::DeviceCaps>,
    /// The successor asks the members to replace an owner who is gone (§4.8.7.1). Alone in a
    /// group note.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub group_succession_ask: Option<crate::group_admin::GroupSuccessionAsk>,
    /// A member's signed vote for the successor (§4.8.7.1). Alone in a group note.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub group_succession_vote: Option<crate::group_admin::GroupSuccessionVote>,
    /// Relay admin invites for the account's other devices (§9.7.1). Own notes only.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub relay_admin_share: Option<Vec<crate::relay_admin::AdminShare>>,
    /// Relays (URLs) the sending device is now an admin of, so the others stop inviting it.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub relay_admin_done: Option<Vec<String>>,
    /// Personal pins on all own devices (§7.4). Own notes only.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub own_pins: Option<crate::pins::OwnPins>,
}

/// The longest text one message carries, in characters. A longer text goes as several messages
/// (§4.5), as Nokor IM does, so every app shows it.
pub const MAX_TEXT_CHARS: usize = 4096;

/// Cuts a text longer than `max` characters into parts of at most `max`, in order: at the last line
/// break in reach, else the last space, else at a character. Parts keep their text as written, but
/// the line break or space at a cut is dropped.
pub fn split_long(text: &str, max: usize) -> Vec<String> {
    let max = max.max(1);
    let mut out = Vec::new();
    let mut rest = text;
    while rest.chars().count() > max {
        // Byte offset just past `max` characters.
        let end = rest.char_indices().nth(max).map_or(rest.len(), |(i, _)| i);
        let head = &rest[..end];
        let (cut, skip) = match head.rfind('\n').or_else(|| head.rfind(' ')) {
            Some(i) if i > 0 => (i, 1),
            _ => (end, 0),
        };
        out.push(rest[..cut].to_string());
        rest = &rest[cut + skip..];
    }
    if !rest.is_empty() || out.is_empty() {
        out.push(rest.to_string());
    }
    out
}

impl Body {
    /// Reads a body leniently. Not a JSON object reads as empty.
    pub fn parse(json: &str) -> Self {
        serde_json::from_str(json).unwrap_or_default()
    }

    /// The compact JSON form.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".into())
    }

    /// A text message.
    pub fn text(text: &str, sender_name: Option<&str>) -> Self {
        Self {
            text: Some(text.into()),
            sender_name: sender_name.filter(|n| !n.is_empty()).map(Into::into),
            p2p_only: Some(true),
            ..Self::default()
        }
    }

    /// A sticker message: `text` is the sticker's emoji, so apps without stickers show that (§5.6).
    pub fn sticker(sticker: crate::sticker::Sticker, sender_name: Option<&str>) -> Self {
        let mut b = Self::text(&sticker.emoji, sender_name);
        b.sticker = Some(sticker);
        b
    }

    /// A note carrying one control field (the one-field rule, §4.5).
    pub fn note(set: impl FnOnce(&mut Body)) -> Self {
        let mut b = Self { p2p_only: Some(true), ..Self::default() };
        set(&mut b);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_text_is_cut_at_lines_then_spaces_then_characters() {
        assert_eq!(split_long("short", 10), vec!["short"]);
        assert_eq!(
            split_long("line one\nline two\nline three", 18),
            vec!["line one\nline two", "line three"]
        );
        assert_eq!(split_long("aaa bbb ccc", 8), vec!["aaa bbb", "ccc"]);
        assert_eq!(split_long("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
        // Characters, not bytes.
        let km = "សួស្តី".repeat(1000);
        let parts = split_long(&km, MAX_TEXT_CHARS);
        assert!(parts.iter().all(|p| p.chars().count() <= MAX_TEXT_CHARS));
        assert_eq!(parts.concat(), km);
    }

    #[test]
    fn lenient_and_compact() {
        let b = Body::parse(r#"{"text":"hi","reply_to_id":"oops","future":{"x":1},"p2p_only":true}"#);
        assert_eq!(b.text.as_deref(), Some("hi"));
        assert_eq!(b.reply_to_id, None, "wrong type reads as absent");
        assert_eq!(Body::text("hi", None).to_json(), r#"{"text":"hi","p2p_only":true}"#);
        let n = Body::note(|b| b.read_up_to_ms = Some(5));
        assert_eq!(n.to_json(), r#"{"p2p_only":true,"read_up_to_ms":5}"#);
        assert_eq!(Body::parse("[1]"), Body::default());
    }

    #[test]
    fn waveform_packing() {
        let s: Vec<u8> = (0..100).map(|i| (i % 32) as u8).collect();
        let p = pack_waveform(&s);
        assert_eq!(p.len(), 63);
        assert_eq!(unpack_waveform(&p), s);
        // Sample 0 = 31 sets the low 5 bits; sample 1 = 1 sets bit 5.
        assert_eq!(&pack_waveform(&[31, 1])[..2], &[0x3f, 0x00]);
        assert_eq!(unpack_waveform(&[]), vec![0; 100]);
        let r = resample_waveform(&[0.0, 0.5, 1.0, 0.25]);
        assert_eq!(r.len(), 100);
        assert_eq!(r.iter().copied().max(), Some(31));
        assert_eq!(resample_waveform(&[]), vec![0; 100]);
    }
}
