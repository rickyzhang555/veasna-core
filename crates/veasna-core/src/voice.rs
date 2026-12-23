//! Voice messages: an audio file with a duration and a waveform, and "played" notes.
//! PROTOCOL §5.1.

use rusqlite::params;
use veasna_proto::body::{
    Body, MAX_PLAYED, VOICE_MAX_MS, VOICE_MIN_MS, VoiceNote, WAVE_BYTES, pack_waveform, unpack_waveform,
};
use veasna_proto::envelope::Kind;
use veasna_proto::identity::{PublicKey, dm_conv_uid};

use crate::{Core, Error, Event, Message, Result, VoiceInfo};

/// The voice facts of a message body, when they are valid: an audio file, 1 s to 1 h, a full
/// waveform. Anything else shows as a plain audio file.
pub(crate) fn voice_info(body: &Body) -> Option<VoiceInfo> {
    let v = body.voice_note.as_ref()?;
    let b = body.blob.as_ref()?;
    if !b.mime_type.starts_with("audio/") || !(VOICE_MIN_MS..=VOICE_MAX_MS).contains(&v.duration_ms) {
        return None;
    }
    let packed = hex::decode(&v.waveform_hex).ok().filter(|p| p.len() == WAVE_BYTES)?;
    Some(VoiceInfo { duration_ms: v.duration_ms, waveform: unpack_waveform(&packed) })
}

impl Core {
    /// Sends a voice message: the recording as a file, with its length and 100 loudness samples
    /// of 0..=31 (see `veasna_proto::body::resample_waveform`). `mime_type` must be `audio/…`.
    /// Recordings shorter than 1 s or longer than 1 h are refused.
    pub fn send_voice(
        &mut self,
        to: &PublicKey,
        audio: &[u8],
        mime_type: &str,
        duration_ms: u64,
        waveform: &[u8],
        now_ms: i64,
    ) -> Result<Message> {
        if !mime_type.starts_with("audio/") {
            return Err(Error::Invalid("a voice message must be audio"));
        }
        if duration_ms < VOICE_MIN_MS {
            return Err(Error::Invalid("the recording is shorter than 1 second"));
        }
        if duration_ms > VOICE_MAX_MS {
            return Err(Error::Invalid("the recording is longer than 1 hour"));
        }
        let ext = match mime_type.split(';').next().unwrap_or("").trim() {
            "audio/mp4" | "audio/aac" | "audio/x-m4a" => "m4a",
            "audio/ogg" => "ogg",
            "audio/webm" => "webm",
            "audio/mpeg" => "mp3",
            "audio/wav" | "audio/x-wav" => "wav",
            _ => "audio",
        };
        let voice = VoiceNote { duration_ms, waveform_hex: hex::encode(pack_waveform(waveform)) };
        let name = format!("Voice message.{ext}");
        self.send_blob(to, audio, crate::media::FileMeta::named(&name, mime_type), Some(voice), now_ms)
    }

    /// Marks a voice message as played. For a contact's voice message, the first time only: tells
    /// the contact and our other devices with a `voice_played` note. Returns false when there was
    /// nothing to do (already played, our own message, or not a voice message).
    pub fn mark_played(&mut self, with: &PublicKey, message_id: i64, now_ms: i64) -> Result<bool> {
        self.require_approved(with)?;
        let Some(m) = self.message(message_id)? else { return Ok(false) };
        let conv = self.conv_of(with)?;
        if m.outgoing || m.listened || m.voice.is_none() {
            return Ok(false);
        }
        let n = self.store.db.execute(
            "UPDATE messages SET listened = 1 WHERE id = ?1 AND conv = ?2 AND outgoing = 0",
            params![message_id, &conv[..]],
        )?;
        if n == 0 {
            return Ok(false);
        }
        if self.knows_group(with)? {
            // Groups send no played notes.
            return Ok(true);
        }
        let ids = vec![m.env_id];
        self.send(with, Kind::Edit, &Body::note(|b| b.voice_played = Some(ids)), false, now_ms)?;
        Ok(true)
    }

    /// A `voice_played` note: the contact played our voice messages, or (from our own device) we
    /// played theirs elsewhere.
    pub(crate) fn take_played(
        &mut self,
        sender: &PublicKey,
        peer: &PublicKey,
        ids: &[String],
    ) -> Result<Event> {
        let by_me = *sender == self.root();
        let conv = dm_conv_uid(&self.root(), peer);
        let mut changed = 0;
        for id in ids.iter().take(MAX_PLAYED) {
            changed += self.store.db.execute(
                "UPDATE messages SET listened = 1 WHERE env_id = ?1 AND conv = ?2 AND outgoing = ?3",
                params![id, &conv[..], !by_me],
            )?;
        }
        if changed == 0 {
            return Ok(Event::Ignored);
        }
        Ok(Event::MessagesRead { contact_hex: hex::encode(peer), by_me })
    }
}
