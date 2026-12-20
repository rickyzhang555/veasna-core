//! Photos, videos and audio sent as media, with their preview (PROTOCOL §5.4). The apps encode the
//! media to the shared profile and measure it; the core carries the preview in the message's
//! `blob` and hands the valid part of a received one to the UI.

use crate::{Core, Message, PublicKey, Result};
use serde::{Deserialize, Serialize};
use veasna_proto::body::BlobRef;
pub use veasna_proto::media::Preview;

/// What a file message says about its file, besides the file itself.
#[derive(Clone, Debug, Default)]
pub struct FileMeta<'a> {
    pub file_name: &'a str,
    pub mime_type: &'a str,
    /// Text shown with the file (§5.2).
    pub caption: Option<&'a str>,
    /// The local id of the message this one answers.
    pub reply_to: Option<i64>,
    /// A photo's or video's size, length and tiny picture (§5.4). Invalid values are left out.
    pub preview: Preview,
}

impl<'a> FileMeta<'a> {
    /// A file with just its name and type.
    pub fn named(file_name: &'a str, mime_type: &'a str) -> Self {
        Self { file_name, mime_type, ..Default::default() }
    }
}

/// A received file's preview, for the UI (§5.4): only for pictures and videos, only valid values.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewInfo {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    /// The tiny JPEG, standard base64, ready for a `data:image/jpeg;base64,` URL.
    pub thumb_b64: Option<String>,
}

impl PreviewInfo {
    /// The valid preview of a `blob`. None for other files, or when it carries none.
    pub fn of(b: &BlobRef) -> Option<Self> {
        let visual = b.mime_type.starts_with("image/") || b.mime_type.starts_with("video/");
        let p = Preview::of(b);
        if !visual || p.is_empty() {
            return None;
        }
        Some(Self {
            width: p.width,
            height: p.height,
            duration_ms: p.duration_ms,
            // Checked above: the sender's base64 of a valid thumbnail, as it came.
            thumb_b64: p.thumb.and(b.thumb_b64.clone()),
        })
    }
}

impl Core {
    /// Sends a file held in memory with everything about it in `meta`, its preview included
    /// (§5, §5.4). Big files: [`crate::files::seal_file`] and [`Core::send_sealed_media`].
    pub fn send_media(
        &mut self,
        to: &PublicKey,
        plain: &[u8],
        meta: FileMeta<'_>,
        now_ms: i64,
    ) -> Result<Message> {
        self.send_blob(to, plain, meta, None, now_ms)
    }
}
