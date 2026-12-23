//! Photos, videos and audio sent as media, with their preview (PROTOCOL §5.4). The apps encode the
//! media to the shared profile and measure it; the core carries the preview in the message's
//! `blob` and hands the valid part of a received one to the UI.

use crate::{Core, Error, Message, PublicKey, Result};
use rusqlite::{MAIN_DB, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use veasna_proto::blob;
use veasna_proto::body::BlobRef;
pub use veasna_proto::media::Preview;
use zeroize::Zeroizing;

pub use crate::net::partial::Partial;

/// Where a part's bytes are read from: storage, or the blob arriving now.
enum Source<'a> {
    Stored(rusqlite::blob::Blob<'a>),
    Arriving(Arc<Partial>),
}

impl Source<'_> {
    /// `len` bytes at `start`, or None when they have not all arrived.
    fn read(&self, start: usize, len: usize) -> Result<Option<Vec<u8>>> {
        match self {
            Source::Stored(b) => {
                let mut buf = vec![0u8; len];
                b.read_at_exact(&mut buf, start)?;
                Ok(Some(buf))
            }
            Source::Arriving(p) => Ok(p.read(start, len)),
        }
    }
}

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

/// Most bytes one [`Core::read_range`] returns.
pub const MAX_RANGE: usize = 1024 * 1024;

impl Core {
    /// Plaintext bytes of a message's file from `offset`, at most `max_len` (and at most
    /// [`MAX_RANGE`]), for a player that reads a video or sound by ranges (PROTOCOL §5.5). Only the
    /// chunks needed are read from storage and opened. Fewer bytes than asked come back at the end
    /// of a part, or where the bytes that arrived so far end. `Some(empty)`: `offset` is at or past
    /// the end. `None`: the bytes at `offset` are not on this device yet.
    pub fn read_range(
        &self,
        message_id: i64,
        offset: u64,
        max_len: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.read_range_from(message_id, offset, max_len, &|_| None)
    }

    /// [`Core::read_range`], also reading a part that is arriving right now (`arriving`).
    pub fn read_range_from(
        &self,
        message_id: i64,
        offset: u64,
        max_len: usize,
        arriving: &dyn Fn(&str) -> Option<Arc<Partial>>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let plan = self.file_plan(message_id)?;
        let Some(at) = veasna_proto::media::spot(plan.size, offset) else {
            return Ok(Some(Zeroizing::new(Vec::new())));
        };
        let sha = plan.parts.get(at.part as usize).ok_or(Error::Invalid("the file's parts are not valid"))?;
        let key = if plan.parts.len() == 1 { plan.key.clone() } else { blob::part_key(&plan.key, at.part) };
        let rowid: Option<i64> = self
            .store
            .db
            .query_row("SELECT rowid FROM blobs WHERE sha256 = ?1", params![sha], |r| r.get(0))
            .optional()?;
        let source = match rowid {
            Some(id) => Source::Stored(self.store.db.blob_open(MAIN_DB, c"blobs", c"data", id, true)?),
            None => match arriving(sha) {
                Some(p) => Source::Arriving(p),
                None => return Ok(None),
            },
        };
        let Some(header) = source.read(0, 12)? else { return Ok(None) };
        let total = blob::total_of(&header).ok_or(Error::Invalid("a part of the file is damaged"))?;
        let want = max_len.min(MAX_RANGE);
        let mut out = Zeroizing::new(Vec::with_capacity(want));
        let (mut chunk, mut skip) = (at.chunk, at.within);
        while out.len() < want {
            let Some((start, len)) = blob::chunk_span(total, chunk) else { break };
            let Some(sealed) = source.read(start as usize, len)? else { break };
            let plain = blob::decrypt_chunk(&sealed, &key, total, chunk)?;
            let take = (want - out.len()).min(plain.len().saturating_sub(skip));
            out.extend_from_slice(&plain[skip..skip + take]);
            (chunk, skip) = (chunk + 1, 0);
        }
        // Not even the first chunk asked for is here yet.
        Ok((!out.is_empty()).then_some(out))
    }

    /// The blob that holds byte `offset` of a message's file (PROTOCOL §5.5), to ask for it first.
    pub fn part_at(&self, message_id: i64, offset: u64) -> Result<Option<String>> {
        let plan = self.file_plan(message_id)?;
        Ok(veasna_proto::media::spot(plan.size, offset)
            .and_then(|at| plan.parts.get(at.part as usize).cloned()))
    }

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
