//! Frames of the direct transport: the codec and the messages. PROTOCOL §6.2 and §7.2.
//!
//! `frame = type(1) ‖ len(u32) ‖ payload`. Type 1 is a JSON object tagged by `"t"`; type 2 is a
//! blob, `sha256 hex (64 ASCII) ‖ bytes`.

use crate::envelope::Envelope;
use crate::{Error, Result, sha256};
use serde::{Deserialize, Serialize};

/// Frame type of a JSON message.
pub const F_JSON: u8 = 1;
/// Frame type of a blob.
pub const F_BLOB: u8 = 2;
/// Largest JSON frame payload.
pub const MAX_JSON: usize = 16 * 1024 * 1024;
/// Largest blob sent directly.
pub const MAX_DIRECT_BLOB: usize = 100 * 1024 * 1024;
/// Largest blob frame payload: the 64-character hash and the blob.
pub const MAX_BLOB_FRAME: usize = MAX_DIRECT_BLOB + 64;
/// Envelopes in one `push`.
pub const MAX_PUSH_ENVELOPES: usize = 500;
/// Blobs a Lite receiver asks for in one `need`.
pub const MAX_NEED_BLOBS: usize = 4096;
/// Blobs asked for in one `fetch_blobs`.
pub const MAX_FETCH_BLOBS: usize = 32;
/// Addresses in one `hint`.
pub const MAX_HINT_ADDRS: usize = 6;
/// Relays in one `hint`.
pub const MAX_HINT_RELAYS: usize = 2;
/// Size of a frame header.
pub const HEADER: usize = 5;

/// Where a device can be dialled next time. PROTOCOL §6.2.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hint {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub relay: String,
    /// At most [`MAX_HINT_RELAYS`]: the home relay first, then the second relay the device keeps
    /// a mailbox session on. Readers take it in place of `relay` when present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
    /// `"ip:port"` strings, at most [`MAX_HINT_ADDRS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
}

impl Hint {
    /// The relays to dial the device through: `relays` when present, else `relay` (§6.2).
    pub fn relay_urls(&self) -> Vec<&str> {
        if self.relays.is_empty() {
            (!self.relay.is_empty()).then_some(self.relay.as_str()).into_iter().collect()
        } else {
            self.relays.iter().take(MAX_HINT_RELAYS).map(String::as_str).filter(|r| !r.is_empty()).collect()
        }
    }
}

/// One chat in an own-device sync offer. PROTOCOL §7.2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChat {
    pub chat_id: i64,
    pub ids: Vec<String>,
    /// `hlc_ms` of each id, same order. Empty from older apps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hlcs: Vec<i64>,
}

/// One blob asked for in `fetch_blobs`. PROTOCOL §7.2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobWant {
    pub sha256_hex: String,
    pub file_key_hex: String,
    pub file_name: String,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// A JSON message (frame type 1). Unknown fields are ignored; an unknown `t` reads as
/// [`Message::Unknown`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Message {
    Hello {
        v: u8,
        cert_hex: String,
        /// The signed relay list (§10) as a JSON string.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        relay_list: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        app: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<Hint>,
    },
    HelloOk {
        cert_hex: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        relay_list: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        app: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<Hint>,
    },
    Refused {
        reason: String,
    },
    Push {
        envelopes: Vec<Envelope>,
    },
    Need {
        blobs: Vec<String>,
    },
    BlobsDone,
    Ack {
        accepted: u32,
    },
    SyncOffer {
        chats: Vec<SyncChat>,
        #[serde(default, skip_serializing_if = "is_zero")]
        since_ms: i64,
    },
    SyncReply {
        envelopes: Vec<Envelope>,
        want: Vec<String>,
    },
    SyncWanted {
        envelopes: Vec<Envelope>,
    },
    FetchBlobs {
        blobs: Vec<BlobWant>,
    },
    /// A message this version does not know. Ignore it or end the exchange.
    #[serde(other)]
    Unknown,
}

/// One decoded frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Json(Message),
    /// A blob whose bytes hash to `sha256`. Hash mismatches are refused while decoding.
    Blob {
        sha256: [u8; 32],
        bytes: Vec<u8>,
    },
}

fn header(ftype: u8, len: usize) -> [u8; HEADER] {
    let mut h = [0u8; HEADER];
    h[0] = ftype;
    h[1..].copy_from_slice(&(len as u32).to_be_bytes());
    h
}

/// Encodes a JSON message as a frame.
pub fn encode_json(m: &Message) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(m).map_err(|_| Error::Malformed("frame JSON"))?;
    if body.len() > MAX_JSON {
        return Err(Error::TooLarge);
    }
    let mut out = header(F_JSON, body.len()).to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encodes a blob as a frame; the hash is computed here.
pub fn encode_blob(blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() > MAX_DIRECT_BLOB {
        return Err(Error::TooLarge);
    }
    let hash = hex::encode(sha256(&[blob]));
    let mut out = header(F_BLOB, 64 + blob.len()).to_vec();
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(blob);
    Ok(out)
}

/// Reads a frame header: `(type, payload length)`. Refuses an unknown type or a payload over
/// the limit, so the caller never reads (or allocates) an oversized payload.
pub fn read_header(h: &[u8; HEADER]) -> Result<(u8, usize)> {
    let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
    let cap = match h[0] {
        F_JSON => MAX_JSON,
        F_BLOB => MAX_BLOB_FRAME,
        _ => return Err(Error::Unsupported("frame type")),
    };
    if len > cap {
        return Err(Error::TooLarge);
    }
    Ok((h[0], len))
}

/// Decodes a payload once its header has been read.
pub fn decode_payload(ftype: u8, payload: Vec<u8>) -> Result<Frame> {
    match ftype {
        F_JSON => {
            let m = serde_json::from_slice(&payload).map_err(|_| Error::Malformed("frame JSON"))?;
            Ok(Frame::Json(m))
        }
        F_BLOB => {
            if payload.len() < 64 {
                return Err(Error::WrongLength);
            }
            let hex_text = core::str::from_utf8(&payload[..64])
                .map_err(|_| Error::Malformed("blob hash"))?
                .to_lowercase();
            let mut sha = [0u8; 32];
            hex::decode_to_slice(&hex_text, &mut sha).map_err(|_| Error::Malformed("blob hash"))?;
            let bytes = payload[64..].to_vec();
            if sha256(&[&bytes]) != sha {
                return Err(Error::Malformed("blob does not match its hash"));
            }
            Ok(Frame::Blob { sha256: sha, bytes })
        }
        _ => Err(Error::Unsupported("frame type")),
    }
}

/// Decodes one frame from the front of `buf`: `Some((frame, bytes used))`, or `None` when more
/// bytes are needed.
pub fn decode(buf: &[u8]) -> Result<Option<(Frame, usize)>> {
    if buf.len() < HEADER {
        return Ok(None);
    }
    let mut h = [0u8; HEADER];
    h.copy_from_slice(&buf[..HEADER]);
    let (ftype, len) = read_header(&h)?;
    if buf.len() < HEADER + len {
        return Ok(None);
    }
    let f = decode_payload(ftype, buf[HEADER..HEADER + len].to_vec())?;
    Ok(Some((f, HEADER + len)))
}
