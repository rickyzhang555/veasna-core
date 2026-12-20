//! Stickers: send a reference to a sticker in a pack, show the checked file (PROTOCOL §5.6).
//!
//! No sticker bytes travel between people: a sticker message is a `message` whose `text` is the
//! sticker's emoji and whose `sticker` names the file by pack, id, size and SHA-256. Apps take the
//! file from their own built-in packs or fetch it with [`fetch_file`], and use it only when
//! [`Sticker::file_matches`] says it is exactly the file named.

use rusqlite::{OptionalExtension as _, params};
use veasna_proto::body::Body;
use veasna_proto::envelope::Kind;
use veasna_proto::identity::PublicKey;
pub use veasna_proto::sticker::{MAX_FILE, Source, Sticker, webp_info};

use crate::{Core, Error, Message, Result};

/// The sticker a message body carries, when its reference follows the rules (§5.6.1). Any other
/// reference is dropped: the message shows its text (the emoji).
pub(crate) fn sticker_info(body: &Body) -> Option<Sticker> {
    body.sticker.as_ref().filter(|s| s.check().is_some() && body.blob.is_none()).cloned()
}

impl Core {
    /// Sends a sticker to a contact or group: a message whose text is the sticker's emoji. The
    /// reference must follow §5.6.1 (a `p2p:` source is refused until P2P packs exist, §5.6.3).
    pub fn send_sticker(
        &mut self,
        to: &PublicKey,
        sticker: Sticker,
        reply_to: Option<i64>,
        now_ms: i64,
    ) -> Result<Message> {
        self.require_approved(to)?;
        match sticker.check() {
            Some(Source::Builtin | Source::Server(_)) => {}
            Some(Source::P2p(_)) => return Err(Error::Invalid("stickers from P2P packs can't be sent yet")),
            None => return Err(Error::Invalid("not a valid sticker")),
        }
        let conv = self.conv_of(to)?;
        let reply_to_id = match reply_to {
            Some(local) => self
                .store
                .db
                .query_row(
                    "SELECT random_id FROM messages WHERE id = ?1 AND conv = ?2",
                    params![local, &conv[..]],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?,
            None => None,
        };
        let mut body = Body::sticker(sticker, Some(&self.name));
        body.reply_to_id = reply_to_id;
        let env = self.send(to, Kind::Message, &body, true, now_ms)?;
        self.message_by_env(&env.id)?.ok_or(Error::Invalid("message not stored"))
    }
}

/// Where a sticker's file can be fetched, in order: the pack's Main Server (§5.6.2), then for a
/// `p2p:` pack the relays the reference names (§5.6.3). Built-in stickers are in the app.
pub fn file_urls(s: &Sticker) -> Vec<String> {
    match s.check() {
        Some(Source::Server(_)) => s.server_url().into_iter().collect(),
        Some(Source::P2p(_)) => {
            s.relays.iter().map(|r| format!("{}/stickers/f/{}", r.trim_end_matches('/'), s.sha256)).collect()
        }
        _ => Vec::new(),
    }
}

/// Fetches a sticker's file over HTTPS and returns it only when it is exactly the file the
/// reference names (size, SHA-256, a static WebP of the stated size). Reads at most
/// [`MAX_FILE`] bytes from any server.
pub async fn fetch_file(s: &Sticker) -> std::result::Result<Vec<u8>, String> {
    let urls = file_urls(s);
    if urls.is_empty() {
        return Err("This sticker has no place to fetch it from.".into());
    }
    let client = crate::net::https_client().map_err(|e| format!("No HTTPS: {e}"))?;
    let mut last = String::new();
    for url in urls {
        match fetch_one(&client, &url).await {
            Ok(data) if s.file_matches(&data) => return Ok(data),
            Ok(_) => last = "The sticker's file doesn't match its reference.".into(),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The public description of a pack on a Main Server (§5.6.2): `GET https://<host>/stickers/p/<pack>`,
/// as JSON text (at most 512 KiB). `src` must be `server:<host>` and `pack` a pack id.
pub async fn fetch_pack(src: &str, pack: &str) -> std::result::Result<String, String> {
    let probe = Sticker {
        src: src.into(),
        pack: pack.into(),
        id: "x".into(),
        sha256: "0".repeat(64),
        size: 1,
        w: 512,
        h: 512,
        emoji: String::new(),
        kind: "webp".into(),
        relays: vec![],
    };
    let Some(Source::Server(host)) = probe.check() else {
        return Err("Packs can be looked up on a Main Server only.".into());
    };
    let client = crate::net::https_client().map_err(|e| format!("No HTTPS: {e}"))?;
    let data = fetch_limited(&client, &format!("https://{host}/stickers/p/{pack}"), MAX_PACK_JSON).await?;
    let text = String::from_utf8(data).map_err(|_| "The pack isn't readable.".to_string())?;
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(v) if v.is_object() => Ok(text),
        _ => Err("The pack isn't readable.".into()),
    }
}

/// Largest pack description read from a server.
const MAX_PACK_JSON: usize = 512 * 1024;

async fn fetch_one(client: &reqwest::Client, url: &str) -> std::result::Result<Vec<u8>, String> {
    fetch_limited(client, url, MAX_FILE as usize).await
}

async fn fetch_limited(
    client: &reqwest::Client,
    url: &str,
    max: usize,
) -> std::result::Result<Vec<u8>, String> {
    let mut res = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!("HTTP {}", res.status().as_u16()));
    }
    let mut out = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| e.to_string())? {
        if out.len() + chunk.len() > max {
            return Err("The answer is too big.".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(src: &str) -> Sticker {
        Sticker {
            src: src.into(),
            pack: "fluent3d".into(),
            id: "fire".into(),
            sha256: "ab".repeat(32),
            size: 30,
            w: 512,
            h: 512,
            emoji: "🔥".into(),
            kind: "webp".into(),
            relays: vec![],
        }
    }

    #[test]
    fn urls_by_source() {
        assert!(file_urls(&st("builtin")).is_empty());
        assert_eq!(
            file_urls(&st("server:im.example.org")),
            [format!("https://im.example.org/stickers/f/{}", "ab".repeat(32))]
        );
        let mut p = st(&format!("p2p:{}", "cd".repeat(32)));
        p.relays = vec!["https://relay.example.org/".into()];
        assert_eq!(file_urls(&p), [format!("https://relay.example.org/stickers/f/{}", "ab".repeat(32))]);
    }

    #[test]
    fn a_body_with_a_bad_reference_shows_its_text() {
        let mut b = Body::sticker(st("builtin"), None);
        assert!(sticker_info(&b).is_some());
        b.sticker.as_mut().expect("a sticker").pack = "Not An Id".into();
        assert!(sticker_info(&b).is_none());
        assert_eq!(b.text.as_deref(), Some("🔥"));
    }
}
