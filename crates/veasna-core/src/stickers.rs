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
pub use veasna_proto::sticker::{MAX_FILE, Source, Sticker, p2p, webp_info};

use crate::{Core, Error, Message, Result};

/// The sticker a message body carries, when its reference follows the rules (§5.6.1). Any other
/// reference is dropped: the message shows its text (the emoji).
pub(crate) fn sticker_info(body: &Body) -> Option<Sticker> {
    body.sticker.as_ref().filter(|s| s.check().is_some() && body.blob.is_none()).cloned()
}

impl Core {
    /// Sends a sticker to a contact or group: a message whose text is the sticker's emoji. The
    /// reference must follow §5.6 (a `p2p:` one must name the relays that keep its pack, §5.6.3).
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
            Some(Source::P2p(_)) if !sticker.relays.is_empty() => {}
            Some(Source::P2p(_)) => return Err(Error::Invalid("this sticker's pack names no relay")),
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
/// as JSON text (at most 512 KiB). `src` must be `server:<host>` and `pack` a pack id. For a P2P
/// pack, use [`fetch_pack_via`] with the relays its stickers name.
pub async fn fetch_pack(src: &str, pack: &str) -> std::result::Result<String, String> {
    fetch_pack_via(src, pack, &[]).await
}

/// A pack's description as JSON text, from its Main Server or, for a `p2p:` pack, from one of
/// `relays` (§5.6.3): the signed document is checked, and the answer has the same shape as a Main
/// Server's (`id`, `title`, `icon`, `stickers`, …) plus `relays`, `p2p: true`, and `copied`: the
/// stickers a relay saw first from someone else.
pub async fn fetch_pack_via(src: &str, pack: &str, relays: &[String]) -> std::result::Result<String, String> {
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
    let host = match probe.check() {
        Some(Source::Server(host)) => host,
        Some(Source::P2p(root)) => return fetch_p2p_pack(&root, pack, relays).await,
        _ => return Err("This pack can't be looked up.".into()),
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

/// A P2P pack from the first of `relays` that has it, checked (§5.6.3).
async fn fetch_p2p_pack(
    root: &[u8; 32],
    pack: &str,
    relays: &[String],
) -> std::result::Result<String, String> {
    if relays.is_empty() {
        return Err("This pack names no relay.".into());
    }
    let client = crate::net::https_client().map_err(|e| format!("No HTTPS: {e}"))?;
    let root_hex = hex::encode(root);
    let mut last = String::from("No relay has this pack.");
    for r in relays.iter().take(veasna_proto::sticker::MAX_RELAYS) {
        let base = crate::relays::base_url(r);
        let url = format!("{}/stickers/p/{root_hex}/{pack}", base.trim_end_matches('/'));
        let data = match fetch_limited(&client, &url, MAX_PACK_JSON).await {
            Ok(d) => d,
            Err(e) => {
                last = e;
                continue;
            }
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&data) else { continue };
        let field = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
        let Some(d) = p2p::verify_published(&field("doc"), &field("cert"), &field("sig"), now_ms()) else {
            last = "The pack's signature doesn't check.".into();
            continue;
        };
        if d.root != root_hex || d.pack != pack {
            last = "The relay answered with another pack.".into();
            continue;
        }
        let claims: Vec<p2p::Claim> = v
            .get("claims")
            .and_then(|c| c.as_array())
            .map(|a| a.iter().filter_map(|c| c.as_str().and_then(p2p::Claim::verify)).collect())
            .unwrap_or_default();
        let copied: Vec<String> = d
            .stickers
            .iter()
            .filter(|s| claims.iter().any(|c| hex::encode(c.file) == s.sha256 && c.root != *root))
            .map(|s| s.id.clone())
            .collect();
        let relays: Vec<String> = relays.iter().map(|r| crate::relays::base_url(r)).collect();
        return Ok(p2p_pack_json(&d, &relays, &copied).to_string());
    }
    Err(last)
}

/// A P2P pack in the shape of a Main Server's pack description (§5.6.2), plus `src`, `relays`,
/// `p2p` and `copied`.
pub fn p2p_pack_json(d: &p2p::PackDoc, relays: &[String], copied: &[String]) -> serde_json::Value {
    serde_json::json!({
        "id": d.pack,
        "src": format!("p2p:{}", d.root),
        "title": d.title,
        "creator": "",
        "verified": false,
        "version": d.version,
        "icon": if d.icon.is_empty() { d.stickers.first().map(|s| s.id.clone()).unwrap_or_default() } else { d.icon.clone() },
        "stickers": d.stickers,
        "relays": relays,
        "p2p": true,
        "copied": copied,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// A sticker to put in one's own P2P pack: its file (made with
/// [`crate::sticker_maker::make_sticker`]), emoji and search words.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewSticker {
    pub id: String,
    pub webp: Vec<u8>,
    pub emoji: String,
    pub keywords: Vec<String>,
}

/// A P2P pack this account published, as kept on this device: the signed document and the
/// relays that took it.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OwnPack {
    pub doc: String,
    pub cert: String,
    pub sig: String,
    pub relays: Vec<String>,
}

impl OwnPack {
    /// The pack in the shape apps read (see [`p2p_pack_json`]).
    pub fn json(&self) -> Option<serde_json::Value> {
        let d: p2p::PackDoc = serde_json::from_str(&self.doc).ok()?;
        Some(p2p_pack_json(&d, &self.relays, &[]))
    }
}

const OWN_PACKS: &str = "own_sticker_packs";

fn file_key(sha: &str) -> String {
    format!("own_sticker_file:{sha}")
}

impl Core {
    /// The P2P packs this account published from this device.
    pub fn own_sticker_packs(&self) -> Result<Vec<OwnPack>> {
        Ok(self.store.meta(OWN_PACKS)?.and_then(|j| serde_json::from_slice(&j).ok()).unwrap_or_default())
    }

    fn save_own_sticker_packs(&self, packs: &[OwnPack]) -> Result<()> {
        self.store.set_meta(OWN_PACKS, &serde_json::to_vec(packs).map_err(|_| Error::Invalid("packs"))?)
    }

    /// Signs a new version of one of our P2P packs and keeps its files here (for relays that
    /// lose them). Returns the document, this device's certificate and the signature, all as
    /// sent to relays.
    pub(crate) fn sign_sticker_pack(
        &self,
        pack: &str,
        title: &str,
        icon: &str,
        stickers: &[NewSticker],
        now_ms: i64,
    ) -> Result<(String, String, String)> {
        let version = self
            .own_sticker_packs()?
            .iter()
            .filter_map(|p| serde_json::from_str::<p2p::PackDoc>(&p.doc).ok())
            .find(|d| d.pack == pack)
            .map_or(1, |d| d.version + 1);
        let mut list = Vec::with_capacity(stickers.len());
        for s in stickers {
            let info = webp_info(&s.webp)
                .filter(|i| !i.animated)
                .ok_or(Error::Invalid("a sticker isn't a WebP picture"))?;
            list.push(p2p::DocSticker {
                id: s.id.clone(),
                sha256: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&s.webp)),
                size: s.webp.len() as u64,
                w: info.w,
                h: info.h,
                emoji: s.emoji.trim().to_string(),
                keywords: s
                    .keywords
                    .iter()
                    .map(|k| k.trim().to_lowercase())
                    .filter(|k| !k.is_empty())
                    .collect(),
            });
        }
        let d = p2p::PackDoc {
            v: 1,
            root: hex::encode(self.root()),
            pack: pack.to_string(),
            version,
            title: title.trim().to_string(),
            icon: icon.to_string(),
            made_ms: now_ms,
            stickers: list,
        };
        if d.check().is_none() {
            return Err(Error::Invalid("the pack breaks a rule (id, title, 1 to 100 stickers, emoji)"));
        }
        let doc = serde_json::to_string(&d).map_err(|_| Error::Invalid("pack"))?;
        for (s, x) in stickers.iter().zip(&d.stickers) {
            self.store.set_meta(&file_key(&x.sha256), &s.webp)?;
        }
        let sig = hex::encode(p2p::sign_doc(&self.endpoint_secret(), doc.as_bytes()));
        Ok((doc, hex::encode(self.cert().to_bytes()), sig))
    }

    /// Records a pack as published to `relays`, replacing an older version.
    pub(crate) fn keep_own_sticker_pack(&self, p: OwnPack) -> Result<()> {
        let id = serde_json::from_str::<p2p::PackDoc>(&p.doc).map(|d| d.pack).unwrap_or_default();
        let mut all = self.own_sticker_packs()?;
        all.retain(|o| {
            serde_json::from_str::<p2p::PackDoc>(&o.doc).map(|d| d.pack).unwrap_or_default() != id
        });
        all.push(p);
        self.save_own_sticker_packs(&all)
    }

    /// Forgets one of our packs on this device (after taking it down from its relays).
    pub(crate) fn forget_own_sticker_pack(&self, pack: &str) -> Result<()> {
        let mut all = self.own_sticker_packs()?;
        all.retain(|o| {
            serde_json::from_str::<p2p::PackDoc>(&o.doc).map(|d| d.pack).unwrap_or_default() != pack
        });
        self.save_own_sticker_packs(&all)
    }

    /// A file of one of our packs, kept here.
    pub(crate) fn own_sticker_file(&self, sha: &str) -> Result<Option<Vec<u8>>> {
        self.store.meta(&file_key(sha))
    }
}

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

    #[test]
    fn own_pack_is_signed_versioned_and_kept() {
        let core =
            Core::create(crate::Store::open(":memory:", &[3; 32]).expect("store"), "Me", 1_800_000_000_000)
                .expect("account");
        let pic = crate::sticker_maker::make_sticker(&{
            let img = image::RgbaImage::from_pixel(64, 64, image::Rgba([200, 30, 30, 255]));
            let mut out = std::io::Cursor::new(Vec::new());
            image::DynamicImage::ImageRgba8(img).write_to(&mut out, image::ImageFormat::Png).expect("png");
            out.into_inner()
        })
        .expect("made");
        let one = NewSticker {
            id: "red".into(),
            webp: pic.webp.clone(),
            emoji: "🟥".into(),
            keywords: vec!["Red ".into()],
        };
        let (doc, cert, sig) =
            core.sign_sticker_pack("mine", "Mine", "red", std::slice::from_ref(&one), 5).expect("signed");
        let d = p2p::verify_published(&doc, &cert, &sig, 6).expect("checks");
        assert_eq!((d.version, d.stickers[0].keywords.clone()), (1, vec!["red".to_string()]));
        assert_eq!(core.own_sticker_file(&d.stickers[0].sha256).expect("db"), Some(pic.webp));
        core.keep_own_sticker_pack(OwnPack { doc, cert, sig, relays: vec!["https://r.example/".into()] })
            .expect("kept");
        let (doc2, ..) = core.sign_sticker_pack("mine", "Mine 2", "", &[one], 7).expect("signed");
        assert_eq!(serde_json::from_str::<p2p::PackDoc>(&doc2).expect("doc").version, 2);
        let j = core.own_sticker_packs().expect("packs")[0].json().expect("json");
        assert_eq!(
            (j["src"].as_str(), j["relays"][0].as_str()),
            (Some(&*format!("p2p:{}", hex::encode(core.root()))), Some("https://r.example/"))
        );
        assert!(core.sign_sticker_pack("Bad Id", "x", "", &[], 8).is_err());
        core.forget_own_sticker_pack("mine").expect("forgot");
        assert!(core.own_sticker_packs().expect("packs").is_empty());
    }
}
