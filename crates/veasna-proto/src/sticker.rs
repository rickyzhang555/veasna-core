//! Stickers: the reference a sticker message carries, and the checks on a sticker file.
//! PROTOCOL §5.6.
//!
//! A sticker message carries no bytes. The receiver finds the file by `src`, `pack` and `sha256`,
//! and keeps it only when [`Sticker::file_matches`] says the bytes are the ones the sender meant.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Largest sticker file (§5.6, §11).
pub const MAX_FILE: u64 = 256 * 1024;
/// The long side of every sticker, in pixels (§5.6).
pub const SIDE: u32 = 512;
/// Longest `src`, in bytes.
pub const MAX_SRC: usize = 300;
/// Longest `emoji`, in bytes.
pub const MAX_EMOJI: usize = 32;
/// Relay hints a `p2p:` sticker may carry.
pub const MAX_RELAYS: usize = 2;

/// The `sticker` object of a sticker message (§5.6).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sticker {
    #[serde(default)]
    pub src: String,
    #[serde(default)]
    pub pack: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub w: u32,
    #[serde(default)]
    pub h: u32,
    #[serde(default)]
    pub emoji: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
}

/// Where a sticker's pack lives (§5.6 `src`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A released pack every app bundles.
    Builtin,
    /// A pack on a Nokor IM Main Server: the host, with an optional port.
    Server(String),
    /// A pack its creator published without a server: the creator's root key (§5.6.3).
    P2p([u8; 32]),
}

/// A pack or sticker id: 1–64 of `a-z 0-9 _ -`, starting with a letter or digit.
pub fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn valid_host(h: &str) -> bool {
    let (name, port) = match h.rsplit_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (h, None),
    };
    if let Some(p) = port {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
        if p.parse::<u32>().map_or(true, |v| v == 0 || v > 65_535) {
            return false;
        }
    }
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

impl Sticker {
    /// The source, when every field follows §5.6; `None` means "show the message's text instead".
    pub fn check(&self) -> Option<Source> {
        if self.src.len() > MAX_SRC
            || !valid_id(&self.pack)
            || !valid_id(&self.id)
            || self.sha256.len() != 64
            || !self.sha256.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || self.size == 0
            || self.size > MAX_FILE
            || !sides_ok(self.w, self.h)
            || self.emoji.is_empty()
            || self.emoji.len() > MAX_EMOJI
            || self.kind != "webp"
        {
            return None;
        }
        let src = if self.src == "builtin" {
            Source::Builtin
        } else if let Some(host) = self.src.strip_prefix("server:") {
            if !valid_host(host) {
                return None;
            }
            Source::Server(host.to_owned())
        } else {
            let root = self.src.strip_prefix("p2p:")?;
            let mut out = [0u8; 32];
            hex::decode_to_slice(root, &mut out).ok()?;
            Source::P2p(out)
        };
        let relays_ok = match src {
            Source::P2p(_) => {
                self.relays.len() <= MAX_RELAYS
                    && self.relays.iter().all(|r| r.starts_with("https://") && r.len() <= MAX_SRC)
            }
            _ => self.relays.is_empty(),
        };
        relays_ok.then_some(src)
    }

    /// The file's HTTPS address for a `server:` sticker (§5.6.2).
    pub fn server_url(&self) -> Option<String> {
        match self.check()? {
            Source::Server(host) => Some(format!("https://{host}/stickers/f/{}", self.sha256)),
            _ => None,
        }
    }

    /// True when `data` is exactly the file this reference names: its length and SHA-256 match
    /// and its WebP header is a static picture of the stated size. Check this before decoding.
    pub fn file_matches(&self, data: &[u8]) -> bool {
        data.len() as u64 == self.size
            && hex::encode(Sha256::digest(data)) == self.sha256
            && webp_info(data).is_some_and(|i| !i.animated && i.w == self.w && i.h == self.h)
    }
}

fn sides_ok(w: u32, h: u32) -> bool {
    (1..=SIDE).contains(&w) && (1..=SIDE).contains(&h) && w.max(h) == SIDE
}

/// What a WebP file's headers say, read without decoding the picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebpInfo {
    pub w: u32,
    pub h: u32,
    pub animated: bool,
}

/// Reads a WebP file's canvas size and whether it is animated from its chunk headers. `None` for
/// anything that isn't a well-formed WebP container.
pub fn webp_info(data: &[u8]) -> Option<WebpInfo> {
    if data.len() < 20 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return None;
    }
    let riff = u32::from_le_bytes(data[4..8].try_into().ok()?) as usize;
    if riff.checked_add(8)? != data.len() {
        return None;
    }
    let (mut pos, mut size, mut animated) = (12usize, None, false);
    while pos + 8 <= data.len() {
        let tag = &data[pos..pos + 4];
        let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().ok()?) as usize;
        let body = data.get(pos + 8..pos.checked_add(8)?.checked_add(len)?)?;
        match tag {
            b"VP8X" if body.len() >= 10 => {
                animated |= body[0] & 0x02 != 0;
                let w = 1 + u32::from_le_bytes([body[4], body[5], body[6], 0]);
                let h = 1 + u32::from_le_bytes([body[7], body[8], body[9], 0]);
                size = Some((w, h));
            }
            b"VP8L" if size.is_none() && body.len() >= 5 => {
                if body[0] != 0x2F {
                    return None;
                }
                let bits = u32::from_le_bytes(body[1..5].try_into().ok()?);
                size = Some(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1));
            }
            b"VP8 " if size.is_none() && body.len() >= 10 => {
                if body[3..6] != [0x9D, 0x01, 0x2A] {
                    return None;
                }
                let w = u32::from(u16::from_le_bytes([body[6], body[7]]) & 0x3FFF);
                let h = u32::from(u16::from_le_bytes([body[8], body[9]]) & 0x3FFF);
                size = Some((w, h));
            }
            b"ANIM" | b"ANMF" => animated = true,
            _ => {}
        }
        pos = pos.checked_add(8 + len + (len & 1))?;
    }
    if pos != data.len() {
        return None;
    }
    size.map(|(w, h)| WebpInfo { w, h, animated })
}

/// P2P packs (§5.6.3): the pack document a creator's device signs, and the first-seen claims a
/// relay signs for the files.
pub mod p2p {
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};

    use super::{MAX_EMOJI, MAX_FILE, sides_ok, valid_id};
    use crate::identity::DeviceCert;
    use crate::util::verify_strict;

    /// Signed by the creator's device: `DOC_LABEL ‖ SHA-256(document bytes)`.
    pub const DOC_LABEL: &[u8] = b"veasna-stpack-v1\0";
    /// Signed by a relay: `CLAIM_LABEL ‖ relay ‖ file sha256 ‖ root ‖ first_ms (8 BE)`.
    pub const CLAIM_LABEL: &[u8] = b"veasna-stclaim-v1\0";
    /// Largest pack document.
    pub const MAX_DOC: usize = 64 * 1024;
    /// Most stickers in a pack.
    pub const MAX_STICKERS: usize = 100;
    /// Longest title, in characters.
    pub const MAX_TITLE: usize = 64;
    /// Most keywords per sticker, and the longest in bytes.
    pub const MAX_KEYWORDS: usize = 8;
    pub const MAX_KEYWORD: usize = 32;
    /// Packs one person may keep on a relay.
    pub const MAX_PACKS: usize = 5;
    const CLAIM_LEN: usize = 32 + 32 + 32 + 8 + 64;

    /// A pack document: kept and passed on as the exact bytes its creator signed.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PackDoc {
        pub v: u32,
        pub root: String,
        pub pack: String,
        pub version: u64,
        pub title: String,
        #[serde(default)]
        pub icon: String,
        pub made_ms: i64,
        pub stickers: Vec<DocSticker>,
    }

    /// One sticker of a pack document.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct DocSticker {
        pub id: String,
        pub sha256: String,
        pub size: u64,
        pub w: u32,
        pub h: u32,
        pub emoji: String,
        #[serde(default)]
        pub keywords: Vec<String>,
    }

    impl PackDoc {
        /// The document's own rules (not its signature); its root.
        pub fn check(&self) -> Option<[u8; 32]> {
            let mut root = [0u8; 32];
            hex::decode_to_slice(&self.root, &mut root).ok()?;
            let mut ids = std::collections::BTreeSet::new();
            let ok = self.v == 1
                && valid_id(&self.pack)
                && !self.title.trim().is_empty()
                && self.title.chars().count() <= MAX_TITLE
                && self.version > 0
                && self.made_ms > 0
                && (1..=MAX_STICKERS).contains(&self.stickers.len())
                && self.stickers.iter().all(|s| {
                    valid_id(&s.id)
                        && ids.insert(s.id.as_str())
                        && s.sha256.len() == 64
                        && s.sha256.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                        && (1..=MAX_FILE).contains(&s.size)
                        && sides_ok(s.w, s.h)
                        && !s.emoji.is_empty()
                        && s.emoji.len() <= MAX_EMOJI
                        && s.keywords.len() <= MAX_KEYWORDS
                        && s.keywords.iter().all(|k| !k.is_empty() && k.len() <= MAX_KEYWORD)
                });
            (ok && (self.icon.is_empty() || ids.contains(self.icon.as_str()))).then_some(root)
        }
    }

    /// What signing a document covers.
    pub fn doc_message(doc: &[u8]) -> Vec<u8> {
        let mut m = DOC_LABEL.to_vec();
        m.extend_from_slice(&Sha256::digest(doc));
        m
    }

    /// Signs a pack document with this device's signing seed.
    pub fn sign_doc(device_sign_seed: &[u8; 32], doc: &[u8]) -> [u8; 64] {
        use ed25519_dalek::{Signer, SigningKey};
        SigningKey::from_bytes(device_sign_seed).sign(&doc_message(doc)).to_bytes()
    }

    /// Checks a published pack: its rules, that `cert_hex` is a device certificate of its `root`
    /// valid at `now_ms`, and that `sig_hex` is that device's signature over the exact bytes.
    pub fn verify_published(doc: &str, cert_hex: &str, sig_hex: &str, now_ms: i64) -> Option<PackDoc> {
        if doc.len() > MAX_DOC {
            return None;
        }
        let d: PackDoc = serde_json::from_str(doc).ok()?;
        let root = d.check()?;
        let cert = DeviceCert::verify_hex(cert_hex, now_ms, &[]).ok()?;
        if cert.user_root_pub != root {
            return None;
        }
        let mut sig = [0u8; 64];
        hex::decode_to_slice(sig_hex, &mut sig).ok()?;
        verify_strict(&cert.device_sign_pub, &doc_message(doc.as_bytes()), &sig).ok()?;
        Some(d)
    }

    /// A relay's first-seen record for a sticker file.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Claim {
        pub relay: [u8; 32],
        pub file: [u8; 32],
        pub root: [u8; 32],
        pub first_ms: i64,
    }

    impl Claim {
        /// Reads and checks a claim (hex).
        pub fn verify(claim_hex: &str) -> Option<Self> {
            let raw = hex::decode(claim_hex).ok()?;
            if raw.len() != CLAIM_LEN {
                return None;
            }
            let k = |a: usize| -> Option<[u8; 32]> { raw.get(a..a + 32)?.try_into().ok() };
            let c = Claim {
                relay: k(0)?,
                file: k(32)?,
                root: k(64)?,
                first_ms: i64::from_be_bytes(raw.get(96..104)?.try_into().ok()?),
            };
            let mut m = CLAIM_LABEL.to_vec();
            m.extend_from_slice(&raw[..104]);
            let sig: [u8; 64] = raw.get(104..)?.try_into().ok()?;
            verify_strict(&c.relay, &m, &sig).ok()?;
            Some(c)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny WebP container whose VP8L header says 512×512 (the picture data is filler; only the
    /// headers are read).
    fn webp(w: u32, h: u32) -> Vec<u8> {
        let bits = (w - 1) | ((h - 1) << 14) | (1 << 28);
        let mut body = vec![0x2F];
        body.extend_from_slice(&bits.to_le_bytes());
        body.extend_from_slice(&[0; 5]);
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((4 + 8 + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBPVP8L");
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn good(file: &[u8]) -> Sticker {
        Sticker {
            src: "builtin".into(),
            pack: "fluent3d".into(),
            id: "fire".into(),
            sha256: hex::encode(Sha256::digest(file)),
            size: file.len() as u64,
            w: 512,
            h: 512,
            emoji: "🔥".into(),
            kind: "webp".into(),
            relays: vec![],
        }
    }

    #[test]
    fn checks_fields_and_sources() {
        let f = webp(512, 512);
        let s = good(&f);
        assert_eq!(s.check(), Some(Source::Builtin));
        assert!(s.file_matches(&f));
        let srv = Sticker { src: "server:im.example.org:8443".into(), ..s.clone() };
        assert_eq!(srv.check(), Some(Source::Server("im.example.org:8443".into())));
        assert_eq!(
            srv.server_url().as_deref(),
            Some(&*format!("https://im.example.org:8443/stickers/f/{}", s.sha256))
        );
        let p2p = Sticker {
            src: format!("p2p:{}", "01".repeat(32)),
            relays: vec!["https://r.example.org".into()],
            ..s.clone()
        };
        assert_eq!(p2p.check(), Some(Source::P2p([1; 32])));
        for bad in [
            Sticker { src: "ftp:x".into(), ..s.clone() },
            Sticker { src: "server:".into(), ..s.clone() },
            Sticker { src: "server:a..b".into(), ..s.clone() },
            Sticker { src: "server:a.b:0".into(), ..s.clone() },
            Sticker { src: "server:a/b".into(), ..s.clone() },
            Sticker { pack: "../x".into(), ..s.clone() },
            Sticker { id: "Fire".into(), ..s.clone() },
            Sticker { sha256: "AB".repeat(32), ..s.clone() },
            Sticker { size: MAX_FILE + 1, ..s.clone() },
            Sticker { w: 256, h: 256, ..s.clone() },
            Sticker { w: 513, ..s.clone() },
            Sticker { emoji: String::new(), ..s.clone() },
            Sticker { kind: "tgs".into(), ..s.clone() },
            Sticker { relays: vec!["https://r".into()], ..s.clone() },
            Sticker { src: format!("p2p:{}", "01".repeat(31)), ..s.clone() },
        ] {
            assert_eq!(bad.check(), None, "{bad:?}");
        }
    }

    #[test]
    fn file_must_match_exactly() {
        let f = webp(512, 512);
        let s = good(&f);
        let mut other = f.clone();
        *other.last_mut().expect("bytes") ^= 1;
        assert!(!s.file_matches(&other), "a different file with the same length");
        assert!(!s.file_matches(&f[..f.len() - 1]));
        let wide = webp(512, 300);
        assert!(
            !Sticker { sha256: hex::encode(Sha256::digest(&wide)), size: wide.len() as u64, ..s.clone() }
                .file_matches(&wide)
        );
        assert_eq!(webp_info(&wide), Some(WebpInfo { w: 512, h: 300, animated: false }));
        assert_eq!(webp_info(b"RIFF\x04\0\0\0WEBP"), None);
    }

    /// The relay's signatures (veasna-relay `veasna-mailbox::stickers`) check here: one vector
    /// from each side.
    #[test]
    fn p2p_claim_and_doc_signature_match_the_relay() {
        let claim = "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c0606060606060606060606060606060606060606060606060606060606060606070707070707070707070707070707070707070707070707070707070707070700000\
18bcfe56800d7f3fd69381d4e52ec22513b15d9dacd1dfe3998a1170e1350a20f2f70e2a7113c18d1f562e13a0c6ff82cb674f59ce43664373daf487f7b2b05164706e59006";
        let c = p2p::Claim::verify(claim).expect("relay claim");
        assert_eq!((c.file, c.root, c.first_ms), ([6; 32], [7; 32], 1_700_000_000_000));
        let mut bad = claim.to_string();
        bad.replace_range(200..202, "ff");
        assert!(p2p::Claim::verify(&bad).is_none());

        let doc = r#"{"v":1,"root":"0000000000000000000000000000000000000000000000000000000000000000","pack":"p","version":1,"title":"T","made_ms":1,"stickers":[]}"#;
        assert_eq!(
            hex::encode(p2p::sign_doc(&[2; 32], doc.as_bytes())),
            "f360cd9da4b1566af91bd3bdf574bac2af7330e1b5dad60bb5e53d643b0adafe54940b7b8045a6b430c5a145f98be110a69f5591bb5ea991f53ebf4f1fd7bb07"
        );
    }

    #[test]
    fn p2p_pack_signed_by_a_device_of_its_creator() {
        use crate::identity::{DeviceCert, DeviceKeys, RootKey};
        let root = RootKey::from_seed(&[1; 32]);
        let dev = DeviceKeys::from_secrets(&[2; 32], &[3; 32]);
        let cert = DeviceCert::issue(&root, dev.sign_public(), dev.enc_public(), 1, 1, 0);
        let file = webp(512, 512);
        let doc = serde_json::to_string(&p2p::PackDoc {
            v: 1,
            root: hex::encode(root.public()),
            pack: "cats".into(),
            version: 1,
            title: "Cats".into(),
            icon: "hi".into(),
            made_ms: 5,
            stickers: vec![p2p::DocSticker {
                id: "hi".into(),
                sha256: hex::encode(Sha256::digest(&file)),
                size: file.len() as u64,
                w: 512,
                h: 512,
                emoji: "👋".into(),
                keywords: vec!["hello".into()],
            }],
        })
        .expect("json");
        let sig = hex::encode(p2p::sign_doc(&dev.sign_seed(), doc.as_bytes()));
        let cert_hex = hex::encode(cert.to_bytes());
        assert!(p2p::verify_published(&doc, &cert_hex, &sig, 10).is_some());
        assert!(p2p::verify_published(&doc.replace("Cats", "Dogs"), &cert_hex, &sig, 10).is_none());
        let other =
            DeviceCert::issue(&RootKey::from_seed(&[9; 32]), dev.sign_public(), dev.enc_public(), 1, 1, 0);
        assert!(p2p::verify_published(&doc, &hex::encode(other.to_bytes()), &sig, 10).is_none());
    }
}
