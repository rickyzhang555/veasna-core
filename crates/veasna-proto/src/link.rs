//! Linking a new device to an account by a code or a QR code. PROTOCOL §8.
//!
//! ```text
//! new device N (creator, shows the code)    existing device E (joiner, types or scans it)
//! start_link(Creator) → msg ───────────→    start_link(Joiner) → msg
//!                     ←───────────────      msg
//! seal(link_request) ─────────────────→     open; both show the same 4 emoji; the user approves
//!                     ←───────────────      seal(link_grant: certificate + root seed)
//! open; check; keep
//! ```

use crate::identity::{DeviceCert, PublicKey, RootKey};
use crate::pairing::Code;
use crate::{Error, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// The binding's domain.
pub const DOMAIN: &str = "veasna-link-v1";
/// The QR code's link prefix.
pub const LINK_PREFIX: &str = "veasna://link/";
const QR_VERSION: u8 = 0x01;

/// The 64 emoji of the check (§8), with the names screen readers and the CLI use.
pub const EMOJI: [(&str, &str); 64] = [
    ("🐶", "dog"),
    ("🐱", "cat"),
    ("🦁", "lion"),
    ("🐴", "horse"),
    ("🦄", "unicorn"),
    ("🐷", "pig"),
    ("🐘", "elephant"),
    ("🐰", "rabbit"),
    ("🐼", "panda"),
    ("🐔", "chicken"),
    ("🐧", "penguin"),
    ("🐢", "turtle"),
    ("🐟", "fish"),
    ("🐙", "octopus"),
    ("🦋", "butterfly"),
    ("🐝", "bee"),
    ("🦀", "crab"),
    ("🦉", "owl"),
    ("🐸", "frog"),
    ("🦊", "fox"),
    ("🐻", "bear"),
    ("🌷", "tulip"),
    ("🌳", "tree"),
    ("🌵", "cactus"),
    ("🍄", "mushroom"),
    ("🌏", "globe"),
    ("🌙", "moon"),
    ("⭐", "star"),
    ("🔥", "fire"),
    ("🌈", "rainbow"),
    ("🍌", "banana"),
    ("🍎", "apple"),
    ("🍓", "strawberry"),
    ("🍇", "grapes"),
    ("🍋", "lemon"),
    ("🥕", "carrot"),
    ("🌽", "corn"),
    ("🍕", "pizza"),
    ("🎂", "cake"),
    ("🤖", "robot"),
    ("🎩", "hat"),
    ("👓", "glasses"),
    ("🔧", "wrench"),
    ("🔨", "hammer"),
    ("👍", "thumbs up"),
    ("⌛", "hourglass"),
    ("⏰", "alarm clock"),
    ("🎁", "gift"),
    ("💡", "light bulb"),
    ("📕", "book"),
    ("📎", "paperclip"),
    ("🔒", "lock"),
    ("🔑", "key"),
    ("🏁", "flag"),
    ("🚂", "train"),
    ("🚲", "bicycle"),
    ("🚀", "rocket"),
    ("🏆", "trophy"),
    ("⚽", "ball"),
    ("🎸", "guitar"),
    ("🎺", "trumpet"),
    ("🔔", "bell"),
    ("⚓", "anchor"),
    ("🎧", "headphones"),
];

/// The 4-emoji check: `SHA-256("veasna-link-v1 sas" ‖ K)[0..4]`, each byte mod 64.
pub fn sas(k: &[u8]) -> [u8; 4] {
    let d = Sha256::new().chain_update(b"veasna-link-v1 sas").chain_update(k).finalize();
    [d[0] % 64, d[1] % 64, d[2] % 64, d[3] % 64]
}

/// The check as emoji and as words.
pub fn sas_text(sas: [u8; 4]) -> (String, String) {
    let e: Vec<&str> = sas.iter().map(|i| EMOJI[usize::from(*i)].0).collect();
    let n: Vec<&str> = sas.iter().map(|i| EMOJI[usize::from(*i)].1).collect();
    (e.join(" "), n.join(", "))
}

/// What the new device shows: a QR code with a long secret, or an 8-digit code.
#[derive(Clone, PartialEq, Eq)]
pub enum LinkCode {
    /// `veasna://link/…`: the slot, a 32-byte secret and the relay's endpoint id.
    Qr { slot: u16, secret: [u8; 32], relay_endpoint: PublicKey },
    /// `SSS NNNNN`, typed (§3.2's format).
    Digits(Code),
}

impl Drop for LinkCode {
    fn drop(&mut self) {
        if let LinkCode::Qr { secret, .. } = self {
            secret.zeroize();
        }
    }
}

impl core::fmt::Debug for LinkCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LinkCode(…)")
    }
}

impl LinkCode {
    /// A new QR code for `slot` at the relay `relay_endpoint`.
    pub fn new_qr(slot: u16, relay_endpoint: PublicKey) -> Self {
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        LinkCode::Qr { slot, secret, relay_endpoint }
    }

    pub fn slot(&self) -> u16 {
        match self {
            LinkCode::Qr { slot, .. } => *slot,
            LinkCode::Digits(c) => c.slot,
        }
    }

    /// The SPAKE2 password: the secret as lowercase hex (QR) or as 5 digits.
    pub fn password(&self) -> Zeroizing<String> {
        match self {
            LinkCode::Qr { secret, .. } => Zeroizing::new(hex::encode(secret)),
            LinkCode::Digits(c) => Zeroizing::new(format!("{:05}", c.secret)),
        }
    }

    /// What to show: the link for the QR code, or the digits.
    pub fn display(&self) -> Zeroizing<String> {
        match self {
            LinkCode::Qr { slot, secret, relay_endpoint } => {
                let mut b = Zeroizing::new(Vec::with_capacity(67));
                b.push(QR_VERSION);
                b.extend_from_slice(&slot.to_be_bytes());
                b.extend_from_slice(secret);
                b.extend_from_slice(relay_endpoint);
                Zeroizing::new(format!("{LINK_PREFIX}{}", URL_SAFE_NO_PAD.encode(b.as_slice())))
            }
            LinkCode::Digits(c) => Zeroizing::new(c.display()),
        }
    }

    /// Reads a scanned link or typed digits.
    pub fn parse(text: &str) -> Result<Self> {
        let t = text.trim();
        let Some(rest) = t.strip_prefix(LINK_PREFIX) else {
            return Code::parse(t).map(LinkCode::Digits);
        };
        let b = Zeroizing::new(URL_SAFE_NO_PAD.decode(rest).map_err(|_| Error::Malformed("link code"))?);
        if b.len() != 67 {
            return Err(Error::WrongLength);
        }
        if b[0] != QR_VERSION {
            return Err(Error::Unsupported("link code version"));
        }
        let mut secret = [0u8; 32];
        let mut relay_endpoint = [0u8; 32];
        secret.copy_from_slice(&b[3..35]);
        relay_endpoint.copy_from_slice(&b[35..67]);
        Ok(LinkCode::Qr { slot: u16::from_be_bytes([b[1], b[2]]), secret, relay_endpoint })
    }
}

/// N → E: the new device's keys and name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRequest {
    pub t: String,
    pub device_sign_pub: String,
    pub device_enc_pub: String,
    /// What the user calls the device, ≤ 64 bytes.
    pub device_name: String,
    /// The app and version, ≤ 64 bytes.
    pub app: String,
}

impl LinkRequest {
    pub fn new(sign_pub: &PublicKey, enc_pub: &PublicKey, device_name: &str, app: &str) -> Self {
        Self {
            t: "link_request".into(),
            device_sign_pub: hex::encode(sign_pub),
            device_enc_pub: hex::encode(enc_pub),
            device_name: clip(device_name),
            app: clip(app),
        }
    }

    /// The two keys, checked.
    pub fn keys(&self) -> Result<(PublicKey, PublicKey)> {
        if self.t != "link_request" || self.device_name.len() > 64 || self.app.len() > 64 {
            return Err(Error::Malformed("link request"));
        }
        let mut s = [0u8; 32];
        let mut e = [0u8; 32];
        hex::decode_to_slice(&self.device_sign_pub, &mut s)
            .map_err(|_| Error::Malformed("device_sign_pub"))?;
        hex::decode_to_slice(&self.device_enc_pub, &mut e).map_err(|_| Error::Malformed("device_enc_pub"))?;
        Ok((s, e))
    }
}

fn clip(s: &str) -> String {
    let mut end = s.len().min(64);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// E → N: the certificate for N and the account's root seed. Secret: never log it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkGrant {
    pub t: String,
    pub cert_hex: String,
    pub root_seed_hex: String,
    /// The account's display name.
    pub name: String,
}

impl Drop for LinkGrant {
    fn drop(&mut self) {
        self.root_seed_hex.zeroize();
    }
}

impl core::fmt::Debug for LinkGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LinkGrant(…)")
    }
}

impl LinkGrant {
    /// Signs a certificate for the requesting device (seq 1, 365 days).
    pub fn issue(root: &RootKey, req: &LinkRequest, name: &str, now_ms: i64) -> Result<(Self, DeviceCert)> {
        let (s, e) = req.keys()?;
        let cert = DeviceCert::issue(root, s, e, 1, now_ms, now_ms + 365 * 86_400_000);
        let grant = Self {
            t: "link_grant".into(),
            cert_hex: hex::encode(cert.to_bytes()),
            root_seed_hex: hex::encode(&root.seed()[..]),
            name: clip(name),
        };
        Ok((grant, cert))
    }

    /// Checks the grant against this device's keys: the seed derives the certificate's root,
    /// and the certificate names these keys and is valid now.
    pub fn check(
        &self,
        sign_pub: &PublicKey,
        enc_pub: &PublicKey,
        now_ms: i64,
    ) -> Result<(RootKey, DeviceCert)> {
        if self.t != "link_grant" {
            return Err(Error::Malformed("link grant"));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&self.root_seed_hex, seed.as_mut())
            .map_err(|_| Error::Malformed("root seed"))?;
        let root = RootKey::from_seed(&seed);
        let cert = DeviceCert::verify_hex(&self.cert_hex, now_ms, &[])?;
        if cert.user_root_pub != root.public()
            || &cert.device_sign_pub != sign_pub
            || &cert.device_enc_pub != enc_pub
        {
            return Err(Error::BadSignature);
        }
        Ok((root, cert))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKeys;
    use crate::pairing::{Handshake, Place, Role};

    fn run(n_code: &LinkCode, e_code: &LinkCode) -> Result<([u8; 4], [u8; 4], LinkRequest)> {
        let place = Place::Relay { endpoint_id_hex: "cd".repeat(32) };
        let (mut n, mn) =
            Handshake::start_link(Role::Creator, n_code.slot(), n_code.password().as_bytes(), &place);
        let (mut e, me) =
            Handshake::start_link(Role::Joiner, e_code.slot(), e_code.password().as_bytes(), &place);
        n.finish(&me)?;
        e.finish(&mn)?;
        let dev = DeviceKeys::generate();
        let req = LinkRequest::new(&dev.sign_public(), &dev.enc_public(), "Laptop", "Veasna Lite 0.1");
        let sealed = n.seal(&serde_json::to_string(&req).map_err(|_| Error::Malformed("json"))?)?;
        let got: LinkRequest =
            serde_json::from_str(&e.open(&sealed)?).map_err(|_| Error::Malformed("json"))?;
        Ok((n.sas().unwrap_or_default(), e.sas().unwrap_or_default(), got))
    }

    #[test]
    fn qr_and_digits_link_and_show_the_same_check() {
        let qr = LinkCode::new_qr(482, [7u8; 32]);
        let shown = qr.display();
        assert!(shown.starts_with(LINK_PREFIX));
        let scanned = LinkCode::parse(&shown).expect("scan");
        assert!(scanned == qr);
        let (a, b, req) = run(&qr, &scanned).expect("links");
        assert_eq!(a, b);
        assert!(a.iter().all(|i| *i < 64));
        assert_eq!(req.device_name, "Laptop");

        let digits = LinkCode::parse("482 51973").expect("digits");
        let (a, b, _) = run(&digits, &digits).expect("links");
        assert_eq!(a, b);
        assert!(run(&digits, &LinkCode::parse("482 51974").expect("d")).is_err());
        // Another QR code (another secret) does not match.
        assert!(run(&LinkCode::new_qr(482, [7u8; 32]), &scanned).is_err());
    }

    #[test]
    fn grant_is_checked_against_the_new_device() {
        let root = RootKey::generate();
        let dev = DeviceKeys::generate();
        let req = LinkRequest::new(&dev.sign_public(), &dev.enc_public(), "Phone", "x");
        let (grant, _) = LinkGrant::issue(&root, &req, "Alice", 1_000).expect("issue");
        let (got, cert) = grant.check(&dev.sign_public(), &dev.enc_public(), 2_000).expect("check");
        assert_eq!(got.public(), root.public());
        assert_eq!(cert.device_sign_pub, dev.sign_public());
        let other = DeviceKeys::generate();
        assert!(grant.check(&other.sign_public(), &dev.enc_public(), 2_000).is_err());
        let mut bad = grant.clone();
        bad.root_seed_hex = hex::encode([9u8; 32]);
        assert!(bad.check(&dev.sign_public(), &dev.enc_public(), 2_000).is_err());
    }

    #[test]
    fn check_vector() {
        assert_eq!(sas(&[0u8; 32]), sas(&[0u8; 32]));
        let (e, n) = sas_text([0, 1, 62, 63]);
        assert_eq!(e, "🐶 🐱 ⚓ 🎧");
        assert_eq!(n, "dog, cat, anchor, headphones");
    }
}
