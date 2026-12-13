//! Quick Drop: files and folders straight to a device on the same LAN. PROTOCOL §6.5.
//!
//! Everything here is free of I/O: the beacon, which addresses count as LAN, the Noise
//! handshakes (classic XX and hybrid XXpsk3 with ML-KEM-768), the transport framing, the
//! control messages, `hello` and the rules that make offered paths safe to write.

use crate::identity::{DAY_MS, DeviceCert, DeviceKeys, PublicKey};
use crate::pq::{CT_LEN, EK_LEN, KemKeys};
use crate::util::verify_strict;
use crate::{Error, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::Signer as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use zeroize::Zeroizing;

/// UDP multicast group and port of the beacon.
pub const MULTICAST: [u8; 4] = [239, 255, 73, 77];
pub const BEACON_PORT: u16 = 49738;
/// Seconds between beacons, and after which a device not heard has left.
pub const BEACON_EVERY_S: u64 = 10;
pub const GONE_AFTER_S: u64 = 45;
/// Asks every device to answer at once with a beacon.
pub const PROBE: &[u8; 4] = b"IQDP";
const MAGIC: &[u8; 4] = b"IQD1";
const TAG_LABEL: &[u8] = b"ImCloud-QuickDrop-v1\0";
/// A beacon datagram.
pub const BEACON_LEN: usize = 22;

pub const PROLOGUE: &[u8] = b"ImCloud Quick Drop v1";
const CLASSIC: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const HYBRID: &str = "Noise_XXpsk3_25519_ChaChaPoly_SHA256";
/// A classic message 2 with this payload: the responder also speaks the hybrid handshake.
pub const CAPABLE: &[u8] = b"IMPQNX2-capable";
const HYBRID_TAG: &[u8; 8] = b"IMPQNX2\0";
/// A hybrid message 1.
pub const HYBRID_MSG1_LEN: usize = 32 + HYBRID_TAG.len() + EK_LEN + 16;
/// The most a Noise message holds, and the plaintext in one transport message.
pub const MAX_NOISE: usize = 65_535;
pub const MAX_PLAIN: usize = MAX_NOISE - 16;
/// The largest control message.
pub const MAX_CONTROL: usize = 32 * 1024 * 1024;
/// At most this many items and folder levels in one offer.
pub const MAX_ITEMS: usize = 100_000;
pub const MAX_DEPTH: usize = 64;
/// A contact's drop is declined after this long without an answer; the sender waits longer.
/// The `answer` reason for a drop from anyone but the receiver's own devices (as Nokor IM).
pub const OWN_ONLY: &str = "Quick Drop only works between your own devices.";

pub const ASK_TIMEOUT_S: u64 = 60;
pub const SENDER_WAIT_S: u64 = 75;
/// Free space kept beyond the drop's size.
pub const SPARE_BYTES: u64 = 64 * 1024 * 1024;
/// The suffix of a file still being written.
pub const PART_SUFFIX: &str = ".qdpart";

const HELLO_LABEL: &[u8] = b"ImCloud Quick Drop v1 hello\0";

// ---- Beacon (§6.5.1) ----

fn tag_for_day(device_sign_pub: &PublicKey, day: i64) -> [u8; 16] {
    let h = Sha256::new()
        .chain_update(TAG_LABEL)
        .chain_update(device_sign_pub)
        .chain_update(day.to_be_bytes())
        .finalize();
    let mut t = [0u8; 16];
    t.copy_from_slice(&h[..16]);
    t
}

/// The UTC day a beacon tag is made for.
pub fn utc_day(now_ms: i64) -> i64 {
    now_ms.div_euclid(DAY_MS)
}

/// This device's beacon tag today.
pub fn beacon_tag(device_sign_pub: &PublicKey, now_ms: i64) -> [u8; 16] {
    tag_for_day(device_sign_pub, utc_day(now_ms))
}

/// The 22-byte beacon: `"IQD1" ‖ tag ‖ tcp_port`.
pub fn beacon(device_sign_pub: &PublicKey, tcp_port: u16, now_ms: i64) -> [u8; BEACON_LEN] {
    let mut b = [0u8; BEACON_LEN];
    b[..4].copy_from_slice(MAGIC);
    b[4..20].copy_from_slice(&beacon_tag(device_sign_pub, now_ms));
    b[20..].copy_from_slice(&tcp_port.to_be_bytes());
    b
}

/// The tag and TCP port of a beacon; `None` for anything else (wrong length, magic or port 0).
pub fn parse_beacon(d: &[u8]) -> Option<([u8; 16], u16)> {
    if d.len() != BEACON_LEN || &d[..4] != MAGIC {
        return None;
    }
    let port = u16::from_be_bytes([d[20], d[21]]);
    let tag: [u8; 16] = d[4..20].try_into().ok()?;
    (port != 0).then_some((tag, port))
}

/// True when `tag` is this device's tag today, yesterday or tomorrow.
pub fn tag_matches(tag: &[u8; 16], device_sign_pub: &PublicKey, now_ms: i64) -> bool {
    let day = utc_day(now_ms);
    (day - 1..=day + 1).any(|d| &tag_for_day(device_sign_pub, d) == tag)
}

/// True for the addresses Quick Drop dials and accepts: private IPv4, link-local, loopback,
/// IPv6 ULA and link-local, and IPv4 mapped into IPv6. Not CGNAT (100.64/10).
pub fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.is_loopback(),
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return is_lan(IpAddr::V4(m));
            }
            let s = v.segments()[0];
            v.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

// ---- Channel (§6.5.2) ----

fn noise_err(_: snow::Error) -> Error {
    Error::Malformed("Quick Drop handshake")
}

fn builder<'a>(
    pattern: &str,
    static_sk: &'a [u8; 32],
    eph: Option<&'a [u8; 32]>,
) -> Result<snow::Builder<'a>> {
    let params = pattern.parse().map_err(noise_err)?;
    let mut b = snow::Builder::new(params)
        .local_private_key(static_sk)
        .map_err(noise_err)?
        .prologue(PROLOGUE)
        .map_err(noise_err)?;
    if let Some(e) = eph {
        b = b.fixed_ephemeral_key_for_testing_only(e);
    }
    Ok(b)
}

/// Prepends the 2-byte length of a Noise message.
pub fn frame(noise: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(noise.len() + 2);
    out.extend_from_slice(&(noise.len() as u16).to_be_bytes());
    out.extend_from_slice(noise);
    out
}

/// The dialling side of a handshake.
pub struct Initiator {
    hs: snow::HandshakeState,
    kem: Option<KemKeys>,
}

impl Initiator {
    /// Starts a handshake and returns message 1. `hybrid` only for a responder already seen to
    /// answer [`CAPABLE`]; `kem_secret` makes the one-time ML-KEM key (random in real use).
    /// `eph` fixes the ephemeral key, for test vectors only.
    pub fn start(
        static_sk: &[u8; 32],
        hybrid: bool,
        kem_secret: &[u8; 32],
        eph: Option<&[u8; 32]>,
    ) -> Result<(Self, Vec<u8>)> {
        let mut buf = vec![0u8; MAX_NOISE];
        if hybrid {
            let kem = mlkem_from_secret(kem_secret);
            let mut hs = builder(HYBRID, static_sk, eph)?.build_initiator().map_err(noise_err)?;
            let payload = [&HYBRID_TAG[..], kem.ek()].concat();
            let n = hs.write_message(&payload, &mut buf).map_err(noise_err)?;
            buf.truncate(n);
            Ok((Self { hs, kem: Some(kem) }, buf))
        } else {
            let mut hs = builder(CLASSIC, static_sk, eph)?.build_initiator().map_err(noise_err)?;
            let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
            buf.truncate(n);
            Ok((Self { hs, kem: None }, buf))
        }
    }

    /// True when this is the hybrid handshake.
    pub fn is_hybrid(&self) -> bool {
        self.kem.is_some()
    }

    /// Reads message 2. Returns whether the responder said it speaks the hybrid handshake (always
    /// true in a hybrid one).
    pub fn read_msg2(&mut self, msg: &[u8]) -> Result<bool> {
        let mut payload = vec![0u8; MAX_NOISE];
        let n = self.hs.read_message(msg, &mut payload).map_err(noise_err)?;
        match &self.kem {
            Some(kem) => {
                if n != CT_LEN {
                    return Err(Error::Malformed("Quick Drop ML-KEM ciphertext"));
                }
                let ss = kem.decaps(&payload[..n])?;
                self.hs.set_psk(3, ss.as_ref()).map_err(noise_err)?;
                Ok(true)
            }
            None => Ok(&payload[..n] == CAPABLE),
        }
    }

    /// The responder's static key, once message 2 was read.
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        self.hs.get_remote_static()?.try_into().ok()
    }

    /// Writes message 3 and opens the channel.
    pub fn finish(mut self) -> Result<(Vec<u8>, Channel)> {
        let mut buf = vec![0u8; MAX_NOISE];
        let n = self.hs.write_message(&[], &mut buf).map_err(noise_err)?;
        buf.truncate(n);
        Ok((buf, Channel::from_handshake(self.hs)?))
    }
}

/// The ML-KEM-768 key an initiator makes from a random 32-byte secret, as in §2.4.
fn mlkem_from_secret(secret: &[u8; 32]) -> KemKeys {
    let x = x25519_dalek::StaticSecret::from(*secret);
    KemKeys::derive(secret, x25519_dalek::PublicKey::from(&x).as_bytes())
}

/// The answering side of a handshake.
pub struct Responder {
    hs: snow::HandshakeState,
    /// The initiator's ML-KEM key in a hybrid handshake.
    ek: Option<Vec<u8>>,
}

impl Responder {
    /// Reads message 1: hybrid when it is exactly [`HYBRID_MSG1_LEN`] bytes, opens as XXpsk3
    /// and starts with the hybrid tag; classic otherwise. `eph`: test vectors only.
    pub fn read_msg1(static_sk: &[u8; 32], msg: &[u8], eph: Option<&[u8; 32]>) -> Result<Self> {
        let mut payload = vec![0u8; MAX_NOISE];
        if msg.len() == HYBRID_MSG1_LEN {
            let mut hs = builder(HYBRID, static_sk, eph)?.build_responder().map_err(noise_err)?;
            if let Ok(n) = hs.read_message(msg, &mut payload)
                && n == HYBRID_TAG.len() + EK_LEN
                && payload.starts_with(HYBRID_TAG)
            {
                return Ok(Self { hs, ek: Some(payload[HYBRID_TAG.len()..n].to_vec()) });
            }
        }
        let mut hs = builder(CLASSIC, static_sk, eph)?.build_responder().map_err(noise_err)?;
        hs.read_message(msg, &mut payload).map_err(noise_err)?;
        Ok(Self { hs, ek: None })
    }

    /// True when the initiator started a hybrid handshake.
    pub fn is_hybrid(&self) -> bool {
        self.ek.is_some()
    }

    /// Writes message 2. In a hybrid handshake it encapsulates to the initiator's key with the
    /// 32-byte `m` (random in real use); a classic one says [`CAPABLE`] when `capable`.
    pub fn write_msg2(&mut self, capable: bool, m: &[u8; 32]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_NOISE];
        let n = match &self.ek {
            Some(ek) => {
                let (ct, ss) = crate::pq::encaps(ek, m)?;
                let n = self.hs.write_message(&ct, &mut buf).map_err(noise_err)?;
                self.hs.set_psk(3, ss.as_ref()).map_err(noise_err)?;
                n
            }
            None => {
                self.hs.write_message(if capable { CAPABLE } else { &[] }, &mut buf).map_err(noise_err)?
            }
        };
        buf.truncate(n);
        Ok(buf)
    }

    /// Reads message 3 and opens the channel.
    pub fn finish(mut self, msg: &[u8]) -> Result<Channel> {
        let mut payload = vec![0u8; MAX_NOISE];
        self.hs.read_message(msg, &mut payload).map_err(noise_err)?;
        Channel::from_handshake(self.hs)
    }
}

/// An open channel: the Noise transport keys, the handshake hash and the other side's key.
pub struct Channel {
    t: snow::TransportState,
    pub handshake_hash: [u8; 32],
    pub remote_static: [u8; 32],
}

impl Channel {
    fn from_handshake(hs: snow::HandshakeState) -> Result<Self> {
        let handshake_hash: [u8; 32] =
            hs.get_handshake_hash().try_into().map_err(|_| Error::Malformed("hash"))?;
        let remote_static: [u8; 32] = hs
            .get_remote_static()
            .and_then(|k| k.try_into().ok())
            .ok_or(Error::Malformed("Quick Drop static key"))?;
        let t = hs.into_transport_mode().map_err(noise_err)?;
        Ok(Self { t, handshake_hash, remote_static })
    }

    /// One transport message, framed with its length. At most [`MAX_PLAIN`] bytes.
    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        if plain.len() > MAX_PLAIN {
            return Err(Error::Malformed("Quick Drop message too long"));
        }
        let mut buf = vec![0u8; plain.len() + 16];
        let n = self.t.write_message(plain, &mut buf).map_err(noise_err)?;
        buf.truncate(n);
        Ok(frame(&buf))
    }

    /// Opens one transport message (without its length prefix).
    pub fn open(&mut self, noise: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(vec![0u8; noise.len()]);
        let n = self.t.read_message(noise, &mut buf).map_err(|_| Error::DecryptFailed)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// A control message: its u32 length in one transport message, then the JSON in as many as
    /// it takes. All framed, ready to write.
    pub fn seal_control(&mut self, c: &Control) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(c).map_err(|_| Error::Malformed("control message"))?;
        if json.len() > MAX_CONTROL {
            return Err(Error::Malformed("control message too long"));
        }
        let mut out = self.seal(&(json.len() as u32).to_be_bytes())?;
        for chunk in json.chunks(MAX_PLAIN) {
            out.extend_from_slice(&self.seal(chunk)?);
        }
        Ok(out)
    }
}

/// The length a control message announced, from its first transport message.
pub fn control_len(first: &[u8]) -> Result<usize> {
    let b: [u8; 4] = first.try_into().map_err(|_| Error::Malformed("control length"))?;
    let n = u32::from_be_bytes(b) as usize;
    if n > MAX_CONTROL {
        return Err(Error::Malformed("control message too long"));
    }
    Ok(n)
}

// ---- Control messages (§6.5.3, §6.5.4) ----

/// One item of an offer: a file (`s` bytes) or an empty folder (`d`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub p: String,
    pub s: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub d: bool,
}

/// A control message, tagged by `"t"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Control {
    Hello { v: u32, cert: String, sig: String, device: String },
    Refused { reason: String },
    Ping,
    Pong,
    Offer { id: String, items: Vec<Item> },
    Answer { accept: bool, reason: String },
    FileEnd { sha256: String },
    Done,
}

impl Control {
    pub fn parse(json: &[u8]) -> Result<Self> {
        serde_json::from_slice(json).map_err(|_| Error::Malformed("control message"))
    }
}

/// Which side signs a hello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Dialler,
    Responder,
}

impl Role {
    fn byte(self) -> u8 {
        match self {
            Role::Dialler => b'I',
            Role::Responder => b'R',
        }
    }
}

fn hello_input(role: Role, handshake_hash: &[u8; 32]) -> Vec<u8> {
    [HELLO_LABEL, &[role.byte()], handshake_hash].concat()
}

/// Cleans a device name: no control characters, at most 64 characters, "Device" if empty.
pub fn clean_name(name: &str) -> String {
    let n: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    let n = n.trim().to_owned();
    if n.is_empty() { "Device".into() } else { n }
}

/// This device's hello on a channel.
pub fn hello(
    keys: &DeviceKeys,
    cert: &DeviceCert,
    name: &str,
    role: Role,
    handshake_hash: &[u8; 32],
) -> Control {
    let sig = keys.signing_key().sign(&hello_input(role, handshake_hash)).to_bytes();
    Control::Hello { v: 1, cert: B64.encode(cert.to_bytes()), sig: B64.encode(sig), device: clean_name(name) }
}

/// Checks the other side's hello: version 1, a certificate valid now and a signature over this
/// channel. Returns the certificate and the cleaned device name. Whether to admit it is the
/// caller's call (own account or approved contact).
pub fn check_hello(
    c: &Control,
    role: Role,
    handshake_hash: &[u8; 32],
    now_ms: i64,
) -> Result<(DeviceCert, String)> {
    let Control::Hello { v, cert, sig, device } = c else {
        return Err(Error::Malformed("expected hello"));
    };
    if *v != 1 {
        return Err(Error::Unsupported("Quick Drop hello version"));
    }
    let raw = B64.decode(cert).map_err(|_| Error::Malformed("hello certificate"))?;
    let cert = DeviceCert::verify(&raw, now_ms, &[])?;
    let sig: [u8; 64] =
        B64.decode(sig).ok().and_then(|s| s.try_into().ok()).ok_or(Error::Malformed("hello signature"))?;
    verify_strict(&cert.device_sign_pub, &hello_input(role, handshake_hash), &sig)?;
    Ok((cert, clean_name(device)))
}

/// A fresh drop id: 24 lowercase hex characters.
pub fn new_drop_id() -> String {
    use rand_core::{OsRng, RngCore};
    let mut b = [0u8; 12];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

// ---- Paths (§6.5.4) ----

const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Makes one path part safe to write, or `None` when it can't be (empty, `.` or `..`).
pub fn safe_part(part: &str) -> Option<String> {
    if part.is_empty() || part == "." || part == ".." {
        return None;
    }
    let mut s: String =
        part.chars().map(|c| if c.is_control() || "<>:\"/\\|?*".contains(c) { '_' } else { c }).collect();
    s = s.trim_end_matches(['.', ' ']).trim_start_matches(' ').to_owned();
    if s.is_empty() {
        return None;
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let numbered = |p: &str| stem.len() == 4 && stem.starts_with(p) && stem.as_bytes()[3].is_ascii_digit();
    if RESERVED.contains(&stem.as_str()) || numbered("COM") || numbered("LPT") {
        s.insert(0, '_');
    }
    while s.len() > 240 {
        s.pop();
    }
    Some(s)
}

/// Makes an offered path safe: its parts, each safe, or `None` to decline the whole offer.
pub fn safe_path(p: &str) -> Option<Vec<String>> {
    if p.starts_with('/') {
        return None;
    }
    let parts: Option<Vec<String>> = p.split('/').map(safe_part).collect();
    let parts = parts?;
    (!parts.is_empty() && parts.len() <= MAX_DEPTH).then_some(parts)
}

/// Checks an offer's items: within the limits and every path safe. Returns the safe paths.
pub fn check_offer(items: &[Item]) -> Option<Vec<Vec<String>>> {
    if items.is_empty() || items.len() > MAX_ITEMS {
        return None;
    }
    items.iter().map(|i| safe_path(&i.p)).collect()
}

/// `name (2).ext`, `name (3).ext`…: the `n`th free name for a top-level item that exists.
pub fn numbered_name(name: &str, n: u32) -> String {
    match name.rfind('.') {
        Some(i) if i > 0 => format!("{} ({n}){}", &name[..i], &name[i..]),
        _ => format!("{name} ({n})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_addresses() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let mapped = |a, b, c, d| IpAddr::V6(Ipv4Addr::new(a, b, c, d).to_ipv6_mapped());
        for ip in
            [v4(10, 0, 0, 1), v4(172, 16, 0, 1), v4(192, 168, 0, 1), v4(169, 254, 1, 1), v4(127, 0, 0, 1)]
        {
            assert!(is_lan(ip), "{ip}");
        }
        for ip in [mapped(192, 168, 0, 1), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            assert!(is_lan(ip), "{ip}");
        }
        for ip in ["fd00::1", "fe80::1"] {
            assert!(is_lan(ip.parse().expect("ip")), "{ip}");
        }
        for ip in [v4(100, 64, 0, 1), v4(8, 8, 8, 8), v4(172, 32, 0, 1), mapped(8, 8, 8, 8)] {
            assert!(!is_lan(ip), "{ip}");
        }
        assert!(!is_lan("2001:db8::1".parse().expect("ip")));
    }

    #[test]
    fn paths_are_made_safe() {
        assert_eq!(safe_path("a/b.txt"), Some(vec!["a".into(), "b.txt".into()]));
        assert_eq!(safe_path("/etc/passwd"), None);
        assert_eq!(safe_path("a/../b"), None);
        assert_eq!(safe_path("a//b"), None);
        assert_eq!(safe_part("con.txt").as_deref(), Some("_con.txt"));
        assert_eq!(safe_part("COM1").as_deref(), Some("_COM1"));
        assert_eq!(safe_part("COMX").as_deref(), Some("COMX"));
        assert_eq!(safe_part(" a<b>:c. ").as_deref(), Some("a_b__c"));
        assert_eq!(safe_part("...").as_deref(), None);
        assert_eq!(safe_part(&"é".repeat(200)).map(|s| s.len()), Some(240));
        assert_eq!(numbered_name("photo.jpg", 2), "photo (2).jpg");
        assert_eq!(numbered_name("Folder", 3), "Folder (3)");
        assert_eq!(numbered_name(".env", 2), ".env (2)");
        let deep = vec!["d"; 65].join("/");
        assert_eq!(safe_path(&deep), None);
    }

    #[test]
    fn a_hybrid_handshake_round_trip() {
        let (a, b) = ([3u8; 32], [19u8; 32]);
        let (mut i, m1) = Initiator::start(&a, true, &[7; 32], None).expect("start");
        assert_eq!(m1.len(), HYBRID_MSG1_LEN);
        let mut r = Responder::read_msg1(&b, &m1, None).expect("m1");
        assert!(r.is_hybrid());
        let m2 = r.write_msg2(true, &[9; 32]).expect("m2");
        assert!(i.read_msg2(&m2).expect("read m2"));
        let (m3, mut ci) = i.finish().expect("m3");
        let mut cr = r.finish(&m3).expect("finish");
        assert_eq!(ci.handshake_hash, cr.handshake_hash);
        let wire = ci.seal_control(&Control::Ping).expect("seal");
        let len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
        let n = control_len(&cr.open(&wire[2..2 + len]).expect("open")).expect("len");
        let json = cr.open(&wire[4 + len..]).expect("open json");
        assert_eq!(json.len(), n);
        assert_eq!(Control::parse(&json).expect("parse"), Control::Ping);
    }
}
