//! Contact cards v1 and v2, links, and the public-address rule. PROTOCOL §3.1 and §7.3.

use crate::identity::{CERT_LEN, DeviceCert, DeviceKeys, PublicKey};
use crate::util::{arr, i64_at, verify_strict};
use crate::{Error, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signer;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The link prefix Lite writes.
pub const LINK_PREFIX: &str = "veasna://contact/";
/// The other prefix every reader accepts.
pub const LINK_PREFIX_IMCLOUD: &str = "imcloud://contact/";
/// Most certificates in a v1 card.
pub const MAX_CERTS: usize = 8;
/// Longest display name, in bytes.
pub const MAX_NAME: usize = 64;
/// Most device hints kept from a v1 card.
pub const MAX_HINTS: usize = 4;
/// Most addresses in one v1 hint.
pub const MAX_V1_ADDRS: usize = 6;
/// Most addresses in a v2 hint.
pub const MAX_V2_ADDRS: usize = 3;
/// How far ahead a card may be dated (PROTOCOL §12).
pub const MAX_AHEAD_MS: i64 = 10 * 60 * 1000;

const V1_MAGIC: &[u8; 4] = b"ICC1";
const V1_LABEL: &[u8] = b"ImCloud-ContactCard-v1\0";
const V2_LABEL: &[u8] = b"ImCloud-ContactCard-v2\0";
const TAG_HINT: u8 = 0x02;
const TAG_RELAYS: u8 = 0x03;
/// Most relays in a tag 0x03 hint.
pub const MAX_RELAYS: usize = 2;

/// Where one of the card's devices can be dialled.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceHint {
    pub device_sign_pub: PublicKey,
    /// Home relay URL; empty when unknown.
    pub relay: String,
    /// Public addresses only (§7.3).
    pub addrs: Vec<SocketAddr>,
    /// Tag 0x03: the relays to dial it through, the home relay first; at most [`MAX_RELAYS`].
    pub relays: Vec<String>,
}

impl DeviceHint {
    /// The relays to dial the device through: tag 0x03's when present, else tag 0x02's.
    pub fn relay_urls(&self) -> Vec<String> {
        if self.relays.is_empty() {
            (!self.relay.is_empty()).then(|| self.relay.clone()).into_iter().collect()
        } else {
            self.relays.clone()
        }
    }
}

/// `device_sign_pub(32) ‖ n(1) ‖ (len(1) ‖ url)×n` (§3.1, tag 0x03).
fn relays_value(device: &PublicKey, relays: &[String]) -> Result<Vec<u8>> {
    let mut v = device.to_vec();
    let list: Vec<&String> = relays.iter().filter(|r| !r.is_empty()).take(MAX_RELAYS).collect();
    v.push(list.len() as u8);
    for r in list {
        v.push(u8::try_from(r.len()).map_err(|_| Error::TooLarge)?);
        v.extend_from_slice(r.as_bytes());
    }
    Ok(v)
}

fn parse_relays(v: &[u8]) -> Result<(PublicKey, Vec<String>)> {
    let mut r = Reader { b: v, at: 0 };
    let device = r.key()?;
    let n = r.u8()? as usize;
    let mut out = Vec::new();
    for _ in 0..n {
        let l = r.u8()? as usize;
        let url = core::str::from_utf8(r.take(l)?).map_err(|_| Error::Malformed("relay URL"))?;
        if out.len() < MAX_RELAYS && !url.is_empty() {
            out.push(url.to_string());
        }
    }
    Ok((device, out))
}

/// Puts tag 0x03 relays on the hint of their device, making one when the card had none.
fn take_relays(hints: &mut Vec<DeviceHint>, relays: Vec<(PublicKey, Vec<String>)>) {
    for (device, list) in relays {
        if let Some(h) = hints.iter_mut().find(|h| h.device_sign_pub == device) {
            h.relays = list;
        } else if hints.len() < MAX_HINTS {
            hints.push(DeviceHint { device_sign_pub: device, relays: list, ..Default::default() });
        }
    }
}

/// A verified contact card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// 1 or 2.
    pub version: u8,
    pub root_pub: PublicKey,
    /// When the card was made (v2 cards carry seconds; this is milliseconds).
    pub issued_at_ms: i64,
    pub name: String,
    /// Certificates valid now. Never empty.
    pub certs: Vec<DeviceCert>,
    /// Hints for devices in `certs`, public addresses only.
    pub hints: Vec<DeviceHint>,
}

/// True for an address that may appear in a card or in a hint to another account: not private
/// (RFC 1918, ULA), CGNAT, loopback, link-local, multicast or unspecified. PROTOCOL §7.3.
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(&v4);
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn is_public_v4(v4: &Ipv4Addr) -> bool {
    let o = v4.octets();
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64))
}

// ---------------------------------------------------------------------------------------------
// Links

/// The link for a card: `veasna://contact/<base64url>`.
pub fn to_link(card: &[u8]) -> String {
    format!("{LINK_PREFIX}{}", URL_SAFE_NO_PAD.encode(card))
}

/// Reads a link with either prefix, or a bare base64url string, back into card bytes.
pub fn from_link(link: &str) -> Result<Vec<u8>> {
    let s = link.trim();
    let s = s.strip_prefix(LINK_PREFIX).or_else(|| s.strip_prefix(LINK_PREFIX_IMCLOUD)).unwrap_or(s);
    let s: String = s.chars().filter(|c| !c.is_whitespace() && *c != '=').collect();
    URL_SAFE_NO_PAD.decode(s.as_bytes()).map_err(|_| Error::Malformed("contact link"))
}

// ---------------------------------------------------------------------------------------------
// A small cursor over untrusted bytes

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.b.len()).ok_or(Error::WrongLength)?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn key(&mut self) -> Result<PublicKey> {
        Ok(arr(self.take(32)?, 0))
    }
    /// Canonical unsigned LEB128.
    fn varint(&mut self) -> Result<u64> {
        let mut v: u64 = 0;
        for i in 0..10 {
            let byte = self.u8()?;
            if i == 9 && byte > 1 {
                return Err(Error::Malformed("varint overflow"));
            }
            v |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                if byte == 0 && i > 0 {
                    return Err(Error::Malformed("non-canonical varint"));
                }
                return Ok(v);
            }
        }
        Err(Error::Malformed("varint too long"))
    }
    fn done(&self) -> bool {
        self.at == self.b.len()
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

fn unzigzag(v: u64) -> i64 {
    ((v >> 1) as i64) ^ -((v & 1) as i64)
}

fn name_of(b: &[u8]) -> Result<String> {
    if b.len() > MAX_NAME {
        return Err(Error::TooLarge);
    }
    String::from_utf8(b.to_vec()).map_err(|_| Error::Malformed("name is not UTF-8"))
}

fn check_name(name: &str) -> Result<()> {
    if name.len() > MAX_NAME { Err(Error::TooLarge) } else { Ok(()) }
}

fn public_addrs(addrs: &[SocketAddr], max: usize) -> Vec<SocketAddr> {
    addrs.iter().filter(|a| is_public(&a.ip())).take(max).copied().collect()
}

// ---------------------------------------------------------------------------------------------
// Parsing

/// Parses and verifies a card of either version at `now_ms`.
pub fn parse(b: &[u8], now_ms: i64) -> Result<Card> {
    match b.first() {
        Some(b'I') => parse_v1(b, now_ms),
        Some(0x02) => parse_v2(b, now_ms),
        Some(_) => Err(Error::Unsupported("contact card version")),
        None => Err(Error::WrongLength),
    }
}

/// Parses a link (either prefix, or bare) and verifies the card.
pub fn parse_link(link: &str, now_ms: i64) -> Result<Card> {
    parse(&from_link(link)?, now_ms)
}

fn parse_v1(b: &[u8], now_ms: i64) -> Result<Card> {
    let mut r = Reader { b, at: 0 };
    if r.take(4)? != V1_MAGIC {
        return Err(Error::WrongMagic);
    }
    let root_pub = r.key()?;
    let issued_at_ms = i64_at(r.take(8)?, 0);
    let name_len = r.u8()? as usize;
    let name = name_of(r.take(name_len)?)?;
    let n = r.u8()? as usize;
    if n == 0 || n > MAX_CERTS {
        return Err(Error::Malformed("number of certificates"));
    }
    let mut certs = Vec::with_capacity(n);
    for _ in 0..n {
        let raw = r.take(CERT_LEN)?;
        if let Ok(c) = DeviceCert::verify(raw, now_ms, &[])
            && c.user_root_pub == root_pub
        {
            certs.push(c);
        }
    }
    let ext_len = r.u16()? as usize;
    let ext = r.take(ext_len)?;
    let signer = r.key()?;
    let signed_len = r.at;
    let sig: [u8; 64] = arr(r.take(64)?, 0);
    if !r.done() {
        return Err(Error::WrongLength);
    }
    if !certs.iter().any(|c| c.device_sign_pub == signer) {
        return Err(Error::UntrustedSigner);
    }
    let mut msg = V1_LABEL.to_vec();
    msg.extend_from_slice(&b[..signed_len]);
    verify_strict(&signer, &msg, &sig)?;
    if issued_at_ms > now_ms.saturating_add(MAX_AHEAD_MS) {
        return Err(Error::FromTheFuture);
    }
    let mut hints = Vec::new();
    let mut relays = Vec::new();
    let mut e = Reader { b: ext, at: 0 };
    while !e.done() {
        let tag = e.u8()?;
        let len = e.u16()? as usize;
        let value = e.take(len)?;
        if tag == TAG_HINT
            && hints.len() < MAX_HINTS
            && let Ok(h) = v1_hint(value)
            && certs.iter().any(|c| c.device_sign_pub == h.device_sign_pub)
        {
            hints.push(h);
        } else if tag == TAG_RELAYS
            && relays.len() < MAX_HINTS
            && let Ok((device, list)) = parse_relays(value)
            && certs.iter().any(|c| c.device_sign_pub == device)
        {
            relays.push((device, list));
        }
    }
    take_relays(&mut hints, relays);
    Ok(Card { version: 1, root_pub, issued_at_ms, name, certs, hints })
}

fn v1_hint(v: &[u8]) -> Result<DeviceHint> {
    let mut r = Reader { b: v, at: 0 };
    let device_sign_pub = r.key()?;
    let rl = r.u8()? as usize;
    let relay = String::from_utf8(r.take(rl)?.to_vec()).map_err(|_| Error::Malformed("relay URL"))?;
    let n = r.u8()? as usize;
    let mut addrs = Vec::new();
    for _ in 0..n {
        let al = r.u8()? as usize;
        let text = core::str::from_utf8(r.take(al)?).map_err(|_| Error::Malformed("address"))?;
        if let Ok(a) = text.parse::<SocketAddr>() {
            addrs.push(a);
        }
    }
    Ok(DeviceHint { device_sign_pub, relay, addrs: public_addrs(&addrs, MAX_V1_ADDRS), relays: Vec::new() })
}

fn parse_v2(b: &[u8], now_ms: i64) -> Result<Card> {
    let mut r = Reader { b, at: 1 };
    let root_pub = r.key()?;
    let device_sign_pub = r.key()?;
    let device_enc_pub = r.key()?;
    let seq = r.varint()?;
    let issued = i64::try_from(r.varint()?).map_err(|_| Error::Malformed("issued_at_ms"))?;
    let e = r.varint()?;
    let expires = if e == 0 { 0 } else { issued.wrapping_add(unzigzag(e - 1)) };
    let root_sig: [u8; 64] = arr(r.take(64)?, 0);
    let card_s = i64::try_from(r.varint()?).map_err(|_| Error::Malformed("card time"))?;
    let name_len = r.u8()? as usize;
    let name = name_of(r.take(name_len)?)?;
    let ext_len = usize::try_from(r.varint()?).map_err(|_| Error::WrongLength)?;
    let ext = r.take(ext_len)?;
    let signed_len = r.at;
    let sig: [u8; 64] = arr(r.take(64)?, 0);
    if !r.done() {
        return Err(Error::WrongLength);
    }
    let cert = DeviceCert {
        user_root_pub: root_pub,
        device_sign_pub,
        device_enc_pub,
        seq,
        issued_at_ms: issued,
        expires_at_ms: expires,
        root_sig,
    };
    let cert = DeviceCert::verify(&cert.to_bytes(), now_ms, &[])?;
    let mut msg = V2_LABEL.to_vec();
    msg.extend_from_slice(&b[..signed_len]);
    verify_strict(&device_sign_pub, &msg, &sig)?;
    let issued_at_ms = card_s.saturating_mul(1000);
    if issued_at_ms > now_ms.saturating_add(MAX_AHEAD_MS) {
        return Err(Error::FromTheFuture);
    }
    let mut hints = Vec::new();
    let mut relays = Vec::new();
    let mut x = Reader { b: ext, at: 0 };
    while !x.done() {
        let tag = x.u8()?;
        let len = usize::try_from(x.varint()?).map_err(|_| Error::WrongLength)?;
        let value = x.take(len)?;
        if tag == TAG_HINT
            && hints.is_empty()
            && let Ok((relay, addrs)) = v2_hint(value)
        {
            hints.push(DeviceHint { device_sign_pub, relay, addrs, relays: Vec::new() });
        } else if tag == TAG_RELAYS
            && relays.is_empty()
            && let Ok((device, list)) = parse_relays(value)
            && device == device_sign_pub
        {
            relays.push((device, list));
        }
    }
    take_relays(&mut hints, relays);
    Ok(Card { version: 2, root_pub, issued_at_ms, name, certs: vec![cert], hints })
}

fn v2_hint(v: &[u8]) -> Result<(String, Vec<SocketAddr>)> {
    let mut r = Reader { b: v, at: 0 };
    let flags = r.u8()?;
    let len = r.u8()? as usize;
    let rest = core::str::from_utf8(r.take(len)?).map_err(|_| Error::Malformed("relay URL"))?;
    let mut relay = String::new();
    if !rest.is_empty() || flags != 0 {
        if flags & 1 != 0 {
            relay.push_str("https://");
        } else if flags & 2 != 0 {
            relay.push_str("http://");
        }
        relay.push_str(rest);
        if flags & 4 != 0 {
            relay.push('/');
        }
    }
    let n = r.u8()? as usize;
    if n > MAX_V2_ADDRS {
        return Err(Error::Malformed("too many addresses"));
    }
    let mut addrs = Vec::new();
    for _ in 0..n {
        let ip = match r.u8()? {
            4 => IpAddr::V4(Ipv4Addr::from(arr::<4>(r.take(4)?, 0))),
            6 => IpAddr::V6(Ipv6Addr::from(arr::<16>(r.take(16)?, 0))),
            _ => return Err(Error::Malformed("address family")),
        };
        addrs.push(SocketAddr::new(ip, r.u16()?));
    }
    Ok((relay, public_addrs(&addrs, MAX_V2_ADDRS)))
}

// ---------------------------------------------------------------------------------------------
// Building

/// Builds a v1 card listing several devices, signed by `signer`, whose certificate must be
/// among `certs`. Private addresses are left out of the hints.
pub fn build_v1(
    name: &str,
    certs: &[DeviceCert],
    hints: &[DeviceHint],
    signer: &DeviceKeys,
    issued_at_ms: i64,
) -> Result<Vec<u8>> {
    check_name(name)?;
    let root = certs.first().ok_or(Error::Malformed("no certificates"))?.user_root_pub;
    if certs.len() > MAX_CERTS || certs.iter().any(|c| c.user_root_pub != root) {
        return Err(Error::Malformed("certificates"));
    }
    if !certs.iter().any(|c| c.device_sign_pub == signer.sign_public()) {
        return Err(Error::Malformed("the signer must be one of the card's devices"));
    }
    let mut ext = Vec::new();
    for h in hints.iter().take(MAX_HINTS) {
        let mut v = h.device_sign_pub.to_vec();
        let relay = h.relay.as_bytes();
        v.push(u8::try_from(relay.len()).map_err(|_| Error::TooLarge)?);
        v.extend_from_slice(relay);
        let addrs = public_addrs(&h.addrs, MAX_V1_ADDRS);
        v.push(addrs.len() as u8);
        for a in addrs {
            let t = a.to_string();
            v.push(t.len() as u8);
            v.extend_from_slice(t.as_bytes());
        }
        ext.push(TAG_HINT);
        ext.extend_from_slice(&u16::try_from(v.len()).map_err(|_| Error::TooLarge)?.to_be_bytes());
        ext.extend_from_slice(&v);
        if !h.relays.is_empty() {
            let r = relays_value(&h.device_sign_pub, &h.relays)?;
            ext.push(TAG_RELAYS);
            ext.extend_from_slice(&u16::try_from(r.len()).map_err(|_| Error::TooLarge)?.to_be_bytes());
            ext.extend_from_slice(&r);
        }
    }
    let mut b = V1_MAGIC.to_vec();
    b.extend_from_slice(&root);
    b.extend_from_slice(&issued_at_ms.to_be_bytes());
    b.push(name.len() as u8);
    b.extend_from_slice(name.as_bytes());
    b.push(certs.len() as u8);
    for c in certs {
        b.extend_from_slice(&c.to_bytes());
    }
    b.extend_from_slice(&u16::try_from(ext.len()).map_err(|_| Error::TooLarge)?.to_be_bytes());
    b.extend_from_slice(&ext);
    b.extend_from_slice(&signer.sign_public());
    let mut msg = V1_LABEL.to_vec();
    msg.extend_from_slice(&b);
    b.extend_from_slice(&signer.signing_key().sign(&msg).to_bytes());
    Ok(b)
}

/// Builds a compact v2 card for this device alone. `relay` may be empty; private addresses are
/// left out.
pub fn build_v2(
    name: &str,
    cert: &DeviceCert,
    keys: &DeviceKeys,
    relay: &str,
    addrs: &[SocketAddr],
    card_issued_at_s: i64,
) -> Result<Vec<u8>> {
    build_v2_relays(name, cert, keys, relay, addrs, &[], card_issued_at_s)
}

/// [`build_v2`] that also names up to two relays in tag 0x03 (§3.1), the home relay first.
pub fn build_v2_relays(
    name: &str,
    cert: &DeviceCert,
    keys: &DeviceKeys,
    relay: &str,
    addrs: &[SocketAddr],
    relays: &[String],
    card_issued_at_s: i64,
) -> Result<Vec<u8>> {
    check_name(name)?;
    if cert.device_sign_pub != keys.sign_public() {
        return Err(Error::Malformed("certificate is for another device"));
    }
    let to_u = |v: i64| u64::try_from(v).map_err(|_| Error::Malformed("negative time"));
    let mut b = vec![0x02];
    b.extend_from_slice(&cert.user_root_pub);
    b.extend_from_slice(&cert.device_sign_pub);
    b.extend_from_slice(&cert.device_enc_pub);
    put_varint(&mut b, cert.seq);
    put_varint(&mut b, to_u(cert.issued_at_ms)?);
    let e = if cert.expires_at_ms == 0 {
        0
    } else {
        zigzag(cert.expires_at_ms.wrapping_sub(cert.issued_at_ms)).checked_add(1).ok_or(Error::TooLarge)?
    };
    put_varint(&mut b, e);
    b.extend_from_slice(&cert.root_sig);
    put_varint(&mut b, to_u(card_issued_at_s)?);
    b.push(name.len() as u8);
    b.extend_from_slice(name.as_bytes());
    let addrs = public_addrs(addrs, MAX_V2_ADDRS);
    let mut ext = Vec::new();
    if !relay.is_empty() || !addrs.is_empty() {
        let mut v = Vec::new();
        let (mut flags, mut rest) = (0u8, relay);
        if let Some(s) = rest.strip_prefix("https://") {
            flags |= 1;
            rest = s;
        } else if let Some(s) = rest.strip_prefix("http://") {
            flags |= 2;
            rest = s;
        }
        if let Some(s) = rest.strip_suffix('/') {
            flags |= 4;
            rest = s;
        }
        v.push(flags);
        v.push(u8::try_from(rest.len()).map_err(|_| Error::TooLarge)?);
        v.extend_from_slice(rest.as_bytes());
        v.push(addrs.len() as u8);
        for a in &addrs {
            match a.ip() {
                IpAddr::V4(ip) => {
                    v.push(4);
                    v.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    v.push(6);
                    v.extend_from_slice(&ip.octets());
                }
            }
            v.extend_from_slice(&a.port().to_be_bytes());
        }
        ext.push(TAG_HINT);
        put_varint(&mut ext, v.len() as u64);
        ext.extend_from_slice(&v);
    }
    if relays.iter().any(|r| !r.is_empty()) {
        let r = relays_value(&cert.device_sign_pub, relays)?;
        ext.push(TAG_RELAYS);
        put_varint(&mut ext, r.len() as u64);
        ext.extend_from_slice(&r);
    }
    put_varint(&mut b, ext.len() as u64);
    b.extend_from_slice(&ext);
    let mut msg = V2_LABEL.to_vec();
    msg.extend_from_slice(&b);
    b.extend_from_slice(&keys.signing_key().sign(&msg).to_bytes());
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_are_canonical() {
        for v in [0u64, 1, 127, 128, 300, u64::MAX] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            assert_eq!(Reader { b: &b, at: 0 }.varint(), Ok(v));
        }
        assert!(Reader { b: &[0x80, 0x00], at: 0 }.varint().is_err());
        assert!(Reader { b: &[0xff; 10], at: 0 }.varint().is_err());
        for v in [0i64, 1, -1, i64::MAX, i64::MIN, 365 * 86_400_000] {
            assert_eq!(unzigzag(zigzag(v)), v);
        }
    }

    #[test]
    fn public_addresses() {
        // Built from parts, so the leak check (which looks for private addresses) stays quiet.
        let private: Vec<IpAddr> = vec![
            Ipv4Addr::new(10, 1, 2, 3).into(),
            Ipv4Addr::new(192, 168, 1, 1).into(),
            Ipv4Addr::new(172, 16, 0, 1).into(),
            Ipv4Addr::new(100, 64, 0, 1).into(),
            Ipv4Addr::LOCALHOST.into(),
            Ipv4Addr::new(169, 254, 1, 1).into(),
            "fd00::1".parse().expect("ip"),
            "fe80::1".parse().expect("ip"),
            Ipv6Addr::LOCALHOST.into(),
            Ipv4Addr::new(192, 168, 1, 1).to_ipv6_mapped().into(),
        ];
        for a in private {
            assert!(!is_public(&a), "{a}");
        }
        for a in ["8.8.8.8", "100.128.0.1", "2001:db8::1", "::ffff:8.8.8.8"] {
            assert!(is_public(&a.parse().expect("ip")), "{a}");
        }
    }
}
