//! Reputation records the apps read and write (PROTOCOL §2.7): the score stamp, level names,
//! endorsements, `@@username` requests and name certificates. The ledger is the relays' side.

use crate::identity::{PublicKey, RootKey};
use crate::util::{arr, u32_at, u64_at, verify_strict};
use crate::{Error, Result};

pub const SCORE_MAGIC: &[u8] = b"veasna-score-v1";

/// A verified score stamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreStamp {
    pub subject: PublicKey,
    pub score: u32,
    pub level: u8,
    pub badges: u32,
    pub witnesses: u32,
    /// The `@@username` without the `@@`; empty when the person has none yet.
    pub name: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub relay: PublicKey,
    pub raw: Vec<u8>,
}

/// The level of a score (§2.7.1).
pub fn level_of(score: u32) -> u8 {
    match score {
        0..=99 => 0,
        100..=299 => 1,
        300..=499 => 2,
        500..=999 => 3,
        _ => 4,
    }
}

/// A level's name in plain words.
pub fn level_name(level: u8) -> &'static str {
    match level {
        0 => "New",
        1 => "Trusted",
        2 => "Established",
        3 => "Respected",
        _ => "Honoured",
    }
}

impl ScoreStamp {
    /// Checks the magic, exact length, that the level fits the score, that a relay in `relays`
    /// signed it (the endpoint keys of the current signed relay list) and the strict signature.
    /// With `now_ms`, an expired stamp is refused too.
    pub fn verify(b: &[u8], relays: &[PublicKey], now_ms: Option<u64>) -> Result<Self> {
        let m = SCORE_MAGIC.len();
        // magic, subject, score, level, badges, witnesses, name len: the fixed head.
        let head = m + 32 + 4 + 1 + 4 + 4;
        if b.len() < head + 1 || &b[..m] != SCORE_MAGIC {
            return Err(if b.len() < head + 1 { Error::WrongLength } else { Error::WrongMagic });
        }
        let name_len = b[head] as usize;
        let name_at = head + 1;
        let after = name_at + name_len;
        if b.len() != after + 8 + 8 + 32 + 64 {
            return Err(Error::WrongLength);
        }
        let name = std::str::from_utf8(&b[name_at..after]).map_err(|_| Error::Malformed("name"))?.to_string();
        let relay: PublicKey = arr(b, after + 16);
        if !relays.contains(&relay) {
            return Err(Error::UntrustedSigner);
        }
        let sig_at = after + 48;
        verify_strict(&relay, &b[..sig_at], &arr(b, sig_at))?;
        let score = u32_at(b, m + 32);
        let level = b[m + 36];
        if level != level_of(score) {
            return Err(Error::Malformed("level"));
        }
        let expires_at_ms = u64_at(b, after + 8);
        if now_ms.is_some_and(|now| expires_at_ms < now) {
            return Err(Error::Expired);
        }
        Ok(Self {
            subject: arr(b, m),
            score,
            level,
            badges: u32_at(b, m + 37),
            witnesses: u32_at(b, m + 41),
            name,
            issued_at_ms: u64_at(b, after),
            expires_at_ms,
            relay,
            raw: b.to_vec(),
        })
    }
}

pub const ENDORSE_MAGIC: &[u8] = b"veasna-endorse-v1";
pub const NAME_REQ_MAGIC: &[u8] = b"veasna-name-req-v1";
pub const NAME_MAGIC: &[u8] = b"veasna-name-v1";
/// The relays' proof-of-work domain (veasna-relay `rep_pow`).
pub const POW_DOMAIN: &[u8] = b"veasna-rep-pow-v1";

fn text(s: &str) -> Result<Vec<u8>> {
    let len = u8::try_from(s.len()).map_err(|_| Error::Malformed("text too long"))?;
    let mut v = vec![len];
    v.extend_from_slice(s.as_bytes());
    Ok(v)
}

/// A checked endorsement (§2.7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endorsement {
    pub endorser: PublicKey,
    pub subject: PublicKey,
    pub issued_at_ms: u64,
    pub reason: String,
    pub raw: Vec<u8>,
}

impl Endorsement {
    /// Signs an endorsement of `subject` by this account's root. `reason`: ≤ 80 characters,
    /// ≤ 240 bytes, no control characters (may be empty).
    pub fn sign(root: &RootKey, subject: &PublicKey, issued_at_ms: u64, reason: &str) -> Result<Self> {
        if &root.public() == subject {
            return Err(Error::Malformed("you can't endorse yourself"));
        }
        let reason = reason.trim();
        if reason.chars().count() > 80 || reason.len() > 240 || reason.chars().any(char::is_control) {
            return Err(Error::Malformed("reason"));
        }
        let mut b = ENDORSE_MAGIC.to_vec();
        b.extend_from_slice(&root.public());
        b.extend_from_slice(subject);
        b.extend_from_slice(&issued_at_ms.to_be_bytes());
        b.extend_from_slice(&text(reason)?);
        let sig = root.sign(&b);
        b.extend_from_slice(&sig);
        Self::verify(&b)
    }

    /// Checks the magic, the exact length, the text rules and the endorser's strict signature.
    pub fn verify(b: &[u8]) -> Result<Self> {
        let m = ENDORSE_MAGIC.len();
        let head = m + 32 + 32 + 8;
        if b.len() < head + 1 + 64 || &b[..m] != ENDORSE_MAGIC {
            return Err(if b.len() < head + 1 + 64 { Error::WrongLength } else { Error::WrongMagic });
        }
        let len = b[head] as usize;
        let end = head + 1 + len;
        if b.len() != end + 64 {
            return Err(Error::WrongLength);
        }
        let reason = std::str::from_utf8(&b[head + 1..end]).map_err(|_| Error::Malformed("reason"))?;
        if reason.chars().count() > 80 || reason.chars().any(char::is_control) {
            return Err(Error::Malformed("reason"));
        }
        let endorser: PublicKey = arr(b, m);
        let subject: PublicKey = arr(b, m + 32);
        if endorser == subject {
            return Err(Error::Malformed("self endorsement"));
        }
        verify_strict(&endorser, &b[..end], &arr(b, end))?;
        Ok(Self {
            endorser,
            subject,
            issued_at_ms: u64_at(b, m + 64),
            reason: reason.to_string(),
            raw: b.to_vec(),
        })
    }
}

/// Why a name can't be asked for, in plain words; `None` when it may be (§2.7.3, kinds 1 and 3).
/// `level` is the holder's level now.
pub fn name_problem(name: &str, level: u8) -> Option<&'static str> {
    let n = name.trim().trim_start_matches("@@");
    if level < 1 {
        return Some("You can pick your own @@name once you reach Trusted.");
    }
    if !n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return Some("Use only small letters a–z, digits and _.");
    }
    if !n.starts_with(|c: char| c.is_ascii_lowercase()) {
        return Some("Start with a letter.");
    }
    if n.ends_with('_') || n.contains("__") {
        return Some("Don't end with _ or put two _ together.");
    }
    if n.len() > 32 {
        return Some("Use 32 characters at most.");
    }
    if n.ends_with("bot") {
        return Some("Names can't end in \"bot\".");
    }
    if level == 1 && (n.len() < 5 || !n.chars().any(|c| c.is_ascii_digit())) {
        return Some("At Trusted, use at least 5 characters, including a digit.");
    }
    if n.len() < 4 {
        return Some("Use at least 4 characters.");
    }
    None
}

/// Look-alike folding (§2.7.3): two names with the same fold can't both be held.
pub fn fold(name: &str) -> String {
    name.to_ascii_lowercase()
        .replace('_', "")
        .replace("rn", "m")
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' => 'l',
            '5' => 's',
            c => c,
        })
        .collect()
}

/// The holder's signature on a name request (§2.7.2); only it travels, in `rep_name`.
pub fn name_request_sig(root: &RootKey, name: &str, seq: u16, kind: u8) -> Result<[u8; 64]> {
    let mut b = NAME_REQ_MAGIC.to_vec();
    b.extend_from_slice(&root.public());
    b.extend_from_slice(&text(name)?);
    b.extend_from_slice(&seq.to_be_bytes());
    b.push(kind);
    Ok(root.sign(&b))
}

/// A checked name certificate (§2.7.2). The registrar's key is returned for the caller to check
/// against the relay list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameCert {
    pub holder: PublicKey,
    pub name: String,
    pub seq: u16,
    /// 0 auto, 1 chosen, 2 owner, 3 re-pick.
    pub kind: u8,
    pub level: u8,
    pub issued_at_ms: u64,
    pub registrar: PublicKey,
    pub raw: Vec<u8>,
}

impl NameCert {
    /// Checks the layout and the registrar's strict signature, and for kinds 1 and 3 the
    /// holder's request signature.
    pub fn verify(b: &[u8]) -> Result<Self> {
        let m = NAME_MAGIC.len();
        if b.len() < m + 33 || &b[..m] != NAME_MAGIC {
            return Err(if b.len() < m + 33 { Error::WrongLength } else { Error::WrongMagic });
        }
        let holder: PublicKey = arr(b, m);
        let len = b[m + 32] as usize;
        let after = m + 33 + len;
        if b.len() != after + 2 + 1 + 1 + 8 + 64 + 32 + 64 {
            return Err(Error::WrongLength);
        }
        let name = std::str::from_utf8(&b[m + 33..after]).map_err(|_| Error::Malformed("name"))?.to_string();
        let seq = u16::from_be_bytes([b[after], b[after + 1]]);
        let kind = b[after + 2];
        let level = b[after + 3];
        let issued_at_ms = u64_at(b, after + 4);
        let req: [u8; 64] = arr(b, after + 12);
        let registrar: PublicKey = arr(b, after + 76);
        let sig_at = after + 108;
        verify_strict(&registrar, &b[..sig_at], &arr(b, sig_at))?;
        if kind == 1 || kind == 3 {
            let mut r = NAME_REQ_MAGIC.to_vec();
            r.extend_from_slice(&holder);
            r.extend_from_slice(&b[m + 32..after]);
            r.extend_from_slice(&seq.to_be_bytes());
            r.push(kind);
            verify_strict(&holder, &r, &req)?;
        }
        Ok(Self { holder, name, seq, kind, level, issued_at_ms, registrar, raw: b.to_vec() })
    }
}

pub const WITNESS_MAGIC: &[u8] = b"veasna-name-witness-v1";
pub const DIRPROFILE_MAGIC: &[u8] = b"veasna-dirprofile-v1";
/// Largest public directory thumbnail (§2.7.5).
pub const MAX_THUMB: usize = 16 * 1024;

/// A checked name witness (§2.7.2): someone vouching that a name certificate is real.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameWitness {
    /// SHA-256 of the whole name certificate.
    pub cert_sha: [u8; 32],
    /// A relay, an issuer key or a Verified member's root.
    pub witness: PublicKey,
    pub witnessed_at_ms: u64,
    pub raw: Vec<u8>,
}

impl NameWitness {
    const LEN: usize = 22 + 32 + 32 + 8 + 64;

    /// This account's root witnesses a contact's name certificate (only the owner's keys and
    /// Verified members do this; §2.7.3).
    pub fn sign(root: &RootKey, cert_raw: &[u8], witnessed_at_ms: u64) -> Self {
        use sha2::{Digest, Sha256};
        let cert_sha: [u8; 32] = Sha256::digest(cert_raw).into();
        let mut b = WITNESS_MAGIC.to_vec();
        b.extend_from_slice(&cert_sha);
        b.extend_from_slice(&root.public());
        b.extend_from_slice(&witnessed_at_ms.to_be_bytes());
        let sig = root.sign(&b);
        b.extend_from_slice(&sig);
        Self { cert_sha, witness: root.public(), witnessed_at_ms, raw: b }
    }

    pub fn verify(b: &[u8]) -> Result<Self> {
        let m = WITNESS_MAGIC.len();
        if b.len() != Self::LEN {
            return Err(Error::WrongLength);
        }
        if &b[..m] != WITNESS_MAGIC {
            return Err(Error::WrongMagic);
        }
        let cert_sha: [u8; 32] = arr(b, m);
        let witness: PublicKey = arr(b, m + 32);
        let witnessed_at_ms = u64_at(b, m + 64);
        verify_strict(&witness, &b[..m + 72], &arr(b, m + 72))?;
        Ok(Self { cert_sha, witness, witnessed_at_ms, raw: b.to_vec() })
    }

    /// True when this witnesses exactly `cert_raw`.
    pub fn is_for(&self, cert_raw: &[u8]) -> bool {
        use sha2::{Digest, Sha256};
        self.cert_sha == <[u8; 32]>::from(Sha256::digest(cert_raw))
    }
}

/// A checked directory profile (§2.7.2): how the holder appears in the member directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirProfile {
    pub holder: PublicKey,
    /// Bit 0: find me by display name.
    pub flags: u8,
    pub display: String,
    /// SHA-256 of the public thumbnail; all zero when there is none.
    pub thumb_sha: [u8; 32],
    pub issued_at_ms: u64,
    pub raw: Vec<u8>,
}

impl DirProfile {
    pub fn sign(
        root: &RootKey,
        flags: u8,
        display: &str,
        thumb_sha: [u8; 32],
        issued_at_ms: u64,
    ) -> Result<Self> {
        if display.len() > 64 {
            return Err(Error::Malformed("display name over 64 bytes"));
        }
        let mut b = DIRPROFILE_MAGIC.to_vec();
        b.extend_from_slice(&root.public());
        b.push(flags);
        b.extend_from_slice(&text(display)?);
        b.extend_from_slice(&thumb_sha);
        b.extend_from_slice(&issued_at_ms.to_be_bytes());
        let sig = root.sign(&b);
        b.extend_from_slice(&sig);
        Self::verify(&b)
    }

    pub fn verify(b: &[u8]) -> Result<Self> {
        let m = DIRPROFILE_MAGIC.len();
        if b.len() < m + 34 {
            return Err(Error::WrongLength);
        }
        if &b[..m] != DIRPROFILE_MAGIC {
            return Err(Error::WrongMagic);
        }
        let holder: PublicKey = arr(b, m);
        let flags = b[m + 32];
        let len = b[m + 33] as usize;
        let after = m + 34 + len;
        if len > 64 || b.len() != after + 32 + 8 + 64 {
            return Err(Error::WrongLength);
        }
        let display =
            std::str::from_utf8(&b[m + 34..after]).map_err(|_| Error::Malformed("display name"))?.to_string();
        let thumb_sha: [u8; 32] = arr(b, after);
        let issued_at_ms = u64_at(b, after + 32);
        verify_strict(&holder, &b[..after + 40], &arr(b, after + 40))?;
        Ok(Self { holder, flags, display, thumb_sha, issued_at_ms, raw: b.to_vec() })
    }
}

/// The `.veasna-cert` file (§2.7.3): a name certificate and its witnesses, armored like §2.6.
pub fn armor_name_cert(cert_raw: &[u8], witnesses: &[Vec<u8>]) -> String {
    use base64::Engine as _;
    let block = |label: &str, raw: &[u8]| {
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        let mut s = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            s.push_str(&String::from_utf8_lossy(chunk));
            s.push('\n');
        }
        s.push_str(&format!("-----END {label}-----\n"));
        s
    };
    let mut out = block("VEASNA NAME CERTIFICATE", cert_raw);
    for w in witnesses {
        out.push_str(&block("VEASNA NAME WITNESS", w));
    }
    out
}

/// A nonce for `rep_pow`: `SHA-256(POW_DOMAIN ‖ challenge ‖ nonce)` starts with `bits` zero bits.
pub fn pow_nonce(challenge: &[u8; 32], bits: u32) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut n: u64 = 0;
    loop {
        let nonce = n.to_be_bytes();
        let h = Sha256::new().chain_update(POW_DOMAIN).chain_update(challenge).chain_update(nonce).finalize();
        let zeros = h.iter().position(|b| *b != 0).map_or(256, |i| i as u32 * 8 + h[i].leading_zeros());
        if zeros >= bits {
            return nonce.to_vec();
        }
        n = n.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_rules() {
        assert_eq!(name_problem("sok77", 1), None);
        assert!(name_problem("sokha", 1).is_some(), "Trusted needs a digit");
        assert_eq!(name_problem("sokh", 2), None);
        assert!(name_problem("sok", 2).is_some());
        assert!(name_problem("7sok", 2).is_some());
        assert!(name_problem("sok__a", 2).is_some());
        assert!(name_problem("helpbot", 3).is_some());
        assert!(name_problem("sok77", 0).is_some());
        assert_eq!(fold("s0k_77"), "sok77");
        assert_eq!(fold("Barn1"), "baml");
    }

    #[test]
    fn endorsement_round_trip_and_pow() {
        let a = RootKey::generate();
        let b = RootKey::generate();
        let e = Endorsement::sign(&a, &b.public(), 5, "met in person").expect("sign");
        assert_eq!(Endorsement::verify(&e.raw).expect("verify"), e);
        assert!(Endorsement::sign(&a, &a.public(), 5, "").is_err());
        assert!(Endorsement::sign(&a, &b.public(), 5, "line\nbreak").is_err());
        let mut bad = e.raw.clone();
        bad[20] ^= 1;
        assert!(Endorsement::verify(&bad).is_err());
        let ch = [3u8; 32];
        let n = pow_nonce(&ch, 12);
        use sha2::{Digest, Sha256};
        let h = Sha256::new().chain_update(POW_DOMAIN).chain_update(ch).chain_update(&n).finalize();
        assert_eq!(h[0], 0);
        assert_eq!(h[1] >> 4, 0);
    }

    #[test]
    fn levels_follow_the_score() {
        assert_eq!((level_of(99), level_of(100), level_of(299), level_of(300)), (0, 1, 1, 2));
        assert_eq!((level_of(999), level_of(1000)), (3, 4));
        assert_eq!(level_name(4), "Honoured");
    }
}
