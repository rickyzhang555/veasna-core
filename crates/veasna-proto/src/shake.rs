//! Ephemeral cross-network shake matching (PROTOCOL §9.9).
//!
//! Pure functions only: ownership signature binding a temporary iroh endpoint key to an ephemeral
//! X25519 `session_pub`, exact 5-character lowercase geohash validation, display sanitization,
//! initiator election, and the commit-then-reveal 4-emoji SAS derivation reusing §8's table.

use crate::link;
use crate::{Error, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// How long shake entries stay in memory on a relay (ms).
pub const SHAKE_TTL_MS: u64 = 15_000;
/// Two shakes within ±this many milliseconds match.
pub const SHAKE_WINDOW_MS: i64 = 10_000;
/// Time bucket width (ms).
pub const SHAKE_BUCKET_MS: i64 = 5_000;
/// Maximum allowed clock skew between client `at_ms` and relay server time (ms).
pub const SHAKE_MAX_SKEW_MS: i64 = 5_000;
/// Maximum peers returned in one `shake_matches` response.
pub const SHAKE_MAX_PEERS: usize = 20;
/// Maximum wait duration for a long-poll `shake_wait` (ms).
pub const SHAKE_MAX_WAIT_MS: u64 = 10_000;
/// Display field character limits.
pub const MAX_NAME: usize = 40;
pub const MAX_EMOJI: usize = 16;
/// Required length of the lowercase geohash `area` token (~5 km × 5 km).
pub const AREA_LEN: usize = 5;
/// Allowed lowercase geohash base32 alphabet (no `a`, `i`, `l`, `o`).
const GEOHASH_ALPHABET: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";
const OWNERSHIP_DOMAIN: &[u8] = b"veasna-shake-v1\0";
const COMMIT_DOMAIN: &[u8] = b"veasna-shake-commit-v1\0";
const SAS_DOMAIN: &[u8] = b"veasna-shake-sas-v1\0";

/// Role in the Noise XX handshake and SAS commitment step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Initiator (the peer with the lexicographically lower `session_pub` bytes).
    Initiator,
    /// Responder.
    Responder,
}

impl Role {
    pub const fn byte(self) -> u8 {
        match self {
            Role::Initiator => b'I',
            Role::Responder => b'R',
        }
    }
}

/// Time bucket index for a shake timestamp (PROTOCOL §9.9).
pub fn shake_bucket(at_ms: i64) -> i64 {
    at_ms.div_euclid(SHAKE_BUCKET_MS)
}

/// True when `area` is **exactly** 5 lowercase geohash characters.
pub fn valid_area(area: &str) -> bool {
    area.len() == AREA_LEN && area.bytes().all(|b| GEOHASH_ALPHABET.contains(&b))
}

/// Strips control characters and Unicode bidi formatting/override characters.
pub fn clean_display(text: &str, max_chars: usize) -> String {
    text.trim()
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                )
        })
        .take(max_chars)
        .collect()
}

/// True when this peer should dial as the Noise initiator (`session_pub` strictly lower bytes).
pub fn who_dials(my_session_pub: &[u8; 32], peer_session_pub: &[u8; 32]) -> bool {
    my_session_pub < peer_session_pub
}

/// Canonical bytes signed by the temporary iroh endpoint key to prove ownership of a shake request.
pub fn ownership_message(
    challenge: &[u8; 32],
    session_pub: &[u8; 32],
    at_ms: i64,
    area: &str,
) -> Result<Vec<u8>> {
    if !valid_area(area) {
        return Err(Error::Malformed("area must be 5 lowercase geohash chars"));
    }
    let mut out = Vec::with_capacity(OWNERSHIP_DOMAIN.len() + 32 + 32 + 8 + 1 + area.len());
    out.extend_from_slice(OWNERSHIP_DOMAIN);
    out.extend_from_slice(challenge);
    out.extend_from_slice(session_pub);
    out.extend_from_slice(&at_ms.to_be_bytes());
    out.push(area.len() as u8);
    out.extend_from_slice(area.as_bytes());
    Ok(out)
}

/// Signs the canonical shake ownership message with the temporary endpoint key.
pub fn sign_ownership(
    sk: &SigningKey,
    challenge: &[u8; 32],
    session_pub: &[u8; 32],
    at_ms: i64,
    area: &str,
) -> Result<[u8; 64]> {
    let msg = ownership_message(challenge, session_pub, at_ms, area)?;
    Ok(sk.sign(&msg).to_bytes())
}

/// Verifies a shake ownership signature against the temporary endpoint key from TLS.
pub fn verify_ownership(
    vk: &VerifyingKey,
    challenge: &[u8; 32],
    session_pub: &[u8; 32],
    at_ms: i64,
    area: &str,
    sig_bytes: &[u8; 64],
) -> bool {
    let Ok(msg) = ownership_message(challenge, session_pub, at_ms, area) else {
        return false;
    };
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify(&msg, &sig).is_ok()
}

/// Computes the SAS commitment for `role` bound to the Noise handshake hash and ordered static keys.
pub fn sas_commit(
    role: Role,
    handshake_hash: &[u8; 32],
    pk_i: &[u8; 32],
    pk_r: &[u8; 32],
    nonce: &[u8; 32],
) -> [u8; 32] {
    Sha256::new()
        .chain_update(COMMIT_DOMAIN)
        .chain_update([role.byte()])
        .chain_update(handshake_hash)
        .chain_update(pk_i)
        .chain_update(pk_r)
        .chain_update(nonce)
        .finalize()
        .into()
}

/// Verifies a revealed SAS nonce against its prior commitment in constant time.
pub fn verify_sas_commit(
    role: Role,
    handshake_hash: &[u8; 32],
    pk_i: &[u8; 32],
    pk_r: &[u8; 32],
    nonce: &[u8; 32],
    expected: &[u8; 32],
) -> bool {
    let got = sas_commit(role, handshake_hash, pk_i, pk_r, nonce);
    let mut diff = 0u8;
    for (a, b) in got.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Derives the 4-emoji SAS indices (0..64, indexing §8's [`link::EMOJI`] table) after both
/// commitments have been verified.
pub fn sas_derive(
    handshake_hash: &[u8; 32],
    pk_i: &[u8; 32],
    pk_r: &[u8; 32],
    r_i: &[u8; 32],
    r_r: &[u8; 32],
) -> [u8; 4] {
    let d = Sha256::new()
        .chain_update(SAS_DOMAIN)
        .chain_update(handshake_hash)
        .chain_update(pk_i)
        .chain_update(pk_r)
        .chain_update(r_i)
        .chain_update(r_r)
        .finalize();
    [d[0] % 64, d[1] % 64, d[2] % 64, d[3] % 64]
}

/// Renders the 4-emoji SAS check as `(emoji, words)` using §8's shared table.
pub fn sas_text(indices: [u8; 4]) -> (String, String) {
    link::sas_text(indices)
}

/// Client → relay shake request (PROTOCOL §9.9).
///
/// The temporary endpoint identity is taken from the iroh TLS handshake, so there is no `endpoint`
/// field here. `sig` is the hex-encoded Ed25519 ownership signature over [`ownership_message`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeRequest {
    pub v: u8,
    pub at_ms: i64,
    pub session_pub: String,
    pub name: String,
    pub emoji: String,
    pub area: String,
    pub sig: String,
}

impl ShakeRequest {
    /// Checks structural field bounds before sending or accepting on a relay.
    pub fn validate(&self, server_ms: i64) -> Result<()> {
        if self.v != 1 {
            return Err(Error::Malformed("unsupported shake version"));
        }
        if self.at_ms <= 0 || self.at_ms.abs_diff(server_ms) > SHAKE_MAX_SKEW_MS as u64 {
            return Err(Error::Malformed("shake timestamp out of range"));
        }
        if self.session_pub.len() != 64 || !self.session_pub.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Malformed("invalid session_pub"));
        }
        if self.sig.len() != 128 || !self.sig.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Malformed("invalid sig"));
        }
        if !valid_area(&self.area) {
            return Err(Error::Malformed("area must be 5 lowercase geohash chars"));
        }
        if self.name.chars().count() > MAX_NAME || self.emoji.chars().count() > MAX_EMOJI {
            return Err(Error::Malformed("profile field too long"));
        }
        Ok(())
    }
}

/// One matched same-area peer returned by a relay (PROTOCOL §9.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakePeer {
    pub session_pub: String,
    pub endpoint: String,
    pub name: String,
    pub emoji: String,
    pub delta_ms: i64,
}

impl ShakePeer {
    /// Treats the relay's answer as untrusted: checks both keys are valid 32-byte hex and returns
    /// a sanitized copy with control and Unicode bidi characters stripped from `name` and `emoji`.
    pub fn validate(&self) -> Result<Self> {
        let is_key = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        if !is_key(&self.session_pub) {
            return Err(Error::Malformed("invalid peer session_pub"));
        }
        if !is_key(&self.endpoint) {
            return Err(Error::Malformed("invalid peer endpoint"));
        }
        Ok(Self {
            session_pub: self.session_pub.to_ascii_lowercase(),
            endpoint: self.endpoint.to_ascii_lowercase(),
            name: clean_display(&self.name, MAX_NAME),
            emoji: clean_display(&self.emoji, MAX_EMOJI),
            delta_ms: self.delta_ms,
        })
    }
}

/// Relay → client shake response (PROTOCOL §9.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeMatches {
    pub at_ms: i64,
    pub ttl_ms: u64,
    pub peers: Vec<ShakePeer>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn area_is_strictly_five_lowercase_geohash_chars() {
        assert!(valid_area("w281z"));
        assert!(valid_area("01234"));
        assert!(!valid_area("w281"));
        assert!(!valid_area("w281zz"));
        assert!(!valid_area("W281Z"));
        // 'a', 'i', 'l', 'o' are excluded from geohash base32.
        assert!(!valid_area("w281a"));
        assert!(!valid_area("w281i"));
        assert!(!valid_area("w281l"));
        assert!(!valid_area("w281o"));
    }

    #[test]
    fn ownership_signature_and_sas_round_trip() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let challenge = [1u8; 32];
        let pk_i = [2u8; 32];
        let pk_r = [3u8; 32];
        let h = [4u8; 32];
        let r_i = [5u8; 32];
        let r_r = [6u8; 32];
        let at_ms = 1_700_000_000_000i64;

        let sig = sign_ownership(&sk, &challenge, &pk_i, at_ms, "w281z").expect("sign");
        assert!(verify_ownership(&vk, &challenge, &pk_i, at_ms, "w281z", &sig));
        assert!(!verify_ownership(&vk, &challenge, &pk_r, at_ms, "w281z", &sig));
        assert!(!verify_ownership(&vk, &challenge, &pk_i, at_ms + 1, "w281z", &sig));
        assert!(!verify_ownership(&vk, &challenge, &pk_i, at_ms, "w281x", &sig));

        assert!(who_dials(&pk_i, &pk_r));
        assert!(!who_dials(&pk_r, &pk_i));

        let c_i = sas_commit(Role::Initiator, &h, &pk_i, &pk_r, &r_i);
        let c_r = sas_commit(Role::Responder, &h, &pk_i, &pk_r, &r_r);
        assert!(verify_sas_commit(Role::Initiator, &h, &pk_i, &pk_r, &r_i, &c_i));
        assert!(!verify_sas_commit(Role::Responder, &h, &pk_i, &pk_r, &r_i, &c_i));
        assert!(verify_sas_commit(Role::Responder, &h, &pk_i, &pk_r, &r_r, &c_r));

        let sas = sas_derive(&h, &pk_i, &pk_r, &r_i, &r_r);
        let (emoji, words) = sas_text(sas);
        assert_eq!(emoji.split(' ').count(), 4);
        assert_eq!(words.split(", ").count(), 4);
        assert_eq!(clean_display("  A\u{202E}B\x07C  ", MAX_NAME), "ABC");

        let peer = ShakePeer {
            session_pub: "AA".repeat(32),
            endpoint: "BB".repeat(32),
            name: "  Al\u{202E}ice\x07  ".into(),
            emoji: "👋\u{200F}".into(),
            delta_ms: -200,
        };
        let cleaned = peer.validate().expect("valid peer");
        assert_eq!(cleaned.name, "Alice");
        assert_eq!(cleaned.emoji, "👋");
        assert_eq!(cleaned.session_pub, "aa".repeat(32));
        let mut bad = peer;
        bad.endpoint = "short".into();
        assert!(bad.validate().is_err());
    }
}
