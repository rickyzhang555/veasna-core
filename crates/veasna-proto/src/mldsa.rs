//! Post-quantum signatures with ML-DSA-65 (FIPS 204), next to Ed25519. PROTOCOL §2.4.1.
//!
//! The root's ML-DSA key attests device certificates (`pq_cert` v1 and v2), a device without the
//! root seed proves it holds its ML-DSA key (`pq_device_claim`), envelopes carry a second
//! signature (`sender_pq_sig`) over the same bytes as Ed25519, and relay lists may carry an
//! operator ML-DSA key and signature.

use crate::identity::{DeviceCert, DeviceKeys, PublicKey, RootKey};
use crate::util::verify_strict;
use crate::{Error, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hkdf::Hkdf;
use ml_dsa::signature::Keypair as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use sha2::Sha256;
use zeroize::Zeroizing;

/// An ML-DSA-65 public key.
pub const PUB_LEN: usize = 1952;
/// An ML-DSA-65 signature.
pub const SIG_LEN: usize = 3309;

const CERT_LEN: usize = 200;
const MAGIC_V1: &[u8; 16] = b"imcloud-pqcert-1";
const MAGIC_V2: &[u8; 16] = b"imcloud-pqcert-2";
const MAGIC_CLAIM: &[u8; 16] = b"imcloud-pqdev-1\0";
/// A version 1 attestation.
pub const V1_LEN: usize = 16 + CERT_LEN + PUB_LEN + 8 + 64 + SIG_LEN;
/// A version 2 attestation (it also names the device's own ML-DSA key).
pub const V2_LEN: usize = V1_LEN + PUB_LEN;
/// A device's claim to its ML-DSA key.
pub const CLAIM_LEN: usize = 16 + 32 + PUB_LEN + SIG_LEN;

const CTX_CERT: &[u8] = b"imcloud-pqcert-v1";
const CTX_CLAIM: &[u8] = b"imcloud-pqdev-v1";
const CTX_ENV: &[u8] = b"imcloud-env-sig-pq-v1";
const CTX_OPERATOR: &[u8] = b"imcloud-operator-pq-v1";
const BIND_LABEL: &[u8] = b"imcloud-pqroot-v1\0";
const RELAY_LIST_LABEL: &[u8] = b"imcloud-relay-list-v1\0";

/// An ML-DSA-65 key pair made from a 32-byte seed (FIPS 204 `KeyGen_internal`).
pub struct MlDsaKey {
    sk: SigningKey<MlDsa65>,
    public: Vec<u8>,
}

impl MlDsaKey {
    fn from_xi(xi: &[u8; 32]) -> Self {
        let sk = SigningKey::<MlDsa65>::from_seed(&(*xi).into());
        let public = sk.verifying_key().encode().to_vec();
        Self { sk, public }
    }

    fn derive(salt: &[u8], ikm: &[u8; 32], info: &[u8; 32]) -> Self {
        let mut xi = Zeroizing::new([0u8; 32]);
        let _ = Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, xi.as_mut());
        Self::from_xi(&xi)
    }

    /// The account's root ML-DSA key, from the root seed.
    pub fn root(root: &RootKey) -> Self {
        Self::derive(b"imcloud-mldsa-root-v1", &root.seed(), &root.public())
    }

    /// A device's ML-DSA key, from its signing seed.
    pub fn device(dev: &DeviceKeys) -> Self {
        Self::derive(b"imcloud-mldsa-device-v1", &dev.sign_seed(), &dev.sign_public())
    }

    /// A relay list operator's ML-DSA key, from its Ed25519 seed.
    pub fn operator(seed: &[u8; 32], ed25519_pub: &PublicKey) -> Self {
        Self::derive(b"imcloud-mldsa-operator-v1", seed, ed25519_pub)
    }

    /// The 1 952-byte public key.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// A deterministic signature with the context string `ctx`.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .sk
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(|_| Error::Malformed("ML-DSA context"))?;
        Ok(sig.encode().to_vec())
    }
}

/// Checks an ML-DSA-65 signature.
pub fn verify(public: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
    let pk = EncodedVerifyingKey::<MlDsa65>::try_from(public).map_err(|_| Error::Malformed("ML-DSA key"))?;
    let sig = EncodedSignature::<MlDsa65>::try_from(sig).map_err(|_| Error::Malformed("ML-DSA signature"))?;
    let sig = Signature::<MlDsa65>::decode(&sig).ok_or(Error::BadSignature)?;
    if VerifyingKey::<MlDsa65>::decode(&pk).verify_with_context(msg, ctx, &sig) {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

/// A root's attestation of one device certificate (`pq_cert`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqCert {
    pub cert: DeviceCert,
    pub root_mldsa_pub: Vec<u8>,
    /// Version 2 only: the key that signs this device's envelopes.
    pub device_mldsa_pub: Option<Vec<u8>>,
    pub issued_at_ms: i64,
    /// The whole record, as sent.
    pub raw: Vec<u8>,
}

fn bind_input(root_pub: &PublicKey, root_mldsa_pub: &[u8]) -> Vec<u8> {
    [BIND_LABEL, &root_pub[..], root_mldsa_pub].concat()
}

impl PqCert {
    /// Attests `cert` with the root's keys: version 2 when the device's ML-DSA key is known,
    /// version 1 otherwise.
    pub fn make(
        root: &RootKey,
        cert: &DeviceCert,
        device_mldsa_pub: Option<&[u8]>,
        now_ms: i64,
    ) -> Result<Self> {
        if cert.user_root_pub != root.public() {
            return Err(Error::Malformed("certificate of another account"));
        }
        if device_mldsa_pub.is_some_and(|k| k.len() != PUB_LEN) {
            return Err(Error::Malformed("ML-DSA key"));
        }
        let key = MlDsaKey::root(root);
        let bind = root.sign(&bind_input(&cert.user_root_pub, key.public()));
        let mut raw = Vec::with_capacity(V2_LEN);
        raw.extend_from_slice(if device_mldsa_pub.is_some() { MAGIC_V2 } else { MAGIC_V1 });
        raw.extend_from_slice(&cert.to_bytes());
        raw.extend_from_slice(key.public());
        if let Some(k) = device_mldsa_pub {
            raw.extend_from_slice(k);
        }
        raw.extend_from_slice(&now_ms.to_be_bytes());
        raw.extend_from_slice(&bind);
        let sig = key.sign(&raw, CTX_CERT)?;
        raw.extend_from_slice(&sig);
        Self::verify(&raw, now_ms)
    }

    /// Parses and checks a record: the certificate (signed by its root, valid at `now_ms`), the
    /// Ed25519 bind of the ML-DSA root key, and the ML-DSA signature.
    pub fn verify(raw: &[u8], now_ms: i64) -> Result<Self> {
        let v2 = match (raw.len(), raw.get(..16)) {
            (V1_LEN, Some(m)) if m == MAGIC_V1 => false,
            (V2_LEN, Some(m)) if m == MAGIC_V2 => true,
            _ => return Err(Error::Malformed("pq_cert")),
        };
        let (cert, rest) = raw[16..].split_at(CERT_LEN);
        let (root_mldsa_pub, rest) = rest.split_at(PUB_LEN);
        let (device_mldsa_pub, rest) = if v2 {
            let (k, rest) = rest.split_at(PUB_LEN);
            (Some(k.to_vec()), rest)
        } else {
            (None, rest)
        };
        let (issued, rest) = rest.split_at(8);
        let (bind, sig) = rest.split_at(64);
        let signed_len = raw.len() - SIG_LEN;
        let cert = DeviceCert::verify(cert, now_ms, &[])?;
        let root_mldsa_pub = root_mldsa_pub.to_vec();
        let issued_at_ms = i64::from_be_bytes(issued.try_into().map_err(|_| Error::Malformed("pq_cert"))?);
        let bind: [u8; 64] = bind.try_into().map_err(|_| Error::Malformed("pq_cert"))?;
        verify_strict(&cert.user_root_pub, &bind_input(&cert.user_root_pub, &root_mldsa_pub), &bind)?;
        verify(&root_mldsa_pub, &raw[..signed_len], CTX_CERT, sig)?;
        Ok(Self { cert, root_mldsa_pub, device_mldsa_pub, issued_at_ms, raw: raw.to_vec() })
    }
}

/// A device's claim to its own ML-DSA key (`pq_device_claim`). It proves possession only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceClaim {
    pub device_sign_pub: PublicKey,
    pub device_mldsa_pub: Vec<u8>,
    pub raw: Vec<u8>,
}

impl DeviceClaim {
    pub fn make(dev: &DeviceKeys) -> Result<Self> {
        let key = MlDsaKey::device(dev);
        let mut raw = Vec::with_capacity(CLAIM_LEN);
        raw.extend_from_slice(MAGIC_CLAIM);
        raw.extend_from_slice(&dev.sign_public());
        raw.extend_from_slice(key.public());
        let sig = key.sign(&raw, CTX_CLAIM)?;
        raw.extend_from_slice(&sig);
        Self::verify(&raw)
    }

    pub fn verify(raw: &[u8]) -> Result<Self> {
        if raw.len() != CLAIM_LEN || &raw[..16] != MAGIC_CLAIM {
            return Err(Error::Malformed("pq_device_claim"));
        }
        let device_sign_pub: PublicKey =
            raw[16..48].try_into().map_err(|_| Error::Malformed("pq_device_claim"))?;
        let device_mldsa_pub = raw[48..48 + PUB_LEN].to_vec();
        let signed = 48 + PUB_LEN;
        verify(&device_mldsa_pub, &raw[..signed], CTX_CLAIM, &raw[signed..])?;
        Ok(Self { device_sign_pub, device_mldsa_pub, raw: raw.to_vec() })
    }
}

/// `sender_pq_sig`: base64 of the device's ML-DSA signature over the envelope's signature input.
pub fn sign_envelope(key: &MlDsaKey, sig_input: &[u8]) -> Result<String> {
    Ok(B64.encode(key.sign(sig_input, CTX_ENV)?))
}

/// Checks a `sender_pq_sig` against a device's pinned ML-DSA key.
pub fn verify_envelope(device_mldsa_pub: &[u8], sig_input: &[u8], b64: &str) -> Result<()> {
    let sig = B64.decode(b64).map_err(|_| Error::Malformed("sender_pq_sig"))?;
    verify(device_mldsa_pub, sig_input, CTX_ENV, &sig)
}

/// The operator's ML-DSA signature on a relay list (`pq_sig`, base64), over the same bytes as
/// its Ed25519 `sig`.
pub fn sign_relay_list(key: &MlDsaKey, list: &str) -> Result<String> {
    Ok(B64.encode(key.sign(&[RELAY_LIST_LABEL, list.as_bytes()].concat(), CTX_OPERATOR)?))
}

/// Checks a relay list's `pq_key` (hex) and `pq_sig` (base64).
pub fn verify_relay_list(pq_key_hex: &str, pq_sig_b64: &str, list: &str) -> Result<Vec<u8>> {
    let key = hex::decode(pq_key_hex).map_err(|_| Error::Malformed("pq_key"))?;
    let sig = B64.decode(pq_sig_b64).map_err(|_| Error::Malformed("pq_sig"))?;
    verify(&key, &[RELAY_LIST_LABEL, list.as_bytes()].concat(), CTX_OPERATOR, &sig)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_767_225_600_000;

    #[test]
    fn records_round_trip_and_refuse_changes() {
        let root = RootKey::from_seed(&[1; 32]);
        let dev = DeviceKeys::from_secrets(&[2; 32], &[3; 32]);
        let cert = DeviceCert::issue(&root, dev.sign_public(), dev.enc_public(), 1, T0, 0);
        let claim = DeviceClaim::make(&dev).expect("claim");
        assert_eq!(claim.raw.len(), CLAIM_LEN);
        let v1 = PqCert::make(&root, &cert, None, T0).expect("v1");
        let v2 = PqCert::make(&root, &cert, Some(&claim.device_mldsa_pub), T0).expect("v2");
        assert_eq!((v1.raw.len(), v2.raw.len()), (V1_LEN, V2_LEN));
        assert_eq!(v2.device_mldsa_pub.as_deref(), Some(MlDsaKey::device(&dev).public()));
        for raw in [&v1.raw, &v2.raw, &claim.raw] {
            let mut bad = raw.clone();
            let i = bad.len() - 100;
            bad[i] ^= 1;
            assert!(PqCert::verify(&bad, T0).is_err() && DeviceClaim::verify(&bad).is_err());
        }
        let key = MlDsaKey::device(&dev);
        let s = sign_envelope(&key, b"input").expect("sign");
        verify_envelope(key.public(), b"input", &s).expect("verifies");
        assert!(verify_envelope(key.public(), b"other", &s).is_err());
        assert!(verify_envelope(MlDsaKey::root(&root).public(), b"input", &s).is_err());
    }
}
