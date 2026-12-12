//! Post-quantum key wraps: ML-KEM-768 keys derived from X25519 keys, the key record a device
//! publishes, and the hybrid KEK. PROTOCOL §2.4 and §4.3.

use crate::identity::{DeviceCert, DeviceKeys, PublicKey};
use crate::util::verify_strict;
use crate::{Error, Result, sha256};
use ed25519_dalek::Signer;
use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// An ML-KEM-768 encapsulation key.
pub const EK_LEN: usize = 1184;
/// An ML-KEM-768 ciphertext.
pub const CT_LEN: usize = 1088;
/// A key record: magic, root, device signing and encryption keys, ML-KEM key, time, signature.
pub const RECORD_LEN: usize = 16 + 32 + 32 + 32 + EK_LEN + 8 + 64;
const RECORD_MAGIC: &[u8; 16] = b"imcloud-pqkey-v1";
const SEED_SALT: &[u8] = b"imcloud-mlkem-seed-v1";
const WRAP_LABEL: &[u8] = b"imcloud-wrap-pq-v1";

/// The ML-KEM-768 key pair that belongs to an X25519 key pair (§2.4):
/// `seed64 = HKDF-SHA256(salt = "imcloud-mlkem-seed-v1", ikm = x25519_sk, info = x25519_pub)`,
/// `KeyGen_internal(d = seed64[0..32], z = seed64[32..64])`.
pub struct KemKeys {
    dk: DecapsulationKey<MlKem768Params>,
    ek: [u8; EK_LEN],
}

impl KemKeys {
    pub fn derive(x25519_sk: &[u8; 32], x25519_pub: &PublicKey) -> Self {
        let mut seed = Zeroizing::new([0u8; 64]);
        // 64 bytes is always a valid HKDF-SHA256 output length.
        let _ = Hkdf::<Sha256>::new(Some(SEED_SALT), x25519_sk).expand(x25519_pub, seed.as_mut());
        let mut d = B32::default();
        let mut z = B32::default();
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);
        let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
        d.as_mut_slice().zeroize();
        z.as_mut_slice().zeroize();
        let mut out = [0u8; EK_LEN];
        out.copy_from_slice(ek.as_bytes().as_slice());
        Self { dk, ek: out }
    }

    /// The public encapsulation key.
    pub fn ek(&self) -> &[u8; EK_LEN] {
        &self.ek
    }

    /// The shared secret in a ciphertext made for this key. ML-KEM never fails here: a wrong
    /// ciphertext gives a wrong secret, and the wrap's AEAD then refuses it.
    pub fn decaps(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let ct = Array::try_from(ct).map_err(|_| Error::Malformed("ML-KEM ciphertext"))?;
        let ss = self.dk.decapsulate(&ct).map_err(|_| Error::DecryptFailed)?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }
}

/// Parses an encapsulation key, with the FIPS 203 check that it re-encodes to the same bytes.
fn parse_ek(ek: &[u8]) -> Result<EncapsulationKey<MlKem768Params>> {
    let arr = Array::try_from(ek).map_err(|_| Error::Malformed("ML-KEM key length"))?;
    let key = EncapsulationKey::<MlKem768Params>::from_bytes(&arr);
    if key.as_bytes().as_slice() != ek {
        return Err(Error::Malformed("ML-KEM key"));
    }
    Ok(key)
}

/// Encapsulates to `ek` with the 32-byte message `m` (random in real use): `(ciphertext, secret)`.
pub fn encaps(ek: &[u8], m: &[u8; 32]) -> Result<([u8; CT_LEN], Zeroizing<[u8; 32]>)> {
    let key = parse_ek(ek)?;
    let (ct, ss) = key.encapsulate_deterministic(&Array::from(*m)).map_err(|_| Error::Malformed("ML-KEM"))?;
    let mut c = [0u8; CT_LEN];
    c.copy_from_slice(ct.as_slice());
    let mut s = Zeroizing::new([0u8; 32]);
    s.copy_from_slice(ss.as_slice());
    Ok((c, s))
}

/// The hybrid KEK (§4.3): `HKDF-SHA256(salt = H("imcloud-wrap-pq-v1" ‖ eph_pub ‖ recipient_enc_pub
/// ‖ mlkem_ct), ikm = ss_pq ‖ ss_ec, info = "imcloud-wrap-pq-v1")`.
pub fn hybrid_kek(
    ss_pq: &[u8; 32],
    ss_ec: &[u8; 32],
    eph_pub: &PublicKey,
    recipient: &PublicKey,
    ct: &[u8],
) -> Zeroizing<[u8; 32]> {
    let salt = sha256(&[WRAP_LABEL, eph_pub, recipient, ct]);
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_pq);
    ikm[32..].copy_from_slice(ss_ec);
    let mut out = Zeroizing::new([0u8; 32]);
    let _ = Hkdf::<Sha256>::new(Some(&salt), ikm.as_ref()).expand(WRAP_LABEL, out.as_mut());
    out
}

/// A device's published ML-KEM key (§2.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    pub user_root_pub: PublicKey,
    pub device_sign_pub: PublicKey,
    pub device_enc_pub: PublicKey,
    pub ek: Vec<u8>,
    pub issued_at_ms: i64,
    pub raw: Vec<u8>,
}

impl KeyRecord {
    /// This device's record, signed by its signing key.
    pub fn make(keys: &DeviceKeys, cert: &DeviceCert, issued_at_ms: i64) -> Result<Self> {
        if keys.sign_public() != cert.device_sign_pub || keys.enc_public() != cert.device_enc_pub {
            return Err(Error::Malformed("certificate is for another device"));
        }
        let kem = KemKeys::derive(keys.enc_secret_ref().as_bytes(), &cert.device_enc_pub);
        let mut raw = Vec::with_capacity(RECORD_LEN);
        raw.extend_from_slice(RECORD_MAGIC);
        raw.extend_from_slice(&cert.user_root_pub);
        raw.extend_from_slice(&cert.device_sign_pub);
        raw.extend_from_slice(&cert.device_enc_pub);
        raw.extend_from_slice(kem.ek());
        raw.extend_from_slice(&issued_at_ms.to_be_bytes());
        let sig = keys.signing_key().sign(&raw).to_bytes();
        raw.extend_from_slice(&sig);
        Self::parse(&raw)
    }

    /// Reads a record and checks its signature by the device it names. The caller still checks
    /// that this device's certificate is the one the record names ([`KeyRecord::matches`]).
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != RECORD_LEN || &raw[..16] != RECORD_MAGIC {
            return Err(Error::Malformed("ML-KEM key record"));
        }
        let k = |a: usize| -> PublicKey {
            let mut o = [0u8; 32];
            o.copy_from_slice(&raw[a..a + 32]);
            o
        };
        let (root, sign, enc) = (k(16), k(48), k(80));
        let ek = raw[112..112 + EK_LEN].to_vec();
        let mut at = [0u8; 8];
        at.copy_from_slice(&raw[1296..1304]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&raw[1304..]);
        verify_strict(&sign, &raw[..1304], &sig)?;
        parse_ek(&ek)?;
        Ok(Self {
            user_root_pub: root,
            device_sign_pub: sign,
            device_enc_pub: enc,
            ek,
            issued_at_ms: i64::from_be_bytes(at),
            raw: raw.to_vec(),
        })
    }

    /// The record is for this certificate's device.
    pub fn matches(&self, cert: &DeviceCert) -> bool {
        self.user_root_pub == cert.user_root_pub
            && self.device_sign_pub == cert.device_sign_pub
            && self.device_enc_pub == cert.device_enc_pub
    }
}

/// The ML-KEM-768 encapsulation key that belongs to a device's (or the account sync key's)
/// X25519 key.
pub fn ek_of(keys: &DeviceKeys) -> [u8; EK_LEN] {
    *KemKeys::derive(keys.enc_secret_ref().as_bytes(), &keys.enc_public()).ek()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Kind, Seal, seal};
    use crate::identity::RootKey;

    fn device(root: &RootKey) -> (DeviceKeys, DeviceCert) {
        let d = DeviceKeys::generate();
        let c = DeviceCert::issue(root, d.sign_public(), d.enc_public(), 1, 1, i64::MAX);
        (d, c)
    }

    #[test]
    fn record_round_trip_and_checks() {
        let root = RootKey::generate();
        let (d, c) = device(&root);
        let r = KeyRecord::make(&d, &c, 5).expect("record");
        assert_eq!(r.raw.len(), RECORD_LEN);
        assert!(r.matches(&c));
        assert_eq!(r.ek, ek_of(&d).to_vec());
        let mut bad = r.raw.clone();
        bad[200] ^= 1;
        assert!(KeyRecord::parse(&bad).is_err(), "signature covers the key");
        let (_, other) = device(&root);
        assert!(!r.matches(&other));
    }

    #[test]
    fn hybrid_and_classic_wraps_in_one_envelope() {
        let root = RootKey::generate();
        let (a, ac) = device(&root);
        let (b, _) = device(&RootKey::generate());
        let (c, _) = device(&RootKey::generate());
        let ek_b = ek_of(&b);
        let env = seal(&Seal {
            kind: Kind::Message,
            conv_uid: [1; 32],
            mailbox_tag: [2; 32],
            hlc_ms: 10,
            random_id: 3,
            expires_at_ms: 0,
            body_json: r#"{"text":"hi"}"#,
            sender: &a,
            sender_cert: &ac,
            recipients: &[b.enc_public(), c.enc_public()],
            pq_keys: &[(b.enc_public(), &ek_b[..])],
            pq_signer: None,
        })
        .expect("seals");
        assert_eq!(env.recipients[0].ephemeral_pub.len(), 2 * (32 + CT_LEN));
        assert_eq!(env.recipients[1].ephemeral_pub.len(), 64);
        for k in [&b, &c] {
            assert_eq!(env.open(k, 11, &[]).expect("opens").body_json, r#"{"text":"hi"}"#);
        }
    }
}
