//! Envelopes: seal, open and rewrap. PROTOCOL §4.1–§4.4 and the rewrap of §7.2.
//!
//! An envelope is signed by the sending device, encrypted once under a random content key
//! (CEK), and the CEK is wrapped for each receiving device.

use crate::identity::{DeviceCert, DeviceKeys, PublicKey, Revocation, device_enc_id};
use crate::util::{hex_n, verify_strict};
use crate::{Error, Result, sha256};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::Signer;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

/// The largest serialized envelope (PROTOCOL §11).
pub const MAX_ENVELOPE: usize = 64 * 1024;
/// Lite marks expiry as `hlc_ms + 30 days`.
pub const DEFAULT_TTL_MS: i64 = 30 * 86_400_000;
/// Length of a hybrid (post-quantum) `ephemeral_pub`: the X25519 key, then the ML-KEM-768
/// ciphertext (§4.3).
pub const HYBRID_EPHEMERAL_LEN: usize = 32 + crate::pq::CT_LEN;

/// The kind of an envelope. The number is the kind tag used in hashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Message = 1,
    Edit = 2,
    Delete = 3,
    Reaction = 4,
    Cert = 5,
    Revocation = 6,
    GroupEvent = 7,
}

impl Kind {
    /// The name used in the `kind` field.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Message => "message",
            Kind::Edit => "edit",
            Kind::Delete => "delete",
            Kind::Reaction => "reaction",
            Kind::Cert => "cert",
            Kind::Revocation => "revocation",
            Kind::GroupEvent => "group_event",
        }
    }

    /// Reads the `kind` field.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "message" => Kind::Message,
            "edit" => Kind::Edit,
            "delete" => Kind::Delete,
            "reaction" => Kind::Reaction,
            "cert" => Kind::Cert,
            "revocation" => Kind::Revocation,
            "group_event" => Kind::GroupEvent,
            _ => return None,
        })
    }

    /// The kind tag.
    pub fn tag(self) -> u8 {
        self as u8
    }
}

/// One device's wrap of the CEK. PROTOCOL §4.3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipient {
    pub device_enc_id: String,
    pub ephemeral_pub: String,
    pub nonce: String,
    pub wrapped_cek: String,
}

/// An envelope as it travels. PROTOCOL §4.1. Fields this version doesn't know are kept in
/// `extra`, so an envelope passed on (own-device sync, mailbox hand-on) loses nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    pub id: String,
    pub kind: String,
    pub conv_uid: String,
    pub mailbox_tag: String,
    pub hlc_ms: i64,
    pub random_id: i64,
    pub expires_at_ms: i64,
    /// Empty (and left out) in a plaintext `cert` or `revocation` envelope (§4.7).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipients: Vec<Recipient>,
    /// Empty (and left out) in a plaintext `cert` or `revocation` envelope (§4.7).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payload_nonce: String,
    pub ciphertext: String,
    /// The epoch whose key sealed a group envelope (§4.8.3). Present only on group envelopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_epoch: Option<u64>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// What to seal. PROTOCOL §4.2.
pub struct Seal<'a> {
    pub kind: Kind,
    pub conv_uid: [u8; 32],
    pub mailbox_tag: [u8; 32],
    pub hlc_ms: i64,
    pub random_id: i64,
    /// 0 = sticky. Lite uses `hlc_ms + DEFAULT_TTL_MS`.
    pub expires_at_ms: i64,
    /// The body JSON object. It is signed and carried byte for byte.
    pub body_json: &'a str,
    /// The sending device's keys and its certificate.
    pub sender: &'a DeviceKeys,
    pub sender_cert: &'a DeviceCert,
    /// Encryption keys of every receiving device: every device of every recipient root, plus
    /// every other device of the sender's own account. Duplicates are removed.
    pub recipients: &'a [PublicKey],
    /// ML-KEM-768 keys from verified key records (§2.4), by the device encryption key they
    /// belong to. A recipient found here gets a hybrid wrap; the others a classic one.
    pub pq_keys: &'a [(PublicKey, &'a [u8])],
    /// The sending device's ML-DSA key (§2.4.1). When given, the inner payload also carries
    /// `sender_pq_sig` over the same bytes as `sender_sig`.
    pub pq_signer: Option<&'a crate::mldsa::MlDsaKey>,
}

/// The random values a seal uses. Only tests fix them; real code uses [`seal`].
#[doc(hidden)]
pub struct Randomness {
    pub cek: [u8; 32],
    pub payload_nonce: [u8; 12],
    /// One `(ephemeral X25519 secret, wrap nonce)` per distinct recipient, in order.
    pub wraps: Vec<([u8; 32], [u8; 12])>,
    /// One ML-KEM message per recipient that gets a hybrid wrap, in recipient order.
    pub kem: Vec<[u8; 32]>,
}

/// A successfully opened envelope.
#[derive(Clone, Debug)]
pub struct Opened {
    pub id: String,
    pub kind: Kind,
    pub conv_uid: [u8; 32],
    pub mailbox_tag: [u8; 32],
    pub hlc_ms: i64,
    pub random_id: i64,
    pub expires_at_ms: i64,
    /// The verified sender certificate. Its `user_root_pub` is the sender's account.
    pub sender_cert: DeviceCert,
    /// The body exactly as signed. Parse it leniently: unknown fields are ignored (§4.5).
    pub body_json: String,
    /// The sender's ML-DSA signature (§2.4.1), base64, if any. Not checked here: check it with
    /// [`Opened::verify_pq`] against the device's pinned key.
    pub sender_pq_sig: Option<String>,
}

impl Opened {
    /// The bytes both signatures cover (§4.2 step 1).
    pub fn signature_input(&self) -> Vec<u8> {
        signature_input(
            self.kind,
            &self.conv_uid,
            &self.mailbox_tag,
            self.hlc_ms,
            self.random_id,
            self.body_json.as_bytes(),
        )
    }

    /// Checks `sender_pq_sig` with the sending device's ML-DSA key. Fails when it is missing.
    pub fn verify_pq(&self, device_mldsa_pub: &[u8]) -> Result<()> {
        let sig = self.sender_pq_sig.as_deref().ok_or(Error::BadSignature)?;
        crate::mldsa::verify_envelope(device_mldsa_pub, &self.signature_input(), sig)
    }
}

/// The sealed inner payload (§4.2 step 2), with `sender_pq_sig` after `sender_sig` when signed.
pub(crate) fn inner_json(
    cert: &DeviceCert,
    sig: &[u8; 64],
    pq_signer: Option<&crate::mldsa::MlDsaKey>,
    sig_input: &[u8],
    body_json: &str,
) -> Result<Zeroizing<String>> {
    let pq = match pq_signer {
        Some(k) => format!(",\"sender_pq_sig\":\"{}\"", crate::mldsa::sign_envelope(k, sig_input)?),
        None => String::new(),
    };
    Ok(Zeroizing::new(format!(
        "{{\"sender_cert\":\"{}\",\"sender_sig\":\"{}\"{pq},\"body\":{}}}",
        hex::encode(cert.to_bytes()),
        hex::encode(sig),
        body_json
    )))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

fn dedup(keys: &[PublicKey]) -> Vec<PublicKey> {
    let mut out: Vec<PublicKey> = Vec::with_capacity(keys.len());
    for k in keys {
        if !out.contains(k) {
            out.push(*k);
        }
    }
    out
}

fn header(label: &[u8], tag: u8, conv: &[u8; 32], mbox: &[u8; 32], hlc: i64, rid: i64) -> Vec<u8> {
    let mut v = Vec::with_capacity(label.len() + 81);
    v.extend_from_slice(label);
    v.push(tag);
    v.extend_from_slice(conv);
    v.extend_from_slice(mbox);
    v.extend_from_slice(&hlc.to_be_bytes());
    v.extend_from_slice(&rid.to_be_bytes());
    v
}

/// The bytes the sender signs (§4.2 step 1). `body_json` is the exact body.
pub fn signature_input(
    kind: Kind,
    conv: &[u8; 32],
    mbox: &[u8; 32],
    hlc: i64,
    rid: i64,
    body_json: &[u8],
) -> Vec<u8> {
    let mut v = header(b"imcloud-env-sig-v1\0", kind.tag(), conv, mbox, hlc, rid);
    v.extend_from_slice(body_json);
    v
}

pub(crate) fn payload_aad(
    kind: Kind,
    conv: &[u8; 32],
    mbox: &[u8; 32],
    hlc: i64,
    rid: i64,
    exp: i64,
) -> Vec<u8> {
    let mut v = header(b"imcloud-env-v1\0", kind.tag(), conv, mbox, hlc, rid);
    v.extend_from_slice(&exp.to_be_bytes());
    v
}

fn kek(shared: &[u8; 32], eph_pub: &PublicKey, recipient: &PublicKey) -> Zeroizing<[u8; 32]> {
    let mut info = [0u8; 64];
    info[..32].copy_from_slice(eph_pub);
    info[32..].copy_from_slice(recipient);
    let mut out = Zeroizing::new([0u8; 32]);
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = Hkdf::<Sha256>::new(Some(b"imcloud-env-wrap-v1"), shared).expand(&info, out.as_mut());
    out
}

/// Wraps the CEK for one device: classic, or hybrid when `pq` holds the device's ML-KEM key
/// and the ML-KEM message (§4.3).
fn wrap(
    cek: &[u8; 32],
    recipient: &PublicKey,
    eph_sk: [u8; 32],
    nonce: [u8; 12],
    conv: &[u8; 32],
    mbox: &[u8; 32],
    pq: Option<(&[u8], &[u8; 32])>,
) -> Result<Recipient> {
    let eph = StaticSecret::from(eph_sk);
    let eph_pub = XPublic::from(&eph).to_bytes();
    let ss = eph.diffie_hellman(&XPublic::from(*recipient));
    if !ss.was_contributory() {
        return Err(Error::BadSignature);
    }
    let mut eph_field = eph_pub.to_vec();
    let kek = match pq {
        None => kek(ss.as_bytes(), &eph_pub, recipient),
        Some((ek, m)) => {
            let (ct, ss_pq) = crate::pq::encaps(ek, m)?;
            eph_field.extend_from_slice(&ct);
            crate::pq::hybrid_kek(&ss_pq, ss.as_bytes(), &eph_pub, recipient, &ct)
        }
    };
    let enc_id = device_enc_id(recipient);
    let mut aad = Vec::with_capacity(72);
    aad.extend_from_slice(conv);
    aad.extend_from_slice(mbox);
    aad.extend_from_slice(&enc_id);
    let wrapped = ChaCha20Poly1305::new(Key::from_slice(kek.as_ref()))
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: cek, aad: &aad })
        .map_err(|_| Error::DecryptFailed)?;
    Ok(Recipient {
        device_enc_id: hex::encode(enc_id),
        ephemeral_pub: hex::encode(eph_field),
        nonce: hex::encode(nonce),
        wrapped_cek: hex::encode(wrapped),
    })
}

fn unwrap(
    r: &Recipient,
    own: &StaticSecret,
    conv: &[u8; 32],
    mbox: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let hybrid = r.ephemeral_pub.len() == HYBRID_EPHEMERAL_LEN * 2;
    let field = hex::decode(&r.ephemeral_pub).map_err(|_| Error::Malformed("ephemeral_pub"))?;
    if field.len() != 32 && !hybrid {
        return Err(Error::Malformed("ephemeral_pub"));
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&field[..32]);
    let nonce: [u8; 12] = hex_n(&r.nonce, "wrap nonce")?;
    let wrapped = hex::decode(&r.wrapped_cek).map_err(|_| Error::Malformed("wrapped_cek"))?;
    let own_pub = XPublic::from(own).to_bytes();
    let ss = own.diffie_hellman(&XPublic::from(eph_pub));
    if !ss.was_contributory() {
        return Err(Error::DecryptFailed);
    }
    let kek = if hybrid {
        let ct = &field[32..];
        let ss_pq = crate::pq::KemKeys::derive(own.as_bytes(), &own_pub).decaps(ct)?;
        crate::pq::hybrid_kek(&ss_pq, ss.as_bytes(), &eph_pub, &own_pub, ct)
    } else {
        kek(ss.as_bytes(), &eph_pub, &own_pub)
    };
    let mut aad = Vec::with_capacity(72);
    aad.extend_from_slice(conv);
    aad.extend_from_slice(mbox);
    aad.extend_from_slice(&device_enc_id(&own_pub));
    let cek = Zeroizing::new(
        ChaCha20Poly1305::new(Key::from_slice(kek.as_ref()))
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &wrapped, aad: &aad })
            .map_err(|_| Error::DecryptFailed)?,
    );
    if cek.len() != 32 {
        return Err(Error::DecryptFailed);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&cek);
    Ok(out)
}

/// Unwraps one recipient entry's CEK with this device's key. For test vectors.
#[doc(hidden)]
pub fn unwrap_entry(r: &Recipient, own: &DeviceKeys, conv: &[u8; 32], mbox: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(*unwrap(r, own.enc_secret_ref(), conv, mbox)?)
}

/// Seals an envelope with fresh random keys and nonces. PROTOCOL §4.2.
pub fn seal(s: &Seal<'_>) -> Result<Envelope> {
    let n = dedup(s.recipients).len();
    let rnd = Randomness {
        cek: random_bytes(),
        payload_nonce: random_bytes(),
        wraps: (0..n).map(|_| (random_bytes(), random_bytes())).collect(),
        kem: (0..n).map(|_| random_bytes()).collect(),
    };
    let out = seal_with(s, &rnd);
    let mut cek = rnd.cek;
    zeroize::Zeroize::zeroize(&mut cek);
    out
}

/// Seals with fixed randomness. For test vectors only: reusing a nonce or CEK breaks security.
#[doc(hidden)]
pub fn seal_with(s: &Seal<'_>, rnd: &Randomness) -> Result<Envelope> {
    serde_json::from_str::<&RawValue>(s.body_json).map_err(|_| Error::Malformed("body JSON"))?;
    if !s.body_json.trim_start().starts_with('{') {
        return Err(Error::Malformed("body must be a JSON object"));
    }
    if s.sender.sign_public() != s.sender_cert.device_sign_pub {
        return Err(Error::Malformed("certificate is for another device"));
    }
    let recipients = dedup(s.recipients);
    if rnd.wraps.len() != recipients.len() {
        return Err(Error::Malformed("one wrap per recipient"));
    }
    let sig_input =
        signature_input(s.kind, &s.conv_uid, &s.mailbox_tag, s.hlc_ms, s.random_id, s.body_json.as_bytes());
    let sig = s.sender.signing_key().sign(&sig_input).to_bytes();
    let inner = inner_json(s.sender_cert, &sig, s.pq_signer, &sig_input, s.body_json)?;
    let aad = payload_aad(s.kind, &s.conv_uid, &s.mailbox_tag, s.hlc_ms, s.random_id, s.expires_at_ms);
    let ct = ChaCha20Poly1305::new(Key::from_slice(&rnd.cek))
        .encrypt(Nonce::from_slice(&rnd.payload_nonce), Payload { msg: inner.as_bytes(), aad: &aad })
        .map_err(|_| Error::DecryptFailed)?;
    let mut wraps = Vec::with_capacity(recipients.len());
    let mut kem = rnd.kem.iter();
    for (r, (eph, nonce)) in recipients.iter().zip(&rnd.wraps) {
        let pq = match s.pq_keys.iter().find(|(k, _)| k == r) {
            Some((_, ek)) => {
                Some((*ek, kem.next().ok_or(Error::Malformed("one ML-KEM message per hybrid wrap"))?))
            }
            None => None,
        };
        wraps.push(wrap(&rnd.cek, r, *eph, *nonce, &s.conv_uid, &s.mailbox_tag, pq)?);
    }
    let mut env = Envelope {
        v: 1,
        id: String::new(),
        kind: s.kind.as_str().to_owned(),
        conv_uid: hex::encode(s.conv_uid),
        mailbox_tag: hex::encode(s.mailbox_tag),
        hlc_ms: s.hlc_ms,
        random_id: s.random_id,
        expires_at_ms: s.expires_at_ms,
        recipients: wraps,
        payload_nonce: hex::encode(rnd.payload_nonce),
        ciphertext: hex::encode(ct),
        group_epoch: None,
        extra: Default::default(),
    };
    env.id = env.compute_id()?;
    if env.to_json().len() > MAX_ENVELOPE {
        return Err(Error::TooLarge);
    }
    Ok(env)
}

impl Envelope {
    /// Parses an envelope from JSON, refusing anything over the size limit.
    pub fn from_json(json: &str) -> Result<Self> {
        if json.len() > MAX_ENVELOPE {
            return Err(Error::TooLarge);
        }
        serde_json::from_str(json).map_err(|_| Error::Malformed("envelope JSON"))
    }

    /// The compact JSON form.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The envelope's kind, if this version knows it.
    pub fn kind(&self) -> Result<Kind> {
        Kind::parse(&self.kind).ok_or(Error::Unsupported("envelope kind"))
    }

    /// A plaintext announcement of a device certificate or revocation (§4.7): no recipients,
    /// no nonce, the record's bytes as hex in `ciphertext`. The record is signed by the root,
    /// so it needs no other signature. `conv_uid` is the account's root key, `mailbox_tag` the
    /// mailbox it is meant for.
    pub fn announce(
        kind: Kind,
        record: &[u8],
        root: &[u8; 32],
        mailbox_tag: &[u8; 32],
        hlc_ms: i64,
    ) -> Result<Self> {
        if !matches!(kind, Kind::Cert | Kind::Revocation) {
            return Err(Error::Unsupported("announcement kind"));
        }
        let mut env = Envelope {
            v: 1,
            id: String::new(),
            kind: kind.as_str().to_string(),
            conv_uid: hex::encode(root),
            mailbox_tag: hex::encode(mailbox_tag),
            hlc_ms,
            random_id: 0,
            expires_at_ms: 0,
            recipients: Vec::new(),
            payload_nonce: String::new(),
            ciphertext: hex::encode(record),
            group_epoch: None,
            extra: serde_json::Map::new(),
        };
        env.id = env.compute_id()?;
        Ok(env)
    }

    /// The record of a plaintext `cert` or `revocation` announcement (§4.7), once its id, kind
    /// and shape check out. The caller still verifies the record itself (§2.2, §2.3) and that
    /// its root is `conv_uid`.
    pub fn announced(&self) -> Result<(Kind, Vec<u8>)> {
        let kind = self.kind()?;
        if !matches!(kind, Kind::Cert | Kind::Revocation)
            || !self.recipients.is_empty()
            || !self.payload_nonce.is_empty()
        {
            return Err(Error::Malformed("not an announcement"));
        }
        if self.v != 1 || self.compute_id()? != self.id {
            return Err(Error::Malformed("announcement id"));
        }
        let record = hex::decode(&self.ciphertext).map_err(|_| Error::Malformed("announcement record"))?;
        Ok((kind, record))
    }

    /// Recomputes the id from the fields. PROTOCOL §4.1.
    pub fn compute_id(&self) -> Result<String> {
        let kind = self.kind()?;
        let v = u8::try_from(self.v).map_err(|_| Error::Unsupported("envelope version"))?;
        let mut m = Vec::with_capacity(200 + self.ciphertext.len());
        m.extend_from_slice(b"imcloud-env-id-v1\0");
        m.push(v);
        m.push(kind.tag());
        m.extend_from_slice(self.conv_uid.as_bytes());
        m.push(0);
        m.extend_from_slice(self.mailbox_tag.as_bytes());
        m.push(0);
        m.extend_from_slice(&self.hlc_ms.to_be_bytes());
        m.extend_from_slice(&self.random_id.to_be_bytes());
        m.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        m.extend_from_slice(self.payload_nonce.as_bytes());
        m.push(0);
        m.extend_from_slice(self.ciphertext.as_bytes());
        if let Some(epoch) = self.group_epoch {
            m.extend_from_slice(&crate::group::epoch_suffix(epoch));
        }
        Ok(hex::encode(sha256(&[&m])))
    }

    /// The structure check of §4.4 step 1: `v == 1`, known kind, the id recomputes, sizes.
    pub fn check_structure(&self) -> Result<(Kind, [u8; 32], [u8; 32])> {
        if self.v != 1 {
            return Err(Error::Unsupported("envelope version"));
        }
        let kind = self.kind()?;
        let conv: [u8; 32] = hex_n(&self.conv_uid, "conv_uid")?;
        let mbox: [u8; 32] = hex_n(&self.mailbox_tag, "mailbox_tag")?;
        if self.compute_id()? != self.id {
            return Err(Error::Malformed("id does not match"));
        }
        Ok((kind, conv, mbox))
    }

    fn own_cek(&self, own: &DeviceKeys, conv: &[u8; 32], mbox: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let my_id = hex::encode(device_enc_id(&own.enc_public()));
        let mut last = Error::NotForThisDevice;
        for r in self.recipients.iter().filter(|r| r.device_enc_id.eq_ignore_ascii_case(&my_id)) {
            match unwrap(r, own.enc_secret_ref(), conv, mbox) {
                Ok(cek) => return Ok(cek),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Opens an envelope addressed to this device. PROTOCOL §4.4 steps 1–3: structure, unwrap,
    /// decrypt, then the sender certificate (§2.2, at `now_ms`, against `revocations`) and the
    /// signature over the exact body bytes.
    ///
    /// Step 4 is the caller's: check that `sender_cert.user_root_pub` may write in `conv_uid`
    /// (a party to it, or our own account; strangers may only send a contact request).
    pub fn open(&self, own: &DeviceKeys, now_ms: i64, revocations: &[Revocation]) -> Result<Opened> {
        let (kind, conv, mbox) = self.check_structure()?;
        let cek = self.own_cek(own, &conv, &mbox)?;
        let nonce: [u8; 12] = hex_n(&self.payload_nonce, "payload_nonce")?;
        let ct = hex::decode(&self.ciphertext).map_err(|_| Error::Malformed("ciphertext"))?;
        let aad = payload_aad(kind, &conv, &mbox, self.hlc_ms, self.random_id, self.expires_at_ms);
        if self.group_epoch.is_some() {
            return Err(Error::Malformed("group envelope: open it with the epoch key"));
        }
        let inner = Zeroizing::new(
            ChaCha20Poly1305::new(Key::from_slice(cek.as_ref()))
                .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad })
                .map_err(|_| Error::DecryptFailed)?,
        );
        self.finish_open(kind, conv, mbox, &inner, now_ms, revocations)
    }

    /// §4.4 step 3: parse `inner` keeping the exact body bytes, then check the certificate and
    /// the signature.
    pub(crate) fn finish_open(
        &self,
        kind: Kind,
        conv: [u8; 32],
        mbox: [u8; 32],
        inner: &[u8],
        now_ms: i64,
        revocations: &[Revocation],
    ) -> Result<Opened> {
        #[derive(Deserialize)]
        struct Inner<'a> {
            sender_cert: &'a str,
            sender_sig: &'a str,
            #[serde(default)]
            sender_pq_sig: Option<String>,
            #[serde(borrow)]
            body: &'a RawValue,
        }
        let inner: Inner<'_> = serde_json::from_slice(inner).map_err(|_| Error::Malformed("inner JSON"))?;
        let cert = DeviceCert::verify_hex(inner.sender_cert, now_ms, revocations)?;
        let sig: [u8; 64] = hex_n(inner.sender_sig, "sender_sig")?;
        let body = inner.body.get();
        let msg = signature_input(kind, &conv, &mbox, self.hlc_ms, self.random_id, body.as_bytes());
        verify_strict(&cert.device_sign_pub, &msg, &sig)?;
        Ok(Opened {
            id: self.id.clone(),
            kind,
            conv_uid: conv,
            mailbox_tag: mbox,
            hlc_ms: self.hlc_ms,
            random_id: self.random_id,
            expires_at_ms: self.expires_at_ms,
            sender_cert: cert,
            body_json: body.to_owned(),
            sender_pq_sig: inner.sender_pq_sig.filter(|s| !s.is_empty()),
        })
    }

    /// Adds a wrap of the **same** CEK for another device, so it can open an envelope it was
    /// not first addressed to. The id, ciphertext and signature stay unchanged. PROTOCOL §7.2.
    /// Does nothing if the device already has a wrap.
    pub fn rewrap(
        &mut self,
        own: &DeviceKeys,
        target_enc_pub: &PublicKey,
        target_ek: Option<&[u8]>,
    ) -> Result<()> {
        let (_, conv, mbox) = self.check_structure()?;
        let target_id = hex::encode(device_enc_id(target_enc_pub));
        if self.recipients.iter().any(|r| r.device_enc_id.eq_ignore_ascii_case(&target_id)) {
            return Ok(());
        }
        let cek = self.own_cek(own, &conv, &mbox)?;
        let m: [u8; 32] = random_bytes();
        let r = wrap(
            &cek,
            target_enc_pub,
            random_bytes(),
            random_bytes(),
            &conv,
            &mbox,
            target_ek.map(|ek| (ek, &m)),
        )?;
        self.recipients.push(r);
        Ok(())
    }
}
