//! P2P groups: the group mailbox tag, the `group_event` key hand-out body, and group envelopes
//! sealed once with the epoch key. PROTOCOL §4.8.

use crate::envelope::{Envelope, Kind, MAX_ENVELOPE, Opened, payload_aad, signature_input};
use crate::identity::{DeviceCert, DeviceKeys, PublicKey, Revocation};
use crate::util::hex_n;
use crate::{Error, Result, sha256};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::Signer;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The most members a Lite group has (§4.8.5).
pub const MAX_MEMBERS: usize = 50;
/// The longest group title, in characters.
pub const MAX_TITLE: usize = 128;

/// `H("imcloud-group-mbox-v1\0" ‖ group_uid)` (§4.8.1).
pub fn group_mailbox_tag(group_uid: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"imcloud-group-mbox-v1\0", group_uid])
}

/// `"\0ge" ‖ u64(epoch)`, appended to a group envelope's AAD and id (§4.8.3).
pub fn epoch_suffix(epoch: u64) -> [u8; 11] {
    let mut v = [0u8; 11];
    v[..3].copy_from_slice(b"\0ge");
    v[3..].copy_from_slice(&epoch.to_be_bytes());
    v
}

/// `HKDF-SHA256(salt = payload_nonce, ikm = epoch_key, info = "imcloud-grp-msg-v1\0" ‖ group_uid
/// ‖ u64(epoch))` (§4.8.3).
pub fn msg_key(
    epoch_key: &[u8; 32],
    group_uid: &[u8; 32],
    epoch: u64,
    nonce: &[u8; 12],
) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(19 + 32 + 8);
    info.extend_from_slice(b"imcloud-grp-msg-v1\0");
    info.extend_from_slice(group_uid);
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    let _ = Hkdf::<Sha256>::new(Some(nonce), epoch_key).expand(&info, out.as_mut());
    out
}

/// The AAD of a group envelope (§4.8.3 step 3).
pub fn group_aad(kind: Kind, group_uid: &[u8; 32], hlc: i64, rid: i64, exp: i64, epoch: u64) -> Vec<u8> {
    let mut v = payload_aad(kind, group_uid, &group_mailbox_tag(group_uid), hlc, rid, exp);
    v.extend_from_slice(&epoch_suffix(epoch));
    v
}

/// The `group_event` body field (§4.8.2). Field order is the order ImCloud writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEvent {
    pub action: String,
    pub group_uid_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_chat_id: Option<i64>,
    #[serde(default)]
    pub title: String,
    pub epoch: u64,
    pub group_key_hex: String,
    #[serde(default)]
    pub member_root_pubs_hex: Vec<String>,
    /// The group's admins from this epoch on, sorted (§4.8.7). Absent: the admins stay as they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admins_hex: Option<Vec<String>>,
    /// The owner (§4.8.7). Absent: the owner held, or the earliest admin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_hex: Option<String>,
    /// The members from the earliest to join to the latest (§4.8.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order_hex: Option<Vec<String>>,
    /// While a replaced owner may claim the group back (§4.8.7.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_owner_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub succeeded_ms: Option<i64>,
    /// Only on the event that replaces an owner: the members' votes (§4.8.7.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub votes: Option<Vec<crate::group_admin::Vote>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readable_by: Option<Vec<String>>,
}

/// A `group_event` that parsed and checks out on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochKey {
    pub group_uid: [u8; 32],
    pub cloud: bool,
    pub title: String,
    pub epoch: u64,
    pub key: [u8; 32],
    /// Sorted, without duplicates.
    pub members: Vec<PublicKey>,
    /// `admins_hex`, sorted, without duplicates; `None` when the event leaves it out (§4.8.7).
    pub admins: Option<Vec<PublicKey>>,
    /// `owner_hex` (§4.8.7).
    pub owner: Option<PublicKey>,
    /// `order_hex`, without duplicates (§4.8.7).
    pub order: Option<Vec<PublicKey>>,
    /// `prev_owner_hex` with `succeeded_ms` (§4.8.7.1).
    pub succession: Option<crate::group_admin::Succession>,
    /// `votes`, checked; `None` when absent or when they don't check out (§4.8.7.1).
    pub votes: Option<crate::group_admin::Votes>,
}

impl GroupEvent {
    /// A hand-out of `key` for `epoch` to the sorted `members`.
    pub fn new(
        action: &str,
        group_uid: &[u8; 32],
        title: &str,
        epoch: u64,
        key: &[u8; 32],
        members: &[PublicKey],
    ) -> Self {
        let mut m: Vec<String> = members.iter().map(hex::encode).collect();
        m.sort();
        m.dedup();
        Self {
            action: action.to_owned(),
            group_uid_hex: hex::encode(group_uid),
            cloud_chat_id: None,
            title: title.chars().take(MAX_TITLE).collect(),
            epoch,
            group_key_hex: hex::encode(key),
            member_root_pubs_hex: m,
            admins_hex: None,
            owner_hex: None,
            order_hex: None,
            prev_owner_hex: None,
            succeeded_ms: None,
            votes: None,
            readable_by: None,
        }
    }

    /// The same event with `admins_hex` set to the sorted `admins` (§4.8.7).
    pub fn with_admins(mut self, admins: &[PublicKey]) -> Self {
        let mut a: Vec<String> = admins.iter().map(hex::encode).collect();
        a.sort();
        a.dedup();
        self.admins_hex = Some(a);
        self
    }

    /// The same event with the owner, the order and any succession of `st` (§4.8.7, §4.8.7.1).
    pub fn with_owner(mut self, st: &crate::group_admin::State) -> Self {
        self.owner_hex = st.owner.map(hex::encode);
        self.order_hex = Some(st.order.iter().map(hex::encode).collect());
        self.prev_owner_hex = st.succession.map(|s| hex::encode(s.prev_owner));
        self.succeeded_ms = st.succession.map(|s| s.at_ms);
        self
    }

    /// Checks the fields (§4.8.2). Any of the four actions is read the same way.
    pub fn check(&self) -> Result<EpochKey> {
        if !matches!(self.action.as_str(), "init" | "rotate_key" | "add_member" | "remove_member") {
            return Err(Error::Malformed("group_event action"));
        }
        if self.epoch == 0 {
            return Err(Error::Malformed("group_event epoch"));
        }
        let group_uid: [u8; 32] = hex_n(&self.group_uid_hex, "group_uid_hex")?;
        let key: [u8; 32] = hex_n(&self.group_key_hex, "group_key_hex")?;
        let mut members = Vec::with_capacity(self.member_root_pubs_hex.len());
        for m in &self.member_root_pubs_hex {
            let r: PublicKey = hex_n(m, "member_root_pubs_hex")?;
            if !members.contains(&r) {
                members.push(r);
            }
        }
        members.sort();
        let admins = match &self.admins_hex {
            None => None,
            Some(list) => {
                let mut a: Vec<PublicKey> = Vec::with_capacity(list.len());
                for h in list.iter().take(MAX_MEMBERS * 4) {
                    let r: PublicKey = hex_n(h, "admins_hex")?;
                    if !a.contains(&r) {
                        a.push(r);
                    }
                }
                a.sort();
                Some(a)
            }
        };
        let owner = self.owner_hex.as_deref().map(|h| hex_n(h, "owner_hex")).transpose()?;
        let order = match &self.order_hex {
            None => None,
            Some(list) => {
                let mut o: Vec<PublicKey> = Vec::with_capacity(list.len());
                for h in list.iter().take(MAX_MEMBERS * 4) {
                    let r: PublicKey = hex_n(h, "order_hex")?;
                    if !o.contains(&r) {
                        o.push(r);
                    }
                }
                Some(o)
            }
        };
        let succession = match (&self.prev_owner_hex, self.succeeded_ms) {
            (Some(p), Some(at)) => {
                Some(crate::group_admin::Succession { prev_owner: hex_n(p, "prev_owner_hex")?, at_ms: at })
            }
            _ => None,
        };
        // Votes that don't check out are as no votes: the rules then refuse the owner's change.
        let votes = self.votes.as_deref().and_then(|v| crate::group_admin::check_votes(&group_uid, v).ok());
        Ok(EpochKey {
            group_uid,
            cloud: self.cloud_chat_id.is_some(),
            title: self.title.chars().take(MAX_TITLE).collect(),
            epoch: self.epoch,
            key,
            members,
            admins,
            owner,
            order,
            succession,
            votes,
        })
    }
}

/// Lite's `group_devices` (§4.8.6): the members' device certificates and relays, so members who
/// aren't each other's contacts can reach one another. Sent in its own `group_event` envelope
/// right after a key hand-out; other apps ignore it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDevices {
    pub group_uid_hex: String,
    pub members: Vec<MemberDevices>,
}

/// One member's devices in [`GroupDevices`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberDevices {
    pub root_hex: String,
    /// 200-byte device certificates, hex.
    pub certs_hex: Vec<String>,
    /// Relays to dial them through, by device signing key hex: `[[device_hex, [relay url]]]`.
    #[serde(default)]
    pub relays: Vec<(String, Vec<String>)>,
}

/// What to seal into a group envelope (§4.8.3).
pub struct GroupSeal<'a> {
    pub kind: Kind,
    pub group_uid: [u8; 32],
    pub epoch: u64,
    pub epoch_key: &'a [u8; 32],
    pub hlc_ms: i64,
    pub random_id: i64,
    pub expires_at_ms: i64,
    pub body_json: &'a str,
    pub sender: &'a DeviceKeys,
    pub sender_cert: &'a DeviceCert,
    /// The sending device's ML-DSA key, to add `sender_pq_sig` (§2.4.1).
    pub pq_signer: Option<&'a crate::mldsa::MlDsaKey>,
}

/// Seals a group envelope with a fresh nonce.
pub fn seal_group(s: &GroupSeal<'_>) -> Result<Envelope> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    seal_group_with(s, &nonce)
}

/// Seals with a fixed nonce. For test vectors only.
#[doc(hidden)]
pub fn seal_group_with(s: &GroupSeal<'_>, nonce: &[u8; 12]) -> Result<Envelope> {
    if !matches!(s.kind, Kind::Message | Kind::Edit | Kind::Delete | Kind::Reaction) {
        return Err(Error::Unsupported("group envelope kind"));
    }
    serde_json::from_str::<&serde_json::value::RawValue>(s.body_json)
        .map_err(|_| Error::Malformed("body JSON"))?;
    if !s.body_json.trim_start().starts_with('{') {
        return Err(Error::Malformed("body must be a JSON object"));
    }
    if s.sender.sign_public() != s.sender_cert.device_sign_pub {
        return Err(Error::Malformed("certificate is for another device"));
    }
    let mbox = group_mailbox_tag(&s.group_uid);
    let sig_input =
        signature_input(s.kind, &s.group_uid, &mbox, s.hlc_ms, s.random_id, s.body_json.as_bytes());
    let sig = s.sender.signing_key().sign(&sig_input).to_bytes();
    let inner = crate::envelope::inner_json(s.sender_cert, &sig, s.pq_signer, &sig_input, s.body_json)?;
    let aad = group_aad(s.kind, &s.group_uid, s.hlc_ms, s.random_id, s.expires_at_ms, s.epoch);
    let key = msg_key(s.epoch_key, &s.group_uid, s.epoch, nonce);
    let ct = ChaCha20Poly1305::new(Key::from_slice(key.as_ref()))
        .encrypt(Nonce::from_slice(nonce), Payload { msg: inner.as_bytes(), aad: &aad })
        .map_err(|_| Error::DecryptFailed)?;
    let mut env = Envelope {
        v: 1,
        id: String::new(),
        kind: s.kind.as_str().to_owned(),
        conv_uid: hex::encode(s.group_uid),
        mailbox_tag: hex::encode(mbox),
        hlc_ms: s.hlc_ms,
        random_id: s.random_id,
        expires_at_ms: s.expires_at_ms,
        recipients: Vec::new(),
        payload_nonce: hex::encode(nonce),
        ciphertext: hex::encode(ct),
        group_epoch: Some(s.epoch),
        extra: Default::default(),
    };
    env.id = env.compute_id()?;
    if env.to_json().len() > MAX_ENVELOPE {
        return Err(Error::TooLarge);
    }
    Ok(env)
}

impl Envelope {
    /// The group and epoch of a group envelope, after the structure check (§4.8.3 "Opening" step
    /// 1): the id recomputes and `mailbox_tag` is the group's.
    pub fn group_of(&self) -> Result<Option<([u8; 32], u64)>> {
        let Some(epoch) = self.group_epoch else { return Ok(None) };
        let (kind, conv, mbox) = self.check_structure()?;
        if !matches!(kind, Kind::Message | Kind::Edit | Kind::Delete | Kind::Reaction)
            || !self.recipients.is_empty()
        {
            return Err(Error::Malformed("group envelope kind"));
        }
        if mbox != group_mailbox_tag(&conv) {
            return Err(Error::Malformed("group mailbox tag"));
        }
        Ok(Some((conv, epoch)))
    }

    /// Opens a group envelope with the key of its epoch (§4.8.3 steps 2–3). The caller checks
    /// that the sender's root is a member (step 4).
    pub fn open_group(
        &self,
        epoch_key: &[u8; 32],
        now_ms: i64,
        revocations: &[Revocation],
    ) -> Result<Opened> {
        let (uid, epoch) = self.group_of()?.ok_or(Error::Malformed("not a group envelope"))?;
        let kind = self.kind()?;
        let nonce: [u8; 12] = hex_n(&self.payload_nonce, "payload_nonce")?;
        let ct = hex::decode(&self.ciphertext).map_err(|_| Error::Malformed("ciphertext"))?;
        let aad = group_aad(kind, &uid, self.hlc_ms, self.random_id, self.expires_at_ms, epoch);
        let key = msg_key(epoch_key, &uid, epoch, &nonce);
        let inner = Zeroizing::new(
            ChaCha20Poly1305::new(Key::from_slice(key.as_ref()))
                .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: &aad })
                .map_err(|_| Error::DecryptFailed)?,
        );
        self.finish_open(kind, uid, group_mailbox_tag(&uid), &inner, now_ms, revocations)
    }
}
