//! Offline mail on a relay: contact passes, the registration signature, the `mailbox_helper`
//! note and the relay's mailbox frames. PROTOCOL §9; the frames are veasna-relay's PROTOCOL.md,
//! "Version 2".
//!
//! Nothing here touches the network: `veasna-core` carries these frames on an iroh stream with the
//! ALPN [`RELAY_ALPN`].

use crate::error::{Error, Result};
use crate::identity::{DeviceKeys, PublicKey, RootKey};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// ALPN of the relay's own endpoint.
pub const RELAY_ALPN: &[u8] = b"imcloud/relay/1";
/// The relay protocol version that adds the mailbox.
pub const MAILBOX_VERSION: u32 = 2;
/// The relay protocol version that adds pairing slots (`rendezvous`).
pub const RENDEZVOUS_VERSION: u32 = 3;
/// Most messages one side may pass through a pairing slot.
pub const MAX_RDV_SENDS: usize = 8;
/// Longest `rdv_wait`.
pub const MAX_RDV_WAIT_MS: u64 = 30_000;
/// Largest frame once version 2 is agreed; 16 KiB before.
pub const MAX_FRAME: usize = 1024 * 1024;
pub const MAX_FRAME_V1: usize = 16 * 1024;
/// Most envelopes Lite puts in one `put` (relays take up to 64).
pub const MAX_PUT: usize = 16;
/// Largest envelope a relay keeps.
pub const MAX_MAIL_ENVELOPE: usize = 256 * 1024;
/// Longest `wait`.
pub const MAX_WAIT_MS: u64 = 25_000;
/// Most relay mailboxes a device registers on and tells its contacts about.
pub const MAX_MAILBOXES: usize = 2;

/// HKDF salt of a pass seed.
pub const PASS_SALT: &[u8] = b"imcloud-contact-pass-v1";
/// Signature domain of a pass over an envelope id.
pub const PASS_SIG_DOMAIN: &[u8] = b"imcloud-mailbox-pass-v1\0";
/// Signature domain of a registration.
pub const REGISTER_DOMAIN: &[u8] = b"imcloud-relay-register-v1\0";

/// The pass seed an account gives one contact (§9.1): HKDF-SHA256 with salt [`PASS_SALT`], the
/// account's root seed as key material and the contact's root key as info. Every device that holds
/// the root seed derives the same pass, so nothing needs syncing.
pub fn pass_seed(root: &RootKey, contact_root: &PublicKey) -> Zeroizing<[u8; 32]> {
    let seed = root.seed();
    let hk = Hkdf::<Sha256>::new(Some(PASS_SALT), &seed[..]);
    let mut out = Zeroizing::new([0u8; 32]);
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = hk.expand(contact_root, &mut out[..]);
    out
}

/// The public half of a pass, which the owner registers on its relays.
pub fn pass_public(seed: &[u8; 32]) -> PublicKey {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn pass_msg(env_id: &[u8; 32]) -> Vec<u8> {
    let mut m = PASS_SIG_DOMAIN.to_vec();
    m.extend_from_slice(env_id);
    m
}

/// A sender's signature with the recipient's pass over an envelope id.
pub fn pass_sign(seed: &[u8; 32], env_id: &[u8; 32]) -> [u8; 64] {
    SigningKey::from_bytes(seed).sign(&pass_msg(env_id)).to_bytes()
}

/// Checks a pass signature (what a relay does).
pub fn pass_verify(pass_pub: &PublicKey, env_id: &[u8; 32], sig: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(pass_pub)
        .is_ok_and(|k| k.verify_strict(&pass_msg(env_id), &ed25519_dalek::Signature::from_bytes(sig)).is_ok())
}

/// The device's signature that registers its mailbox on one relay, for one session (§9.2).
pub fn register_sig(dev: &DeviceKeys, relay_id: &PublicKey, challenge: &[u8; 32]) -> [u8; 64] {
    let mut m = REGISTER_DOMAIN.to_vec();
    m.extend_from_slice(relay_id);
    m.extend_from_slice(challenge);
    dev.signing_key().sign(&m).to_bytes()
}

/// Signature domain of a presence lookup (veasna-relay PROTOCOL.md, "Presence").
pub const PRESENCE_LOOKUP_DOMAIN: &[u8] = b"imcloud-presence-lookup-v1\0";

/// A contact's signature with the pass they were given, asking where the owner of `mailbox_tag`
/// is online (PROTOCOL §9.6): over the domain, the tag and `at_ms` (8 bytes, big-endian).
pub fn presence_lookup_sig(seed: &[u8; 32], mailbox_tag: &[u8; 32], at_ms: u64) -> [u8; 64] {
    let mut m = PRESENCE_LOOKUP_DOMAIN.to_vec();
    m.extend_from_slice(mailbox_tag);
    m.extend_from_slice(&at_ms.to_be_bytes());
    SigningKey::from_bytes(seed).sign(&m).to_bytes()
}

/// Signature domain of an online-status beat (PROTOCOL §9.8).
pub const BEAT_DOMAIN: &[u8] = b"veasna-presence-beat-v1\0";

/// What a device says about itself in a beat (PROTOCOL §9.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BeatState {
    /// In use: counts 6 minutes on the relay.
    Active,
    /// Running but not in use (in the background): counts 32 minutes.
    Away,
    /// Closing: ends what the earlier beats said at once.
    Offline,
}

impl BeatState {
    /// The state byte a beat signature covers: active 1, away 2, offline 3.
    pub fn byte(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Away => 2,
            Self::Offline => 3,
        }
    }
}

/// One signed beat (PROTOCOL §9.8): fields in hex, as the relay reads them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Beat {
    pub mailbox: String,
    pub device: String,
    pub state: BeatState,
    pub seq: u64,
    pub at_ms: u64,
    pub sig: String,
}

/// The device's signature on a beat: over the domain, the mailbox tag (32), the device key (32),
/// the state byte, `seq` and `at_ms` (8 bytes big-endian each).
pub fn beat_sig(
    dev: &DeviceKeys,
    mailbox_tag: &[u8; 32],
    state: BeatState,
    seq: u64,
    at_ms: u64,
) -> [u8; 64] {
    let mut m = BEAT_DOMAIN.to_vec();
    m.extend_from_slice(mailbox_tag);
    m.extend_from_slice(&dev.sign_public());
    m.push(state.byte());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(&at_ms.to_be_bytes());
    dev.signing_key().sign(&m).to_bytes()
}

/// A signed beat ready to send.
pub fn beat(dev: &DeviceKeys, mailbox_tag: &[u8; 32], state: BeatState, seq: u64, at_ms: u64) -> Beat {
    Beat {
        mailbox: hex::encode(mailbox_tag),
        device: hex::encode(dev.sign_public()),
        state,
        seq,
        at_ms,
        sig: hex::encode(beat_sig(dev, mailbox_tag, state, seq, at_ms)),
    }
}

/// One question in a `status` frame (PROTOCOL §9.8): signed with the pass the person gave us, as
/// a presence `lookup` is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusAsk {
    pub mailbox: String,
    pub at_ms: u64,
    pub pass_pub: String,
    pub sig: String,
}

/// How a person is, by the relay (PROTOCOL §9.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonState {
    Online,
    Away,
    Offline,
    /// Hidden, unknown, or not for us to see.
    Recently,
}

/// One answer in a `status_list` frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusEntry {
    pub mailbox: String,
    pub state: PersonState,
    /// When they were last online there (0 with `recently`).
    #[serde(default)]
    pub last_seen_ms: u64,
}

/// One device in a `seen` answer (PROTOCOL §9.6).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SeenDevice {
    /// The device's signing key, hex.
    pub device: String,
    /// The iroh endpoint its session came from, hex.
    pub endpoint: String,
    pub last_seen_ms: i64,
    pub caps: Vec<String>,
    /// The relay its endpoint is homed on, as it announced (presence mesh); may be empty.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub home: String,
    /// The relay that has it online (presence mesh); may be empty.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub relay: String,
}

/// One frame: a 4-byte big-endian length, then that many bytes of JSON.
pub fn encode_frame(f: &Frame) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(f).map_err(|_| Error::Malformed("mailbox frame"))?;
    if body.len() > MAX_FRAME {
        return Err(Error::TooLarge);
    }
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

/// Checks a frame header against the limit of the agreed version, before reading the body.
pub fn frame_len(header: [u8; 4], v2: bool) -> Result<usize> {
    let len = u32::from_be_bytes(header) as usize;
    if len > if v2 { MAX_FRAME } else { MAX_FRAME_V1 } {
        return Err(Error::TooLarge);
    }
    Ok(len)
}

/// Reads a frame body. A `t` this version doesn't know reads as [`Frame::Unknown`].
pub fn decode_frame(body: &[u8]) -> Result<Frame> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| Error::Malformed("mailbox frame"))?;
    Ok(serde_json::from_value(v).unwrap_or(Frame::Unknown))
}

/// A pass signature riding with one envelope of a `put`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutPass {
    /// The envelope's id.
    pub id: String,
    pub pass_pub_hex: String,
    pub sig_hex: String,
    /// Optional 16-byte opaque slot tag (32 lowercase hex chars) for latest-wins replacement
    /// per `(mailbox, pass_pub_hex, slot)` when `new.hlc_ms >= old.hlc_ms` (PROTOCOL §9.4).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub slot: String,
}

/// Derives the 16-byte opaque slot tag (32 lowercase hex chars) for a replaceable control
/// envelope under a contact pass: `SHA-256("nokor-slot-v1" || pass_seed || slot_type)[..16]`.
pub fn derive_slot(pass_seed: &[u8; 32], slot_type: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"nokor-slot-v1");
    h.update(pass_seed);
    h.update(slot_type.as_bytes());
    let d = h.finalize();
    hex::encode(&d[..16])
}

/// What became of one envelope of a `put`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PutItem {
    pub id: String,
    pub ok: bool,
    #[serde(default)]
    pub reason: String,
}

impl PutItem {
    /// Taken, or already there (`duplicate`): both mean delivered (§9.4).
    pub fn delivered(&self) -> bool {
        self.ok || self.reason == "duplicate"
    }
}

/// One piece of mail handed to its owner.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MailItem {
    pub seq: u64,
    /// The envelope, as the sender put it. Opened like any other (§4.4).
    pub envelope: serde_json::Value,
}

/// The relay's frames (veasna-relay PROTOCOL.md, versions 1 and 2). Unknown fields are ignored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Frame {
    Hello {
        v: u32,
    },
    Welcome {
        v: u32,
        #[serde(default)]
        features: Vec<String>,
        /// 32 bytes, hex: what a `register` signs (version 2 only).
        #[serde(default)]
        challenge: String,
    },
    Register {
        cert: String,
        sig: String,
        /// Public halves of the passes this mailbox takes mail under, hex.
        passes: Vec<String>,
        /// Who may see this person's online status (§9.8): `public`, `contacts` or `none`.
        /// Empty keeps what the relay has.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        visibility: String,
    },
    Registered {
        mailbox: String,
        #[serde(default)]
        expires_after_ms: i64,
    },
    Put {
        envelopes: Vec<serde_json::Value>,
        passes: Vec<PutPass>,
    },
    PutResult {
        #[serde(default)]
        items: Vec<PutItem>,
    },
    Fetch {
        mailbox: String,
        since_seq: u64,
        ack: Vec<String>,
    },
    Wait {
        mailbox: String,
        since_seq: u64,
        wait_ms: u64,
    },
    Mail {
        #[serde(default)]
        mailbox: String,
        #[serde(default)]
        items: Vec<MailItem>,
        #[serde(default)]
        next_seq: u64,
    },
    Ping {
        n: u64,
    },
    Pong {
        n: u64,
    },
    Error {
        #[serde(default)]
        code: String,
        #[serde(default)]
        message: String,
    },
    /// Relay admin (§9.7): redeem a one-time invite; this endpoint becomes an admin.
    AdminRedeem {
        code: String,
        label: String,
    },
    AdminLinked {
        #[serde(default)]
        admin: Box<crate::relay_admin::AdminInfo>,
        #[serde(default)]
        endpoint_id: String,
        #[serde(default)]
        public_url: String,
        #[serde(default)]
        version: String,
    },
    /// `history`: `none`, `day` or `month`.
    AdminStats {
        history: String,
    },
    AdminStatsOk {
        #[serde(default)]
        stats: Box<crate::relay_admin::AdminStats>,
        #[serde(default)]
        history: Vec<crate::relay_admin::StatsSample>,
    },
    /// One page of mail usage per account; `sort` is one of `relay_admin::USAGE_SORTS`.
    AdminUsage {
        sort: String,
        offset: u32,
        limit: u32,
    },
    AdminUsageOk {
        #[serde(default)]
        total: u64,
        #[serde(default)]
        offset: u32,
        #[serde(default)]
        items: Vec<crate::relay_admin::UsageRow>,
    },
    AdminAudit {
        limit: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_ms: Option<i64>,
    },
    AdminAuditOk {
        #[serde(default)]
        entries: Vec<crate::relay_admin::AuditEntry>,
    },
    AdminAdmins {},
    AdminAdminsOk {
        #[serde(default)]
        admins: Vec<crate::relay_admin::AdminInfo>,
        #[serde(default)]
        blocks: crate::relay_admin::Blocks,
    },
    /// `action` is one of `relay_admin::action::ALL`.
    AdminAction {
        action: String,
        target: String,
        label: String,
    },
    AdminActionOk {
        #[serde(default)]
        action: String,
        #[serde(default)]
        target: String,
        #[serde(default)]
        changed: u64,
        #[serde(default)]
        bytes: u64,
        #[serde(default)]
        invite: String,
    },
    /// Opens a pairing slot (veasna-relay PROTOCOL.md, version 3).
    RdvOpen {},
    RdvSlot {
        slot: u16,
        #[serde(default)]
        expires_secs: u64,
    },
    RdvJoin {
        slot: u16,
    },
    RdvJoined {
        slot: u16,
    },
    RdvSend {
        slot: u16,
        data: String,
    },
    RdvWait {
        slot: u16,
        wait_ms: u64,
        joined: bool,
    },
    RdvData {
        slot: u16,
        #[serde(default)]
        joined: bool,
        #[serde(default)]
        items: Vec<String>,
        /// Why the slot is gone: `done`, `wrong_code`, `cancel`, `timeout`, `left`, `second_join`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        closed: Option<String>,
    },
    RdvClose {
        slot: u16,
        reason: String,
    },
    RdvOk {
        slot: u16,
    },
    /// A person's score stamp (veasna-relay PROTOCOL.md, `reputation`). Anyone may ask.
    RepStamp {
        root: String,
    },
    RepStampOk {
        stamp: String,
    },
    /// A person's honour badge certificates, oldest first.
    RepBadges {
        root: String,
    },
    RepBadgesOk {
        #[serde(default)]
        certs: Vec<String>,
    },
    /// Proof of work for this session (`reputation` writes by people below Trusted).
    RepPow {
        nonce: String,
    },
    RepOk {},
    /// What the holder may see about themselves (needs `register` in this session).
    RepStanding {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
    },
    RepStandingOk {
        standing: RepStanding,
    },
    /// An endorsement with its evidence: the endorser's own stamp and badge certificates.
    RepEndorse {
        e: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        stamp: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        badges: Vec<String>,
    },
    RepResults {
        #[serde(default)]
        results: Vec<String>,
    },
    /// Ask the registrar for a `@@username` (§2.7.3): `sig` over the name request.
    RepName {
        name: String,
        seq: u16,
        kind: u8,
        sig: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
    },
    RepNameOk {
        cert: String,
    },
    /// This device is online here while the session lasts (`presence`, PROTOCOL §9.6).
    Announce {
        mailbox: String,
        caps: Vec<String>,
        /// The relay this device's endpoint is homed on now (presence mesh).
        #[serde(default, skip_serializing_if = "String::is_empty")]
        home: String,
    },
    Announced {
        #[serde(default)]
        mailbox: String,
        #[serde(default)]
        online: bool,
        #[serde(default)]
        ttl_ms: u64,
    },
    /// This device's online status (`presence_beat`, PROTOCOL §9.8).
    Beat {
        beat: Beat,
    },
    /// One result per beat: `ok`, `ignored` (over budget) or `refused`.
    BeatOk {
        #[serde(default)]
        results: Vec<String>,
    },
    /// How these people are (`presence_status`, at most 64).
    Status {
        items: Vec<StatusAsk>,
    },
    StatusList {
        #[serde(default)]
        items: Vec<StatusEntry>,
    },
    /// Which devices of `mailbox` are online, asked with the pass its owner gave us.
    Lookup {
        mailbox: String,
        at_ms: u64,
        pass_pub: String,
        sig: String,
    },
    Seen {
        #[serde(default)]
        mailbox: String,
        #[serde(default)]
        devices: Vec<SeenDevice>,
    },
    /// Signed records for the relay to check and keep (`reputation`): name witnesses, directory
    /// profiles (with the thumbnail in `extra`), and, with `recalc`, all the holder's evidence.
    RepSubmit {
        recs: Vec<RepRec>,
        #[serde(default)]
        recalc: bool,
    },
    /// A person's name certificate and its witnesses.
    RepCert {
        root: String,
    },
    RepCertOk {
        #[serde(default)]
        cert: String,
        #[serde(default)]
        witnesses: Vec<String>,
    },
    /// The member directory: an exact `@@name`.
    RepLookup {
        name: String,
    },
    /// The member directory: a search (≥ 3 characters; a leading `@@` searches names only).
    RepSearch {
        q: String,
    },
    RepDir {
        #[serde(default)]
        results: Vec<DirEntry>,
    },
    /// A public thumbnail by its SHA-256.
    RepThumb {
        sha: String,
    },
    RepThumbOk {
        #[serde(default)]
        data: String,
    },
    /// The device vote: take or keep this identity's task lease (§2.7.5).
    RepLease {
        rank: u8,
    },
    RepLeaseOk {
        #[serde(default)]
        device: String,
        #[serde(default)]
        until: i64,
        #[serde(default)]
        mine: bool,
    },
    /// Publish a P2P sticker pack (`stickers`, §5.6.3).
    StkPut {
        doc: String,
        cert: String,
        sig: String,
    },
    StkPutOk {
        #[serde(default)]
        missing: Vec<String>,
        #[serde(default)]
        claims: Vec<String>,
    },
    /// One file of a pack, hex.
    StkFile {
        sha256: String,
        data: String,
    },
    StkRemove {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        root: String,
        pack: String,
    },
    StkOk {},
    /// A frame this version doesn't know (another feature of the relay). Never sent.
    #[serde(skip_serializing)]
    Unknown,
}

/// One record in a `rep_submit`, hex.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepRec {
    pub rec: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub extra: String,
}

/// One person in a directory answer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DirEntry {
    pub root: String,
    pub name: String,
    pub level: u8,
    pub display: String,
    /// SHA-256 of their public thumbnail, hex; empty when none.
    pub thumb: String,
}

/// What a relay tells the holder about their own reputation (`rep_standing_ok`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepStanding {
    pub score: u32,
    pub level: u8,
    pub badges: u32,
    pub flagged: bool,
    /// Endorsements received: `(record hex, weight)`.
    pub endorsements: Vec<(String, u32)>,
    pub grants: u32,
    /// Endorsements left to give in these 30 days (`None`: no limit, or can't endorse).
    pub endorsements_left: Option<u32>,
    pub can_endorse: bool,
    pub name: Option<String>,
    pub name_cert: Option<String>,
    pub witnesses: Vec<String>,
    /// What name the holder may ask for now: `first`, `change`, `repick` or empty.
    pub may_pick: String,
    /// The `seq` the next name request must carry.
    pub next_name_seq: u16,
}

/// One relay mailbox: where to put mail for its owner (§9.3).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MailboxAddr {
    pub relay_url: String,
    pub endpoint_id_hex: String,
}

/// The `mailbox_helper` note (§9.3): where my offline mail waits, and (in this contact's copy only)
/// the pass that lets them leave it. The empty helper fields are used by other apps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxHelper {
    #[serde(default)]
    pub agent_pub_hex: String,
    #[serde(default)]
    pub node_id_hex: String,
    #[serde(default)]
    pub relay_url: String,
    #[serde(default)]
    pub updated_ms: i64,
    #[serde(default)]
    pub relay_mailboxes: Vec<MailboxAddr>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pass_hex: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_unknown_frames_are_kept_apart() {
        let f = Frame::Put {
            envelopes: vec![serde_json::json!({"id": "00", "mailbox_tag": "11"})],
            passes: vec![PutPass {
                id: "00".into(),
                pass_pub_hex: "aa".into(),
                sig_hex: "bb".into(),
                slot: String::new(),
            }],
        };
        let bytes = encode_frame(&f).expect("encode");
        let len = frame_len(bytes[..4].try_into().expect("4"), true).expect("len");
        assert_eq!(len, bytes.len() - 4);
        assert_eq!(decode_frame(&bytes[4..]).expect("decode"), f);
        assert_eq!(decode_frame(br#"{"t":"intro_ticket","x":1}"#).expect("decode"), Frame::Unknown);
        assert!(decode_frame(b"[1]").is_ok());
        assert!(frame_len((MAX_FRAME_V1 as u32 + 1).to_be_bytes(), false).is_err());
        let w =
            decode_frame(br#"{"t":"welcome","v":2,"features":["mailbox"],"challenge":"ab","ping_secs":25}"#);
        assert!(matches!(w, Ok(Frame::Welcome { v: 2, .. })));
        assert_eq!(encode_frame(&Frame::RdvOpen {}).expect("open")[4..], *br#"{"t":"rdv_open"}"#);
        let d =
            decode_frame(br#"{"t":"rdv_data","slot":482,"joined":true,"items":["QQ=="],"closed":"done"}"#);
        assert!(
            matches!(d, Ok(Frame::RdvData { slot: 482, joined: true, ref closed, .. }) if closed.as_deref() == Some("done"))
        );
    }

    #[test]
    fn a_pass_signs_envelope_ids_for_one_contact() {
        let root = RootKey::from_seed(&[1; 32]);
        let seed = pass_seed(&root, &[2; 32]);
        assert_ne!(*seed, *pass_seed(&root, &[3; 32]));
        let sig = pass_sign(&seed, &[9; 32]);
        assert!(pass_verify(&pass_public(&seed), &[9; 32], &sig));
        assert!(!pass_verify(&pass_public(&seed), &[8; 32], &sig));
    }
}
