//! `veasna-core`: the Veasna Messenger Lite engine.
//!
//! [`Core`] holds one account: its keys, contacts, messages and outbox, in an encrypted store.
//! It is transport-agnostic: [`Core::receive`] takes envelopes from any route, and
//! [`Core::due`] hands out what is waiting for each device. The `net` module (next milestone)
//! carries them over iroh; tests carry them by hand.
//!
//! Time is always passed in (`now_ms`), so the engine is deterministic under test.

pub mod albums;
mod endorse;
mod error;
pub mod files;
mod history;
mod lanaddr;
pub mod link_preview;
pub mod loopback;
pub mod media;
pub mod mute;
mod names;
pub mod nearby;
pub mod net;
mod own;
mod people;
mod pins;
mod wallpaper;
pub use names::{DirSettings, NameView};
pub use veasna_proto::body::resample_waveform;
mod group_admin;
mod groups;
mod pq;
mod pqsig;
pub mod quickdrop;
pub mod relay_admin;
pub mod relays;
pub mod status;
pub mod sticker_maker;
pub mod stickers;
mod store;
mod voice;
pub use group_admin::GroupInviteView;
pub use groups::{Group, GroupMember};
pub use pq::PqStatus;

pub use endorse::{EndorseState, Received};
pub use error::{Error, Result};
pub use own::OwnDevice;
pub use people::{AvatarChange, Person, Reputation};
pub use store::Store;

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use veasna_proto::blob;
use veasna_proto::body::{BlobRef, Body, ContactAccept, ContactRequest, DeliveryItem, DeliveryReport};
use veasna_proto::envelope::{self, Envelope, Kind, Seal};
use veasna_proto::identity::{
    DAY_MS, DeviceCert, DeviceKeys, PublicKey, Revocation, RootKey, dm_conv_uid, mailbox_tag, phrase_to_seed,
};
use veasna_proto::mailbox::{self, MailboxAddr, MailboxHelper};
use veasna_proto::{card, identity};
use zeroize::Zeroizing;

/// Longest contact request note, in characters (PROTOCOL §3.3).
pub const MAX_REQUEST_NOTE: usize = 200;
/// Items in one delivery report note (PROTOCOL §4.5).
pub const MAX_REPORT_ITEMS: usize = 200;
/// How long an outgoing envelope is retried (ARCHITECTURE.md §5).
pub const OUTBOX_TTL_MS: i64 = 30 * DAY_MS;
/// An unanswered contact request goes again after an hour, then 2, 4 … hours, at most a day apart.
pub const REQUEST_RESEND_FIRST_MS: i64 = 3_600_000;
/// … for this long after we first asked.
pub const REQUEST_RESEND_FOR_MS: i64 = 30 * DAY_MS;

/// A contact request of ours that has no answer yet.
#[derive(serde::Serialize, serde::Deserialize)]
struct RequestOut {
    note: String,
    first_ms: i64,
    at_ms: i64,
    tries: u32,
    relays: Vec<String>,
}

/// Where a contact stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactState {
    /// We sent a request and wait for their accept.
    RequestedOut,
    /// They sent a request and wait for ours.
    RequestedIn,
    /// Both sides agreed: messages flow.
    Approved,
    /// Nothing from them is accepted.
    Blocked,
}

impl ContactState {
    fn as_str(self) -> &'static str {
        match self {
            ContactState::RequestedOut => "requested_out",
            ContactState::RequestedIn => "requested_in",
            ContactState::Approved => "approved",
            ContactState::Blocked => "blocked",
        }
    }
    fn parse(s: &str) -> Self {
        match s {
            "requested_out" => ContactState::RequestedOut,
            "requested_in" => ContactState::RequestedIn,
            "approved" => ContactState::Approved,
            _ => ContactState::Blocked,
        }
    }
}

/// A contact as the UI shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub root_hex: String,
    pub name: String,
    pub state: ContactState,
    /// The note of their pending request, if any.
    pub note: String,
    pub fingerprint: String,
    pub safety_number: String,
    /// Their messages after our read mark.
    pub unread: u32,
    /// SHA-256 of their picture's blob, if they sent one (changes with the picture).
    pub avatar: Option<String>,
    /// Their badges (§2.6), 0 for none.
    pub badges: u32,
    /// Notifications for this chat are muted until then (ms, §7.1.2); 0: not muted. The time may
    /// have passed (the mute ran out).
    #[serde(default)]
    pub muted_until_ms: i64,
}

/// A chat message as the UI shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: i64,
    pub env_id: String,
    pub random_id: i64,
    pub outgoing: bool,
    pub hlc_ms: i64,
    pub text: String,
    /// The local id of the message this one answers, when it is on this device. (The wire
    /// carries that message's `random_id`, PROTOCOL §4.5.)
    pub reply_to_id: Option<i64>,
    pub edited: bool,
    pub deleted: bool,
    /// Reached at least one of the other side's devices.
    pub delivered: bool,
    /// The other side read it (their `read_up_to_ms`, §4.5). Outgoing messages only; for a file
    /// message, only once it is also `delivered` (the whole file arrived).
    pub read: bool,
    /// `(emoji, sender root hex)`.
    pub reactions: Vec<(String, String)>,
    /// The attached file, if any (PROTOCOL §5).
    pub file: Option<FileInfo>,
    /// A voice message: its file is the recording (§5.1).
    pub voice: Option<VoiceInfo>,
    /// A voice message was played: by the other side for our own, by us (on any own device) for
    /// theirs (§5.1).
    pub listened: bool,
    /// Who sent it (the contact, us, or in a group any member).
    pub sender_hex: String,
    /// The name the sender put on it (`sender_name`), for group members who aren't contacts.
    pub sender_name: String,
    /// The `id` of the album's first item when this photo or video is part of an album, else 0
    /// (worked out locally by [`albums::mark_albums`], never sent).
    #[serde(default)]
    pub album_id: i64,
    /// A sticker message: the checked reference; its `text` is the sticker's emoji (§5.6).
    #[serde(default)]
    pub sticker: Option<veasna_proto::sticker::Sticker>,
}

/// What a voice message adds to its file (§5.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceInfo {
    pub duration_ms: u64,
    /// 100 loudness samples of 0..=31.
    pub waveform: Vec<u8>,
}

/// A message found by [`Core::search`], with the chat it is in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub root_hex: String,
    /// The contact's name.
    pub name: String,
    pub message: Message,
}

/// A file attached to a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub file_name: String,
    pub mime_type: String,
    /// Size of the file itself (not of its encrypted blob).
    pub size: u64,
    pub sha256_hex: String,
    /// Every encrypted blob of the file is on this device, so [`Core::file_bytes`] can open it.
    pub available: bool,
    /// A file over 32 MiB, sent in parts (PROTOCOL §5.3).
    pub multi_part: bool,
    /// Parts on this device and parts in all (1 and 1 for a one-blob file), for progress.
    #[serde(default)]
    pub parts_here: u32,
    #[serde(default)]
    pub parts_total: u32,
    /// What the chat can show before the file is here (PROTOCOL §5.4), for photos and videos.
    #[serde(default)]
    pub preview: Option<media::PreviewInfo>,
}

/// What an incoming envelope changed, for the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Already had it (another route got it here first).
    Duplicate,
    /// A note this version does not act on, or a no-op.
    Ignored,
    ContactRequest {
        root_hex: String,
        name: String,
        note: String,
    },
    ContactAccepted {
        root_hex: String,
    },
    MessageAdded {
        contact_hex: String,
        message_id: i64,
    },
    MessageUpdated {
        contact_hex: String,
        env_id: String,
    },
    /// The file of a message arrived.
    FileReady {
        contact_hex: String,
        message_id: i64,
    },
    /// A newer signed relay list arrived (§10). Restart the device to use it.
    RelaysChanged,
    /// The contact read our messages, or (`by_me`) we read theirs on another device.
    MessagesRead {
        contact_hex: String,
        by_me: bool,
    },
    /// A name or picture changed (a contact's, or ours from another device).
    ProfileChanged {
        root_hex: String,
    },
    /// Someone's badges or reputation changed.
    BadgesChanged {
        root_hex: String,
    },
    /// Contacts changed on another device of this account (§7.1).
    ContactsChanged,
    /// Another own device passed on a relay admin invite for this one (§9.7.1): the node
    /// redeems it.
    RelayAdminInvited,
    /// This device became an admin of a relay through another own device (§9.7.1).
    RelayAdminLinked,
    /// A device of this account or of a contact was added or revoked (§4.7).
    DevicesChanged {
        root_hex: String,
    },
    /// An own device filled in older chat history (§7.2): reload chats, don't notify.
    HistoryAdded {
        count: u32,
    },
    /// A group was created, got a new key, member list or title, or we left it (§4.8).
    GroupChanged {
        group_hex: String,
    },
    /// An approved contact invites this account into a group (§4.8.8): ask to accept or decline.
    GroupInvite {
        group_hex: String,
        from_hex: String,
        title: String,
    },
}

/// Envelopes waiting for one device.
#[derive(Clone, Debug)]
pub struct Outgoing {
    pub device_sign_pub: PublicKey,
    pub root: PublicKey,
    pub envelopes: Vec<Envelope>,
}

/// A contact's relay mailboxes and the pass they gave us.
pub type ContactMailboxes = (Vec<MailboxAddr>, Zeroizing<[u8; 32]>);

/// Envelopes for one contact that its devices could not take directly: leave them in one of its
/// relay mailboxes (PROTOCOL §9.4).
#[derive(Clone, Debug)]
pub struct MailOut {
    pub root: PublicKey,
    pub mailboxes: Vec<MailboxAddr>,
    pub pass_seed: Zeroizing<[u8; 32]>,
    pub envelopes: Vec<Envelope>,
}

/// One account on one device.
pub struct Core {
    store: Store,
    root: RootKey,
    dev: DeviceKeys,
    cert: DeviceCert,
    name: String,
    /// This device's ML-DSA key (§2.4.1): it signs every envelope.
    pq_sign: veasna_proto::mldsa::MlDsaKey,
}

fn key32(v: &[u8]) -> Result<[u8; 32]> {
    v.try_into().map_err(|_| Error::Invalid("stored key length"))
}

impl Core {
    // -----------------------------------------------------------------------------------------
    // Account

    /// Creates a new account with a new root key and this device's keys.
    pub fn create(store: Store, name: &str, now_ms: i64) -> Result<Self> {
        Self::init(store, RootKey::generate(), name, now_ms)
    }

    /// Restores an account from its 24 words. This device gets new device keys and a new
    /// certificate; the root (who you are) is the same.
    pub fn restore(store: Store, phrase: &str, name: &str, now_ms: i64) -> Result<Self> {
        let seed = phrase_to_seed(phrase)?;
        Self::init(store, RootKey::from_seed(&seed), name, now_ms)
    }

    fn init(store: Store, root: RootKey, name: &str, now_ms: i64) -> Result<Self> {
        if store.meta("root_seed")?.is_some() {
            return Err(Error::AccountExists);
        }
        if name.len() > card::MAX_NAME {
            return Err(Error::Invalid("name is longer than 64 bytes"));
        }
        let dev = DeviceKeys::generate();
        let cert =
            DeviceCert::issue(&root, dev.sign_public(), dev.enc_public(), 1, now_ms, now_ms + 365 * DAY_MS);
        Self::init_with(store, root, dev, cert, name)
    }

    /// Makes this device part of the account another device granted it (§8). `dev` are the keys
    /// this device sent in its link request.
    pub fn from_link(
        store: Store,
        grant: &veasna_proto::link::LinkGrant,
        dev: DeviceKeys,
        now_ms: i64,
    ) -> Result<Self> {
        let (root, cert) = grant.check(&dev.sign_public(), &dev.enc_public(), now_ms)?;
        let name = if grant.name.len() > card::MAX_NAME { "" } else { grant.name.as_str() };
        let core = Self::init_with(store, root, dev, cert, name)?;
        core.store.set_meta("linked_at", &now_ms.to_be_bytes())?;
        Ok(core)
    }

    /// Approves a link request (§8): signs a certificate for the new device and gives it the
    /// account. Call only after the user compared the 4 emoji and said yes.
    pub fn grant_link(
        &mut self,
        req: &veasna_proto::link::LinkRequest,
        now_ms: i64,
    ) -> Result<veasna_proto::link::LinkGrant> {
        let (grant, cert) = veasna_proto::link::LinkGrant::issue(&self.root, req, &self.name, now_ms)?;
        self.store_cert(&cert)?;
        Ok(grant)
    }

    fn init_with(store: Store, root: RootKey, dev: DeviceKeys, cert: DeviceCert, name: &str) -> Result<Self> {
        if store.meta("root_seed")?.is_some() {
            return Err(Error::AccountExists);
        }
        let tx = store.db.unchecked_transaction()?;
        store.set_meta("root_seed", root.seed().as_ref())?;
        store.set_meta("sign_seed", dev.sign_seed().as_ref())?;
        store.set_meta("enc_secret", dev.enc_secret().as_ref())?;
        store.set_meta("cert", &cert.to_bytes())?;
        store.set_meta("name", name.as_bytes())?;
        tx.commit()?;
        let pq_sign = veasna_proto::mldsa::MlDsaKey::device(&dev);
        let core = Self { store, root, dev, cert, name: name.into(), pq_sign };
        core.store_cert(&core.cert)?;
        core.pin_own_pq_root()?;
        Ok(core)
    }

    /// Opens the account kept in `store`.
    pub fn load(store: Store) -> Result<Self> {
        let get = |k: &str| store.meta(k)?.ok_or(Error::NoAccount);
        let root = RootKey::from_seed(&key32(&Zeroizing::new(get("root_seed")?))?);
        let dev = DeviceKeys::from_secrets(
            &key32(&Zeroizing::new(get("sign_seed")?))?,
            &key32(&Zeroizing::new(get("enc_secret")?))?,
        );
        let cert = DeviceCert::parse(&get("cert")?)?;
        let name = String::from_utf8(get("name")?).unwrap_or_default();
        let pq_sign = veasna_proto::mldsa::MlDsaKey::device(&dev);
        let core = Self { store, root, dev, cert, name, pq_sign };
        core.pin_own_pq_root()?;
        Ok(core)
    }

    /// The account's 24 words. Show them only when the user asks to back up.
    pub fn phrase(&self) -> Zeroizing<String> {
        self.root.phrase()
    }

    /// The account-sync key (§7.1), derived from the root seed.
    fn sync_keys(&self) -> DeviceKeys {
        self.root.account_sync_keys()
    }

    /// Who this account is.
    pub fn root(&self) -> PublicKey {
        self.root.public()
    }

    /// This device's certificate.
    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// This device's signing seed: the iroh endpoint secret key (PROTOCOL §6.1).
    pub fn endpoint_secret(&self) -> Zeroizing<[u8; 32]> {
        self.dev.sign_seed()
    }

    /// The display name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The identity fingerprint people compare.
    pub fn fingerprint(&self) -> String {
        identity::identity_fingerprint(&self.root())
    }

    /// A compact (v2) contact link for this device, with an optional home relay and public
    /// addresses (private ones are left out, PROTOCOL §7.3).
    pub fn card_link(&self, relay: &str, addrs: &[SocketAddr], now_ms: i64) -> Result<String> {
        let raw = card::build_v2(&self.name, &self.cert, &self.dev, relay, addrs, now_ms / 1000)?;
        Ok(card::to_link(&raw))
    }

    /// [`Core::card_link`] naming up to two relays, the home relay first (§3.1 tag 0x03). The
    /// first one also goes in tag 0x02 for older readers.
    pub fn card_link_relays(&self, relays: &[String], addrs: &[SocketAddr], now_ms: i64) -> Result<String> {
        let first = relays.first().map(String::as_str).unwrap_or("");
        let two = if relays.len() > 1 { relays } else { &[] };
        let raw = card::build_v2_relays(&self.name, &self.cert, &self.dev, first, addrs, two, now_ms / 1000)?;
        Ok(card::to_link(&raw))
    }

    // -----------------------------------------------------------------------------------------
    // Devices and certificates

    fn revocations(&self, root: &PublicKey) -> Result<Vec<Revocation>> {
        let mut st = self.store.db.prepare("SELECT raw FROM revocations WHERE root = ?1")?;
        let rows = st.query_map(params![&root[..]], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|raw| Revocation::verify(&raw).ok()).collect())
    }

    /// Keeps a verified certificate; a higher `seq` for the same device replaces a lower one.
    fn store_cert(&self, c: &DeviceCert) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO devices (device_sign, root, cert, seq) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(device_sign) DO UPDATE SET cert = ?3, seq = ?4 WHERE ?4 > devices.seq AND devices.root = ?2",
            params![&c.device_sign_pub[..], &c.user_root_pub[..], &c.to_bytes()[..], c.seq as i64],
        )?;
        Ok(())
    }

    /// Verifies certificates sent by `root` (in a card, request or hello) and keeps the valid ones.
    pub fn import_certs(&self, root: &PublicKey, certs_hex: &[String], now_ms: i64) -> Result<usize> {
        let revs = self.revocations(root)?;
        let mut n = 0;
        for h in certs_hex {
            if let Ok(c) = DeviceCert::verify_hex(h, now_ms, &revs)
                && &c.user_root_pub == root
            {
                self.store_cert(&c)?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// The valid devices of an account, as known to us.
    pub fn devices_of(&self, root: &PublicKey, now_ms: i64) -> Result<Vec<DeviceCert>> {
        let revs = self.revocations(root)?;
        let mut st = self.store.db.prepare("SELECT cert FROM devices WHERE root = ?1")?;
        let rows = st.query_map(params![&root[..]], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows
            .filter_map(|r| r.ok())
            .filter_map(|raw| DeviceCert::verify(&raw, now_ms, &revs).ok())
            .collect())
    }

    /// The certificate of a device we know, if it is valid now.
    pub fn known_device(&self, device_sign: &PublicKey, now_ms: i64) -> Result<Option<DeviceCert>> {
        let raw: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT cert FROM devices WHERE device_sign = ?1", params![&device_sign[..]], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(raw) = raw else { return Ok(None) };
        let c = DeviceCert::parse(&raw)?;
        Ok(DeviceCert::verify(&raw, now_ms, &self.revocations(&c.user_root_pub)?).ok())
    }

    // -----------------------------------------------------------------------------------------
    // Contacts

    fn contact_state(&self, root: &PublicKey) -> Result<Option<ContactState>> {
        Ok(self
            .store
            .db
            .query_row("SELECT state FROM contacts WHERE root = ?1", params![&root[..]], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .map(|s| ContactState::parse(&s)))
    }

    fn upsert_contact(
        &self,
        root: &PublicKey,
        name: Option<&str>,
        state: ContactState,
        note: &str,
        now_ms: i64,
    ) -> Result<()> {
        let conv = dm_conv_uid(&self.root(), root);
        self.store.db.execute("DELETE FROM unblocked WHERE root = ?1", params![&root[..]])?;
        self.store.db.execute(
            "INSERT INTO contacts (root, conv, name, state, note, updated_ms, sync_ms, approved_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, CASE WHEN ?4 = 'approved' THEN ?6 ELSE 0 END)
             ON CONFLICT(root) DO UPDATE SET name = CASE WHEN ?3 = '' THEN name ELSE ?3 END,
                 state = ?4, note = ?5, updated_ms = ?6, sync_ms = ?6,
                 approved_ms = CASE WHEN ?4 != 'approved' THEN 0 WHEN approved_ms = 0 THEN ?6 ELSE approved_ms END",
            params![&root[..], &conv[..], name.unwrap_or(""), state.as_str(), note, now_ms],
        )?;
        Ok(())
    }

    /// Every contact, requests included.
    pub fn contacts(&self) -> Result<Vec<Contact>> {
        let me = self.root();
        let mut st =
            self.store.db.prepare("SELECT root, name, state, note FROM contacts ORDER BY updated_ms DESC")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (root, name, state, note) = row?;
            let root = key32(&root)?;
            out.push(Contact {
                root_hex: hex::encode(root),
                name,
                state: ContactState::parse(&state),
                note,
                fingerprint: identity::identity_fingerprint(&root),
                safety_number: identity::safety_number(&me, &root),
                unread: self.unread_count(&root)?,
                avatar: self.person(&root, 0).ok().and_then(|p| p.avatar),
                badges: self.badges(&root)?,
                muted_until_ms: self.muted_until(&root)?,
            });
        }
        Ok(out)
    }

    /// Adds someone from their contact link and sends them a contact request (PROTOCOL §3.3).
    /// Returns their root.
    pub fn add_contact(&mut self, link: &str, note: &str, now_ms: i64) -> Result<PublicKey> {
        if note.chars().count() > MAX_REQUEST_NOTE {
            return Err(Error::Invalid("note is longer than 200 characters"));
        }
        let c = card::parse_link(link, now_ms)?;
        self.add_card(c, note, now_ms)
    }

    /// Adds someone this device just swapped a pairing code with (PROTOCOL §3.2): a contact at
    /// once, with nothing to wait for, because the code proves both people agreed. Our request
    /// still goes, once: it tells their app, and unlocks one that waits for us (they approved us
    /// long ago, or an older app that only asks). At most one accept comes back, and an accept is
    /// never answered. Someone blocked here stays blocked.
    pub fn add_paired(&mut self, link: &str, now_ms: i64) -> Result<PublicKey> {
        let c = card::parse_link(link, now_ms)?;
        let (root, name) = (c.root_pub, c.name.clone());
        let before = self.contact_state(&root)?;
        self.add_card(c, "", now_ms)?;
        match before {
            // `add_card` answered their request: approved, accept sent.
            Some(ContactState::RequestedIn) => return Ok(root),
            // `add_card` did nothing: a new code repairs a contact whose app still waits for us.
            Some(ContactState::Approved) => self.send_request(&root, "", now_ms)?,
            _ => self.upsert_contact(&root, Some(&name), ContactState::Approved, "", now_ms)?,
        }
        self.welcome_notes(&root, now_ms)?;
        Ok(root)
    }

    /// Adds the person of a verified card and asks them to chat (§3.3).
    pub(crate) fn add_card(&mut self, c: card::Card, note: &str, now_ms: i64) -> Result<PublicKey> {
        if note.chars().count() > MAX_REQUEST_NOTE {
            return Err(Error::Invalid("note is longer than 200 characters"));
        }
        if c.root_pub == self.root() {
            return Err(Error::Invalid("that is your own card"));
        }
        for cert in &c.certs {
            self.store_cert(cert)?;
        }
        let hints = serde_json::to_string(
            &c.hints
                .iter()
                .map(|h| {
                    (
                        hex::encode(h.device_sign_pub),
                        &h.relay,
                        h.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                        h.relay_urls(),
                    )
                })
                .collect::<Vec<_>>(),
        )
        .unwrap_or_default();
        match self.contact_state(&c.root_pub)? {
            Some(ContactState::Blocked) => return Err(Error::Blocked),
            Some(ContactState::Approved) => return Ok(c.root_pub),
            // They asked first: adding them back is the accept.
            Some(ContactState::RequestedIn) => {
                self.accept_contact(&c.root_pub, now_ms)?;
                return Ok(c.root_pub);
            }
            _ => {}
        }
        self.upsert_contact(&c.root_pub, Some(&c.name), ContactState::RequestedOut, "", now_ms)?;
        self.store
            .db
            .execute("UPDATE contacts SET hints = ?2 WHERE root = ?1", params![&c.root_pub[..], hints])?;
        self.send_request(&c.root_pub, note, now_ms)?;
        self.note_request_sent(&c.root_pub, note, now_ms, 0, now_ms)?;
        Ok(c.root_pub)
    }

    fn send_request(&mut self, to: &PublicKey, note: &str, now_ms: i64) -> Result<()> {
        let body = Body::note(|b| {
            b.contact_request = Some(ContactRequest {
                note: note.into(),
                certs_hex: vec![hex::encode(self.cert.to_bytes())],
            });
            b.sender_name = Some(self.name.clone()).filter(|n| !n.is_empty());
        });
        self.send(to, Kind::Edit, &body, false, now_ms)?;
        Ok(())
    }

    /// Remembers that we asked someone to chat: the note, when, how often, and the relays we could
    /// be reached through then, so the request can go again (see [`Core::resend_requests`]).
    fn note_request_sent(
        &self,
        to: &PublicKey,
        note: &str,
        first_ms: i64,
        tries: u32,
        now_ms: i64,
    ) -> Result<()> {
        let rec =
            RequestOut { note: note.to_string(), first_ms, at_ms: now_ms, tries, relays: self.own_relays()? };
        let v = serde_json::to_vec(&rec).unwrap_or_default();
        self.store.set_meta(&format!("request_out:{}", hex::encode(to)), &v)
    }

    /// Sends our contact requests again that may never have been answered (PROTOCOL §3.3): when
    /// we can be reached through other relays than when we asked (we were offline, so their
    /// answer had no way back), else after 1, 2, 4 … hours, at most a day apart, for 30 days from the first time.
    /// Never while the request is still waiting to leave. Returns how many went again.
    pub fn resend_requests(&mut self, now_ms: i64) -> Result<usize> {
        let waiting: Vec<Vec<u8>> = {
            let mut st = self.store.db.prepare("SELECT root FROM contacts WHERE state = ?1")?;
            st.query_map(params![ContactState::RequestedOut.as_str()], |r| r.get(0))?
                .filter_map(|r| r.ok())
                .collect()
        };
        let relays = self.own_relays()?;
        let mut sent = 0;
        for root in waiting {
            let Ok(root) = key32(&root) else { continue };
            let key = format!("request_out:{}", hex::encode(root));
            // Asked before this was kept: start counting from now.
            let Some(rec) =
                self.store.meta(&key)?.and_then(|v| serde_json::from_slice::<RequestOut>(&v).ok())
            else {
                self.note_request_sent(&root, "", now_ms, 0, now_ms)?;
                continue;
            };
            if now_ms - rec.first_ms > REQUEST_RESEND_FOR_MS {
                continue;
            }
            let queued: bool = self.store.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox WHERE root = ?1)",
                params![&root[..]],
                |r| r.get(0),
            )?;
            if queued {
                continue;
            }
            let reachable_anew = !relays.is_empty() && relays != rec.relays;
            let wait = (REQUEST_RESEND_FIRST_MS << rec.tries.min(5)).min(DAY_MS);
            if !reachable_anew && now_ms - rec.at_ms < wait {
                continue;
            }
            self.send_request(&root, &rec.note, now_ms)?;
            self.note_request_sent(&root, &rec.note, rec.first_ms, rec.tries.saturating_add(1), now_ms)?;
            sent += 1;
        }
        Ok(sent)
    }

    /// Accepts a pending contact request.
    pub fn accept_contact(&mut self, root: &PublicKey, now_ms: i64) -> Result<()> {
        if self.contact_state(root)? != Some(ContactState::RequestedIn) {
            return Err(Error::NotAContact);
        }
        self.upsert_contact(root, None, ContactState::Approved, "", now_ms)?;
        let body = Body::note(|b| {
            b.contact_accept = Some(ContactAccept { certs_hex: vec![hex::encode(self.cert.to_bytes())] })
        });
        self.send(root, Kind::Edit, &body, false, now_ms)?;
        self.welcome_notes(root, now_ms)?;
        Ok(())
    }

    /// Blocks someone: nothing from them is accepted, and nothing waits for them any more.
    pub fn block(&mut self, root: &PublicKey, now_ms: i64) -> Result<()> {
        self.upsert_contact(root, None, ContactState::Blocked, "", now_ms)?;
        self.store.db.execute("DELETE FROM outbox WHERE root = ?1", params![&root[..]])?;
        Ok(())
    }

    /// Unblocks a person: they are no longer a contact, and may send a new request. The chat
    /// stays. Our other devices unblock them too (§7.1).
    pub fn unblock(&mut self, root: &PublicKey, now_ms: i64) -> Result<()> {
        if self.contact_state(root)? != Some(ContactState::Blocked) {
            return Err(Error::Invalid("not blocked"));
        }
        let tx = self.store.db.unchecked_transaction()?;
        tx.execute("DELETE FROM contacts WHERE root = ?1", params![&root[..]])?;
        tx.execute(
            "INSERT OR REPLACE INTO unblocked (root, at_ms) VALUES (?1, ?2)",
            params![&root[..], now_ms],
        )?;
        tx.commit()?;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Sending

    fn next_hlc(&self, now_ms: i64) -> Result<i64> {
        let last =
            self.store.meta("hlc")?.and_then(|v| v.try_into().ok()).map(i64::from_be_bytes).unwrap_or(0);
        let hlc = now_ms.max(last + 1);
        self.store.set_meta("hlc", &hlc.to_be_bytes())?;
        Ok(hlc)
    }

    /// Seals `body` to every valid device of `to` and every other device of ours, keeps it, and
    /// queues it for each of those devices.
    fn send(
        &mut self,
        to: &PublicKey,
        kind: Kind,
        body: &Body,
        chat_item: bool,
        now_ms: i64,
    ) -> Result<Envelope> {
        self.send_with(to, kind, body, chat_item, envelope::DEFAULT_TTL_MS, now_ms)
    }

    /// A 1:1 note that lives `ttl_ms` (§4.8.8 invites live 7 days).
    pub(crate) fn send_ttl(
        &mut self,
        to: &PublicKey,
        kind: Kind,
        body: &Body,
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<Envelope> {
        self.send_with(to, kind, body, false, ttl_ms, now_ms)
    }

    fn send_with(
        &mut self,
        to: &PublicKey,
        kind: Kind,
        body: &Body,
        chat_item: bool,
        ttl_ms: i64,
        now_ms: i64,
    ) -> Result<Envelope> {
        if self.is_group(to)? {
            return self.send_group(to, kind, body, chat_item, now_ms);
        }
        let me = self.root();
        let theirs = self.devices_of(to, now_ms)?;
        let mine: Vec<DeviceCert> = self
            .devices_of(&me, now_ms)?
            .into_iter()
            .filter(|c| c.device_sign_pub != self.cert.device_sign_pub)
            .collect();
        if theirs.is_empty() {
            return Err(Error::NotAContact);
        }
        let mut enc: Vec<PublicKey> = theirs.iter().map(|c| c.device_enc_pub).collect();
        enc.extend(mine.iter().map(|c| c.device_enc_pub));
        enc.push(self.cert.device_enc_pub);
        let pq = self.pq_keys_with_sync(&theirs, &mine, false)?;
        let pq: Vec<(PublicKey, &[u8])> = pq.iter().map(|(k, ek)| (*k, ek.as_slice())).collect();
        let hlc = self.next_hlc(now_ms)?;
        let body_json = body.to_json();
        let conv = dm_conv_uid(&me, to);
        let env = envelope::seal(&Seal {
            kind,
            conv_uid: conv,
            mailbox_tag: mailbox_tag(to),
            hlc_ms: hlc,
            random_id: random_i64(),
            expires_at_ms: hlc + ttl_ms,
            body_json: &body_json,
            sender: &self.dev,
            sender_cert: &self.cert,
            recipients: &enc,
            pq_keys: &pq,
            pq_signer: Some(self.pq_signer()),
        })?;
        let tx = self.store.db.unchecked_transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
            params![env.id, &conv[..], hlc, env.to_json()],
        )?;
        for c in theirs.iter().chain(mine.iter()) {
            tx.execute(
                "INSERT OR IGNORE INTO outbox (env_id, device_sign, root, expires_at_ms) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &c.device_sign_pub[..], &c.user_root_pub[..], now_ms + OUTBOX_TTL_MS],
            )?;
        }
        tx.commit()?;
        if chat_item {
            self.apply(&me, &conv, &env, body, true)?;
        }
        Ok(env)
    }

    /// Sends a text message to an approved contact.
    pub fn send_text(
        &mut self,
        to: &PublicKey,
        text: &str,
        reply_to_id: Option<i64>,
        now_ms: i64,
    ) -> Result<Message> {
        if text.trim().is_empty() {
            return Err(Error::Invalid("empty message"));
        }
        self.require_approved(to)?;
        // The apps name the answered message by its local id; the reply carries its random_id
        // (PROTOCOL §4.5), the one name every device and Nokor IM know it by.
        let conv = self.conv_of(to)?;
        let reply_to_id = match reply_to_id {
            Some(local) => self
                .store
                .db
                .query_row(
                    "SELECT random_id FROM messages WHERE id = ?1 AND conv = ?2",
                    params![local, &conv[..]],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?,
            None => None,
        };
        // A long text (a pasted log, say) goes as several messages in order, the reply on the first.
        let mut first = None;
        for (n, part) in
            veasna_proto::body::split_long(text, veasna_proto::body::MAX_TEXT_CHARS).iter().enumerate()
        {
            let mut body = Body::text(part, Some(&self.name));
            body.reply_to_id = if n == 0 { reply_to_id } else { None };
            let env = self.send(to, Kind::Message, &body, true, now_ms)?;
            first.get_or_insert(env.id);
        }
        let id = first.ok_or(Error::Invalid("empty message"))?;
        self.message_by_env(&id)?.ok_or(Error::Invalid("message not stored"))
    }

    /// Edits one of our own messages.
    pub fn edit_text(&mut self, to: &PublicKey, env_id: &str, text: &str, now_ms: i64) -> Result<()> {
        self.require_approved(to)?;
        let body = Body {
            text: Some(text.into()),
            edit_target_id: Some(self.target_ref(env_id)?),
            p2p_only: Some(true),
            ..Body::default()
        };
        self.send(to, Kind::Edit, &body, true, now_ms)?;
        Ok(())
    }

    /// Deletes one of our own messages for everyone.
    pub fn delete_message(&mut self, to: &PublicKey, env_id: &str, now_ms: i64) -> Result<()> {
        self.require_approved(to)?;
        let body = Body {
            delete_target_id: Some(self.target_ref(env_id)?),
            p2p_only: Some(true),
            ..Body::default()
        };
        self.send(to, Kind::Delete, &body, true, now_ms)?;
        Ok(())
    }

    /// Reacts to a message (an empty emoji takes the reaction back).
    pub fn react(&mut self, to: &PublicKey, env_id: &str, emoji: &str, now_ms: i64) -> Result<()> {
        self.require_approved(to)?;
        let body = Body {
            reaction_target_id: Some(self.target_ref(env_id)?),
            reaction_emoji: Some(emoji.into()),
            p2p_only: Some(true),
            ..Body::default()
        };
        self.send(to, Kind::Reaction, &body, true, now_ms)?;
        Ok(())
    }

    /// What an edit, delete or reaction names its message by on the wire (PROTOCOL §4.5): the
    /// message's `random_id` as a decimal string. The apps pass the envelope id.
    fn target_ref(&self, env_id: &str) -> Result<String> {
        let rid: Option<i64> = self
            .store
            .db
            .query_row("SELECT random_id FROM messages WHERE env_id = ?1", params![env_id], |r| r.get(0))
            .optional()?;
        rid.map(|r| r.to_string()).ok_or(Error::Invalid("no such message"))
    }

    /// The envelope id of the message an incoming edit, delete or reaction names (PROTOCOL §4.5):
    /// a decimal `random_id` within the chat (the sender's own message first), or, from earlier
    /// Lite builds, the envelope id itself.
    fn resolve_target(&self, conv: &[u8; 32], sender: &PublicKey, target: &str) -> Result<Option<String>> {
        let Ok(rid) = target.parse::<i64>() else {
            return Ok(Some(target.to_string()));
        };
        Ok(self
            .store
            .db
            .query_row(
                "SELECT env_id FROM messages WHERE conv = ?1 AND random_id = ?2
                 ORDER BY sender_root = ?3 DESC, id LIMIT 1",
                params![&conv[..], rid, &sender[..]],
                |r| r.get(0),
            )
            .optional()?)
    }

    fn require_approved(&self, root: &PublicKey) -> Result<()> {
        if self.is_group(root)? {
            return Ok(());
        }
        match self.contact_state(root)? {
            Some(ContactState::Approved) => Ok(()),
            Some(ContactState::Blocked) => Err(Error::Blocked),
            _ => Err(Error::NotAContact),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Receiving

    /// Takes an envelope from any route: opens it, checks who may write (PROTOCOL §4.4), and
    /// applies it. Nothing is stored unless every check passes.
    pub fn receive(&mut self, env: &Envelope, now_ms: i64) -> Result<Event> {
        let known: Option<i64> = self
            .store
            .db
            .query_row("SELECT 1 FROM envelopes WHERE env_id = ?1", params![env.id], |r| r.get(0))
            .optional()?;
        if known.is_some() {
            return Ok(Event::Duplicate);
        }
        if env.recipients.is_empty() && matches!(env.kind.as_str(), "cert" | "revocation") {
            return self.take_announcement(env, now_ms);
        }
        if let Some((uid, epoch)) = env.group_of()? {
            return self.receive_group(env, uid, epoch, now_ms);
        }
        // Revocations of the sender's root are checked inside open, once we know the root.
        let opened = match env.open(&self.dev, now_ms, &[]) {
            // Own-device notes are also sealed to the account-sync key (§7.1), so a device that
            // its other devices don't know yet can still open them.
            Err(veasna_proto::Error::NotForThisDevice) => env.open(&self.sync_keys(), now_ms, &[])?,
            r => r?,
        };
        let sender = opened.sender_cert.user_root_pub;
        if !self.revocations(&sender)?.iter().all(|r| !r.revokes(&opened.sender_cert)) {
            return Err(veasna_proto::Error::Revoked.into());
        }
        self.heard(&sender, opened.hlc_ms, now_ms)?;
        let me = self.root();
        let body = Body::parse(&opened.body_json);
        // ML-DSA attestations prove themselves (§2.4.1): take them before the pins are checked,
        // so a new device's own record can let it through.
        if !self.is_blocked(&sender)? && self.take_pq_records(&opened.sender_cert, &body, now_ms)? {
            self.store.db.execute(
                "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &opened.conv_uid[..], opened.hlc_ms, env.to_json()],
            )?;
            return Ok(Event::Ignored);
        }
        if !self.pq_gate(env, &opened, now_ms)? {
            return Ok(Event::Ignored);
        }
        if tracing::enabled!(tracing::Level::TRACE) {
            // Field names only: never log what people wrote.
            let keys: Vec<String> =
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&opened.body_json)
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
            tracing::trace!("envelope {} kind {:?} body fields {keys:?}", env.id, opened.kind);
        }
        // A group key hand-out (§4.8.2): to our mailbox, about a group.
        if opened.kind == Kind::GroupEvent {
            if opened.mailbox_tag != mailbox_tag(&me) {
                return Err(Error::NotAllowed);
            }
            let out = if let Some(ev) = &body.group_event {
                self.take_group_event(&opened, ev, now_ms)?
            } else if let Some(d) = &body.group_devices {
                self.take_group_devices(&opened, d, now_ms)?
            } else if let Some(r) = &body.group_removed {
                self.take_group_removed(&opened, r)?
            } else {
                return Ok(Event::Ignored);
            };
            self.store_cert(&opened.sender_cert)?;
            self.store.db.execute(
                "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &opened.conv_uid[..], opened.hlc_ms, env.to_json()],
            )?;
            return Ok(out);
        }
        // A note in our own conversation, from another device of ours (§7).
        if sender == me && opened.conv_uid == dm_conv_uid(&me, &me) {
            let new_device = self.known_device(&opened.sender_cert.device_sign_pub, now_ms)?.is_none();
            self.store_cert(&opened.sender_cert)?;
            self.store.db.execute(
                "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &opened.conv_uid[..], opened.hlc_ms, env.to_json()],
            )?;
            return self.take_own_note(&body, &opened.sender_cert.device_sign_pub, new_device, now_ms);
        }
        // Which conversation partner this is about.
        let peer = if sender == me {
            let known = self.peer_of_conv(&opened.conv_uid)?;
            known.ok_or(Error::NotAllowed)?
        } else {
            if opened.conv_uid != dm_conv_uid(&me, &sender) {
                return Err(Error::NotAllowed);
            }
            sender
        };
        let state = self.contact_state(&peer)?;
        if sender != me {
            match state {
                Some(ContactState::Blocked) => return Err(Error::Blocked),
                Some(ContactState::Approved) => {}
                // A stranger, or a request in either direction: only request / accept notes.
                _ => {
                    let request = opened.kind == Kind::Edit
                        && body.edit_target_id.is_none()
                        && body.contact_request.is_some();
                    let accept = opened.kind == Kind::Edit
                        && body.edit_target_id.is_none()
                        && body.contact_accept.is_some()
                        && state == Some(ContactState::RequestedOut);
                    if !request && !accept {
                        return Err(Error::NotAllowed);
                    }
                }
            }
        }
        self.store_cert(&opened.sender_cert)?;
        self.store.db.execute(
            "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
            params![env.id, &opened.conv_uid[..], opened.hlc_ms, env.to_json()],
        )?;
        let peer_hex = hex::encode(peer);
        // Notes.
        if opened.kind == Kind::Edit && body.edit_target_id.is_none() {
            if let Some(req) = &body.contact_request
                && sender != me
            {
                self.import_certs(&sender, &req.certs_hex, now_ms)?;
                return match state {
                    // We asked them too: the two requests cross, so both sides are approved.
                    Some(ContactState::RequestedOut) => {
                        self.upsert_contact(
                            &sender,
                            body.sender_name.as_deref(),
                            ContactState::Approved,
                            "",
                            now_ms,
                        )?;
                        self.send_accept(&sender, now_ms)?;
                        self.welcome_notes(&sender, now_ms)?;
                        Ok(Event::ContactAccepted { root_hex: peer_hex })
                    }
                    // Already approved, but the other side still thinks its request is waiting (for
                    // example both sides added each other's card): answer it again (PROTOCOL §3.3).
                    Some(ContactState::Approved) => {
                        self.send_accept(&sender, now_ms)?;
                        Ok(Event::Ignored)
                    }
                    // One pending request per sender: a newer one replaces the older. The same request
                    // sent again (§3.3) asks the person nothing new.
                    _ => {
                        let note: String = req.note.chars().take(MAX_REQUEST_NOTE).collect();
                        let name = body.sender_name.clone().unwrap_or_default();
                        let again = state == Some(ContactState::RequestedIn);
                        self.upsert_contact(&sender, Some(&name), ContactState::RequestedIn, &note, now_ms)?;
                        Ok(if again {
                            Event::ContactsChanged
                        } else {
                            Event::ContactRequest { root_hex: peer_hex, name, note }
                        })
                    }
                };
            }
            if let Some(acc) = &body.contact_accept
                && sender != me
            {
                self.import_certs(&sender, &acc.certs_hex, now_ms)?;
                if state == Some(ContactState::RequestedOut) {
                    self.upsert_contact(&sender, None, ContactState::Approved, "", now_ms)?;
                    self.welcome_notes(&sender, now_ms)?;
                    return Ok(Event::ContactAccepted { root_hex: peer_hex });
                }
            }
            if let Some(h) = &body.mailbox_helper
                && sender != me
                && state == Some(ContactState::Approved)
            {
                self.note_contact_mailboxes(&sender, h)?;
                return Ok(Event::Ignored);
            }
            if let Some(r) = &body.delivery_report
                && sender != me
            {
                // Their device has our messages: the delivered tick, whichever route they took.
                let mut changed: Option<String> = None;
                for item in r.items.iter().take(MAX_REPORT_ITEMS) {
                    let n = self.store.db.execute(
                        "UPDATE messages SET delivered = 1 WHERE env_id = ?1 AND outgoing = 1 AND conv = ?2 AND delivered = 0",
                        params![item.env_id, &opened.conv_uid[..]],
                    )?;
                    if n > 0 {
                        changed = Some(item.env_id.clone());
                    }
                    // A group message reached a member's device.
                    let conv: Option<Vec<u8>> = self
                        .store
                        .db
                        .query_row(
                            "SELECT conv FROM messages WHERE env_id = ?1 AND outgoing = 1",
                            params![item.env_id],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if let Some(c) = conv.and_then(|c| key32(&c).ok())
                        && self.is_member(&c, &sender)?
                    {
                        let n = self.store.db.execute(
                            "UPDATE messages SET delivered = 1 WHERE env_id = ?1 AND outgoing = 1 AND delivered = 0",
                            params![item.env_id],
                        )?;
                        if n > 0 {
                            changed = Some(item.env_id.clone());
                        }
                    }
                }
                // The chat on screen redraws its ticks (the app only listens to events).
                return Ok(match changed {
                    Some(env_id) => self.updated_event(&env_id)?.unwrap_or(Event::Ignored),
                    None => Event::Ignored,
                });
            }
            if let Some(up_to) = body.read_up_to_ms {
                return self.take_read(&sender, &peer, up_to);
            }
            // Groups (§4.8.8, §4.8.10): only approved contacts and our own devices get this far.
            if let Some(inv) = &body.group_invite {
                return self.take_group_invite(&opened, &peer, inv, now_ms);
            }
            if let Some(r) = &body.group_invite_reply {
                return self.take_group_invite_reply(&opened, r, now_ms);
            }
            if let Some(c) = &body.device_caps {
                self.take_caps(&opened.sender_cert, c, opened.hlc_ms)?;
                return Ok(Event::Ignored);
            }
            if let Some(ids) = &body.voice_played {
                return self.take_played(&sender, &peer, ids);
            }
            if let Some(p) = &body.profile {
                return self.take_profile(&sender, &env.id, p, now_ms);
            }
            if let Some(certs) = &body.honour_certs {
                let changed = self.keep_honour(certs)?;
                if changed.contains(&me) && sender != me {
                    self.honour_changed(now_ms)?;
                }
                return Ok(changed
                    .first()
                    .map(|r| Event::BadgesChanged { root_hex: hex::encode(r) })
                    .unwrap_or(Event::Ignored));
            }
            if let Some(rec) = &body.pq_key {
                self.take_pq_key(&opened.sender_cert, rec)?;
                return Ok(Event::Ignored);
            }
            if let Some(n) = &body.endorsement {
                return self.take_endorsement(&sender, n, now_ms);
            }
            if let Some(r) = &body.rep {
                // A stamp about the sender only, from a relay in our current list; their name
                // certificate and witnesses; a witness of our own name by them.
                return self.take_rep(&sender, r, now_ms);
            }
            return Ok(Event::Ignored);
        }
        self.apply(&sender, &opened.conv_uid, env, &body, sender == me)
    }

    /// Tells a contact which of its messages reached this device (PROTOCOL §4.5 `delivery_report`),
    /// in notes of at most 200 items. Only for approved contacts.
    pub fn report_delivered(
        &mut self,
        to: &PublicKey,
        items: &[(String, i64)],
        via: &str,
        device_name: &str,
        now_ms: i64,
    ) -> Result<()> {
        self.require_approved(to)?;
        for chunk in items.chunks(MAX_REPORT_ITEMS) {
            let report = DeliveryReport {
                device: device_name.to_string(),
                items: chunk
                    .iter()
                    .map(|(env_id, random_id)| DeliveryItem {
                        env_id: env_id.clone(),
                        random_id: *random_id,
                        via: via.to_string(),
                        at_ms: now_ms,
                    })
                    .collect(),
            };
            self.send(to, Kind::Edit, &Body::note(|b| b.delivery_report = Some(report)), false, now_ms)?;
        }
        Ok(())
    }

    fn send_accept(&mut self, to: &PublicKey, now_ms: i64) -> Result<()> {
        let accept = Body::note(|b| {
            b.contact_accept = Some(ContactAccept { certs_hex: vec![hex::encode(self.cert.to_bytes())] })
        });
        self.send(to, Kind::Edit, &accept, false, now_ms)?;
        Ok(())
    }

    /// The conversation of a chat: a group's own id, or the DM conversation with a contact.
    pub(crate) fn conv_of(&self, chat: &PublicKey) -> Result<[u8; 32]> {
        Ok(if self.knows_group(chat)? { *chat } else { dm_conv_uid(&self.root(), chat) })
    }

    /// The relays this device is reachable through, home relay first. The network layer keeps
    /// it current; group members learn it (§4.8.6).
    pub fn set_own_relays(&self, relays: &[String]) -> Result<()> {
        let v = serde_json::to_string(relays).unwrap_or_else(|_| "[]".into());
        if self.store.meta("own_relays")?.as_deref() != Some(v.as_bytes()) {
            self.store.set_meta("own_relays", v.as_bytes())?;
        }
        Ok(())
    }

    pub(crate) fn own_relays(&self) -> Result<Vec<String>> {
        Ok(self.store.meta("own_relays")?.and_then(|v| serde_json::from_slice(&v).ok()).unwrap_or_default())
    }

    fn peer_of_conv(&self, conv: &[u8; 32]) -> Result<Option<PublicKey>> {
        if self.knows_group(conv)? {
            return Ok(Some(*conv));
        }
        let root: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT root FROM contacts WHERE conv = ?1", params![&conv[..]], |r| r.get(0))
            .optional()?;
        root.map(|r| key32(&r)).transpose()
    }

    /// Applies a chat item (message, edit, delete, reaction) to the message tables.
    fn apply(
        &mut self,
        sender: &PublicKey,
        conv: &[u8; 32],
        env: &Envelope,
        body: &Body,
        outgoing: bool,
    ) -> Result<Event> {
        let contact_hex = match self.peer_of_conv(conv)? {
            Some(p) => hex::encode(p),
            None => return Ok(Event::Ignored),
        };
        let kind = env.kind()?;
        match kind {
            Kind::Message => {
                let n = self.store.db.execute(
                    "INSERT OR IGNORE INTO messages (conv, sender_root, random_id, env_id, outgoing, hlc_ms, text, body)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![&conv[..], &sender[..], env.random_id, env.id, outgoing, env.hlc_ms, body.text.clone().unwrap_or_default(), body.to_json()],
                )?;
                if n == 0 {
                    return Ok(Event::Duplicate);
                }
                Ok(Event::MessageAdded { contact_hex, message_id: self.store.db.last_insert_rowid() })
            }
            Kind::Edit | Kind::Delete | Kind::Reaction => {
                let target = match kind {
                    Kind::Edit => body.edit_target_id.clone(),
                    Kind::Delete => body.delete_target_id.clone(),
                    _ => body.reaction_target_id.clone(),
                }
                .ok_or(Error::Invalid("no target"))?;
                let Some(target) = self.resolve_target(conv, sender, &target)? else {
                    return Ok(Event::Ignored);
                };
                let n = match kind {
                    // Only the author may edit or delete.
                    Kind::Edit => self.store.db.execute(
                        "UPDATE messages SET text = ?3, edited = 1 WHERE env_id = ?1 AND sender_root = ?2 AND deleted = 0",
                        params![target, &sender[..], body.text.clone().unwrap_or_default()],
                    )?,
                    Kind::Delete => self.store.db.execute(
                        "UPDATE messages SET text = '', deleted = 1 WHERE env_id = ?1 AND sender_root = ?2",
                        params![target, &sender[..]],
                    )?,
                    _ => {
                        let emoji = body.reaction_emoji.clone().unwrap_or_default();
                        if emoji.is_empty() {
                            self.store.db.execute(
                                "DELETE FROM reactions WHERE target_env_id = ?1 AND sender_root = ?2 AND hlc_ms <= ?3",
                                params![target, &sender[..], env.hlc_ms],
                            )?
                        } else {
                            self.store.db.execute(
                                "INSERT INTO reactions (target_env_id, sender_root, emoji, hlc_ms) VALUES (?1, ?2, ?3, ?4)
                                 ON CONFLICT(target_env_id, sender_root) DO UPDATE SET emoji = ?3, hlc_ms = ?4 WHERE ?4 > reactions.hlc_ms",
                                params![target, &sender[..], emoji, env.hlc_ms],
                            )?
                        }
                    }
                };
                if n == 0 {
                    return Ok(Event::Ignored);
                }
                Ok(Event::MessageUpdated { contact_hex, env_id: target })
            }
            _ => Ok(Event::Ignored),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Reading

    fn row_to_message(&self, r: &rusqlite::Row<'_>) -> rusqlite::Result<Message> {
        let body = Body::parse(&r.get::<_, String>(8)?);
        let delivered: bool = r.get(9)?;
        // `read` comes from the other side's read-up-to time, which covers a file message whose
        // file never reached them; a file message shows read only once its file arrived (§4.5).
        let read: bool = r.get::<_, bool>(10)? && (body.blob.is_none() || delivered);
        Ok(Message {
            id: r.get(0)?,
            env_id: r.get(1)?,
            random_id: r.get(2)?,
            outgoing: r.get(3)?,
            hlc_ms: r.get(4)?,
            text: r.get(5)?,
            reply_to_id: match body.reply_to_id {
                Some(rid) => self.reply_local_id(&r.get::<_, Vec<u8>>(13)?, rid, r.get(3)?),
                None => None,
            },
            edited: r.get(6)?,
            deleted: r.get(7)?,
            delivered,
            read,
            reactions: Vec::new(),
            file: self.file_info(&body),
            voice: voice::voice_info(&body),
            listened: r.get(11)?,
            sender_hex: hex::encode(r.get::<_, Vec<u8>>(12)?),
            sender_name: body.sender_name.clone().unwrap_or_default(),
            album_id: 0,
            sticker: stickers::sticker_info(&body),
        })
    }

    /// The local id of the message a reply answers: the wire names it by `random_id` in the same
    /// chat (PROTOCOL §4.5). Earlier Lite builds put their own local id there, so an
    /// own reply that matches no `random_id` still finds that message. None when it isn't here.
    fn reply_local_id(&self, conv: &[u8], rid: i64, outgoing: bool) -> Option<i64> {
        let db = &self.store.db;
        let by_rid = db
            .query_row(
                "SELECT id FROM messages WHERE conv = ?1 AND random_id = ?2 ORDER BY id LIMIT 1",
                params![conv, rid],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if by_rid.is_some() || !outgoing {
            return by_rid;
        }
        db.query_row("SELECT id FROM messages WHERE conv = ?1 AND id = ?2", params![conv, rid], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    }

    fn file_info(&self, body: &Body) -> Option<FileInfo> {
        let b = body.blob.as_ref()?;
        let parts = file_parts(body).unwrap_or_default();
        let here = parts.iter().filter(|s| self.has_blob(s)).count();
        Some(FileInfo {
            file_name: b.file_name.clone(),
            mime_type: b.mime_type.clone(),
            size: b.size,
            sha256_hex: b.sha256_hex.to_ascii_lowercase(),
            available: !parts.is_empty() && here == parts.len(),
            multi_part: parts.len() > 1,
            parts_here: here as u32,
            parts_total: parts.len() as u32,
            preview: media::PreviewInfo::of(b),
        })
    }

    fn with_reactions(&self, mut m: Message) -> Result<Message> {
        let mut st =
            self.store.db.prepare("SELECT emoji, sender_root FROM reactions WHERE target_env_id = ?1")?;
        m.reactions = st
            .query_map(params![m.env_id], |r| {
                Ok((r.get::<_, String>(0)?, hex::encode(r.get::<_, Vec<u8>>(1)?)))
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(m)
    }

    const MSG_COLS: &'static str = "id, env_id, random_id, outgoing, hlc_ms, text, edited, deleted, body, delivered, read, listened, sender_root, conv";

    fn message_by_env(&self, env_id: &str) -> Result<Option<Message>> {
        let m = self
            .store
            .db
            .query_row(
                &format!("SELECT {} FROM messages WHERE env_id = ?1", Self::MSG_COLS),
                params![env_id],
                |r| self.row_to_message(r),
            )
            .optional()?;
        m.map(|m| self.with_reactions(m)).transpose()
    }

    /// One message by its local id.
    pub fn message(&self, id: i64) -> Result<Option<Message>> {
        let m = self
            .store
            .db
            .query_row(&format!("SELECT {} FROM messages WHERE id = ?1", Self::MSG_COLS), params![id], |r| {
                self.row_to_message(r)
            })
            .optional()?;
        m.map(|m| self.with_reactions(m)).transpose()
    }

    /// The last `limit` messages of a chat, oldest first.
    pub fn messages(&self, with: &PublicKey, limit: usize) -> Result<Vec<Message>> {
        let conv = self.conv_of(with)?;
        let mut st = self.store.db.prepare(&format!(
            "SELECT {} FROM messages WHERE conv = ?1 ORDER BY hlc_ms DESC, id DESC LIMIT ?2",
            Self::MSG_COLS
        ))?;
        let rows: Vec<Message> = st
            .query_map(params![&conv[..], limit as i64], |r| self.row_to_message(r))?
            .filter_map(|r| r.ok())
            .collect();
        let mut out = rows.into_iter().map(|m| self.with_reactions(m)).collect::<Result<Vec<_>>>()?;
        out.reverse();
        albums::mark_albums(&mut out);
        Ok(out)
    }

    /// Messages whose text or file name contains `query` (letters a–z in any case), newest first,
    /// across every chat with a contact. Deleted messages are left out.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>> {
        let q = query.trim().to_lowercase();
        if q.chars().count() < 2 {
            return Ok(Vec::new());
        }
        let cols =
            Self::MSG_COLS.split(',').map(|c| format!("m.{}", c.trim())).collect::<Vec<_>>().join(", ");
        let mut st = self.store.db.prepare(&format!(
            "SELECT {cols}, c.root, c.name FROM messages m JOIN contacts c ON c.conv = m.conv
             WHERE m.deleted = 0 AND (instr(lower(m.text), ?1) > 0
                OR instr(lower(coalesce(json_extract(m.body, '$.blob.file_name'), '')), ?1) > 0)
             ORDER BY m.hlc_ms DESC, m.id DESC LIMIT ?2"
        ))?;
        let n = Self::MSG_COLS.split(',').count();
        let rows: Vec<(Message, Vec<u8>, String)> = st
            .query_map(params![q, limit as i64], |r| {
                Ok((self.row_to_message(r)?, r.get::<_, Vec<u8>>(n)?, r.get::<_, String>(n + 1)?))
            })?
            .filter_map(|r| r.ok())
            .collect();
        rows.into_iter()
            .map(|(m, root, name)| {
                Ok(SearchHit { root_hex: hex::encode(key32(&root)?), name, message: self.with_reactions(m)? })
            })
            .collect()
    }

    // -----------------------------------------------------------------------------------------
    // Files (PROTOCOL §5)

    /// Sends a file: encrypts it into one blob, or 32 MiB parts for a bigger file (§5.3), keeps the
    /// blobs to hand out when the other side's devices ask for them (`need`, §6.2), and sends a
    /// message that points at them. There is no size limit below 4096 parts (128 GiB).
    pub fn send_file(
        &mut self,
        to: &PublicKey,
        plain: &[u8],
        file_name: &str,
        mime_type: &str,
        now_ms: i64,
    ) -> Result<Message> {
        self.send_blob(to, plain, media::FileMeta::named(file_name, mime_type), None, now_ms)
    }

    /// Sends a file with an optional caption and reply target (PROTOCOL §5, §5.2).
    #[allow(clippy::too_many_arguments)]
    pub fn send_file_with_caption(
        &mut self,
        to: &PublicKey,
        plain: &[u8],
        file_name: &str,
        mime_type: &str,
        caption: Option<&str>,
        reply_to: Option<i64>,
        now_ms: i64,
    ) -> Result<Message> {
        let meta = media::FileMeta { caption, reply_to, ..media::FileMeta::named(file_name, mime_type) };
        self.send_blob(to, plain, meta, None, now_ms)
    }

    /// [`Core::send_file`], with the file's name, type, caption, reply target and preview in
    /// `meta`, and optional voice facts (§5.1).
    pub(crate) fn send_blob(
        &mut self,
        to: &PublicKey,
        plain: &[u8],
        meta: media::FileMeta<'_>,
        voice: Option<veasna_proto::body::VoiceNote>,
        now_ms: i64,
    ) -> Result<Message> {
        self.require_approved(to)?;
        let sealed = files::seal_file(
            &mut std::io::Cursor::new(plain),
            plain.len() as u64,
            |sha, data| self.put_blob(sha, data, now_ms),
            |_, _| {},
        )?;
        self.send_sealed(to, sealed, meta, voice, now_ms)
    }

    /// Keeps a blob of a file this device is sending ([`files::seal_file`] hands them over one by
    /// one), so a peer's `need` can be answered. Its bytes must hash to `sha256_hex`.
    pub fn store_own_blob(&self, sha256_hex: &str, data: &[u8], now_ms: i64) -> Result<()> {
        let sha = sha256_hex.to_ascii_lowercase();
        if data.len() > blob::MAX_BLOB || hex::encode(blob::address(data)) != sha {
            return Err(Error::Invalid("blob does not match its address"));
        }
        self.put_blob(&sha, data, now_ms)
    }

    /// Sends a file sealed with [`files::seal_file`] (its blobs already stored with
    /// [`Core::store_own_blob`]): a message that points at it (§5, §5.3).
    pub fn send_sealed_file(
        &mut self,
        to: &PublicKey,
        sealed: files::SealedFile,
        file_name: &str,
        mime_type: &str,
        now_ms: i64,
    ) -> Result<Message> {
        self.send_sealed_file_with_caption(to, sealed, file_name, mime_type, None, None, now_ms)
    }

    /// [`Core::send_sealed_file`], with an optional caption and reply target (§5, §5.2, §5.3).
    #[allow(clippy::too_many_arguments)]
    pub fn send_sealed_file_with_caption(
        &mut self,
        to: &PublicKey,
        sealed: files::SealedFile,
        file_name: &str,
        mime_type: &str,
        caption: Option<&str>,
        reply_to: Option<i64>,
        now_ms: i64,
    ) -> Result<Message> {
        let meta = media::FileMeta { caption, reply_to, ..media::FileMeta::named(file_name, mime_type) };
        self.send_sealed_media(to, sealed, meta, now_ms)
    }

    /// Sends a file sealed with [`files::seal_file`] (its blobs already stored with
    /// [`Core::store_own_blob`]), with everything about it in `meta`: name, type, caption, reply
    /// target and a photo's or video's preview (§5, §5.4).
    pub fn send_sealed_media(
        &mut self,
        to: &PublicKey,
        sealed: files::SealedFile,
        meta: media::FileMeta<'_>,
        now_ms: i64,
    ) -> Result<Message> {
        self.require_approved(to)?;
        if !sealed.shas.iter().all(|s| self.has_blob(s)) {
            return Err(Error::Invalid("a part of the file was not stored"));
        }
        self.send_sealed(to, sealed, meta, None, now_ms)
    }

    fn send_sealed(
        &mut self,
        to: &PublicKey,
        sealed: files::SealedFile,
        meta: media::FileMeta<'_>,
        voice: Option<veasna_proto::body::VoiceNote>,
        now_ms: i64,
    ) -> Result<Message> {
        let media::FileMeta { file_name, mime_type, caption, reply_to, preview } = meta;
        let files::SealedFile { key, mut shas, size } = sealed;
        if shas.is_empty() {
            return Err(Error::Invalid("the file has no blob"));
        }
        let sha = shas.remove(0);
        let parts = if shas.is_empty() { None } else { Some(shas) };
        let conv = self.conv_of(to)?;
        let reply_to_id = match reply_to {
            Some(local) => self
                .store
                .db
                .query_row(
                    "SELECT random_id FROM messages WHERE id = ?1 AND conv = ?2",
                    params![local, &conv[..]],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?,
            None => None,
        };
        let mut body = Body::text("", Some(&self.name));
        body.text = caption
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(veasna_proto::body::MAX_TEXT_CHARS).collect());
        body.reply_to_id = reply_to_id;
        body.blob = Some(BlobRef {
            sha256_hex: sha,
            size,
            mime_type: if mime_type.is_empty() {
                "application/octet-stream".into()
            } else {
                mime_type.into()
            },
            file_name: clean_file_name(file_name),
            file_key_hex: hex::encode(&key[..]),
            parts,
            ..Default::default()
        });
        if let Some(b) = body.blob.as_mut() {
            preview.apply(b);
        }
        body.voice_note = voice;
        let env = self.send(to, Kind::Message, &body, true, now_ms)?;
        self.message_by_env(&env.id)?.ok_or(Error::Invalid("message not stored"))
    }

    /// Forwards a message's file to `to` without encrypting it again: the new message points at
    /// the same blobs and key, so a big file costs no memory or disk here (§5). The whole file
    /// must be on this device, to answer the receiver's `need`.
    pub fn forward_file(&mut self, message_id: i64, to: &PublicKey, now_ms: i64) -> Result<Message> {
        self.require_approved(to)?;
        let body: String = self
            .store
            .db
            .query_row("SELECT body FROM messages WHERE id = ?1 AND deleted = 0", params![message_id], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or(Error::Invalid("no such message"))?;
        let old = Body::parse(&body);
        let parts = file_parts(&old).ok_or(Error::Invalid("that message has no file"))?;
        if !parts.iter().all(|s| self.has_blob(s)) {
            return Err(Error::Invalid("the file has not arrived yet"));
        }
        let mut blob_ref = old.blob.ok_or(Error::Invalid("that message has no file"))?;
        // Always the current shape: `blob.parts`, whatever the original used.
        blob_ref.sha256_hex = parts[0].clone();
        blob_ref.parts = if parts.len() > 1 { Some(parts[1..].to_vec()) } else { None };
        let mut body = Body::text("", Some(&self.name));
        body.text = None;
        body.blob = Some(blob_ref);
        // A voice message stays one (§5.1).
        body.voice_note = old.voice_note;
        let env = self.send(to, Kind::Message, &body, true, now_ms)?;
        self.message_by_env(&env.id)?.ok_or(Error::Invalid("message not stored"))
    }

    /// What opening a message's file needs ([`files::open_file`]): an app streams a big file to
    /// disk with it, fetching each blob with [`Core::blob`] between parts.
    pub fn file_plan(&self, message_id: i64) -> Result<files::FilePlan> {
        let body: String = self
            .store
            .db
            .query_row("SELECT body FROM messages WHERE id = ?1", params![message_id], |r| r.get(0))
            .optional()?
            .ok_or(Error::Invalid("no such message"))?;
        let body = Body::parse(&body);
        let b = body.blob.as_ref().ok_or(Error::Invalid("that message has no file"))?;
        let parts = file_parts(&body).ok_or(Error::Invalid("the file's parts are not valid"))?;
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&b.file_key_hex, &mut key[..]).map_err(|_| Error::Invalid("bad file key"))?;
        Ok(files::FilePlan { key, parts, size: b.size })
    }

    /// The decrypted file of a message, once all its blobs are here. Big files: stream them with
    /// [`Core::file_plan`] and [`files::open_file`] instead.
    pub fn file_bytes(&self, message_id: i64) -> Result<Zeroizing<Vec<u8>>> {
        let plan = self.file_plan(message_id)?;
        let mut out = Zeroizing::new(Vec::with_capacity(plan.size.min(1 << 31) as usize));
        files::open_file(&plan, |sha| self.blob(sha), &mut *out)?;
        Ok(out)
    }

    /// The blobs that these envelopes' messages point at and this device holds: what a dialer may
    /// offer with a push. Only blobs of these envelopes, never anything else we hold.
    pub fn blobs_of(&self, envelopes: &[Envelope]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for e in envelopes {
            for sha in self.blob_refs_of(&e.id)? {
                if self.has_blob(&sha) && !out.contains(&sha) {
                    out.push(sha);
                }
            }
        }
        Ok(out)
    }

    /// The blobs a receiver asks for after taking these envelopes: files of stored messages that
    /// are not here yet, at most [`veasna_proto::frames::MAX_NEED_BLOBS`].
    pub fn wanted_blobs(&self, envelopes: &[Envelope]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        'all: for e in envelopes {
            for sha in self.blob_refs_of(&e.id)? {
                if out.len() >= veasna_proto::frames::MAX_NEED_BLOBS {
                    break 'all;
                }
                if !self.has_blob(&sha) && !out.contains(&sha) {
                    out.push(sha);
                }
            }
        }
        Ok(out)
    }

    /// Keeps a blob that arrived (a whole file or one part of one, §5.3), if a stored message
    /// points at it and its bytes hash to it. Returns the messages (with their contact) whose file
    /// is now whole, so they can open it; a part that leaves the file incomplete returns none.
    pub fn store_blob(&mut self, sha256_hex: &str, data: &[u8], now_ms: i64) -> Result<Vec<Event>> {
        let sha = sha256_hex.to_ascii_lowercase();
        if data.len() > blob::MAX_BLOB || hex::encode(blob::address(data)) != sha {
            return Err(Error::Invalid("blob does not match its address"));
        }
        let mut st = self.store.db.prepare(
            "SELECT id, conv, body FROM messages WHERE deleted = 0 AND instr(lower(body), ?1) > 0",
        )?;
        let rows: Vec<(i64, Vec<u8>, String)> = st
            .query_map(params![sha], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .filter_map(|r| r.ok())
            .collect();
        drop(st);
        let mut files: Vec<(i64, PublicKey, Vec<String>)> = Vec::new();
        for (id, conv, body) in rows {
            let Some(parts) = file_parts(&Body::parse(&body)) else { continue };
            if !parts.contains(&sha) {
                continue;
            }
            if let Some(peer) = self.peer_of_conv(&key32(&conv)?)? {
                files.push((id, peer, parts));
            }
        }
        let avatars = self.avatar_owners(&sha)?;
        if files.is_empty() && avatars.is_empty() {
            return Err(Error::Invalid("no message points at that blob"));
        }
        self.put_blob(&sha, data, now_ms)?;
        let mut events = Vec::new();
        for (id, peer, parts) in files {
            if parts.iter().all(|s| self.has_blob(s)) {
                events.push(Event::FileReady { contact_hex: hex::encode(peer), message_id: id });
            }
        }
        for root in avatars {
            events.push(Event::ProfileChanged { root_hex: hex::encode(root) });
        }
        Ok(events)
    }

    /// True when this stored message carries a file that is not whole on this device yet: its
    /// delivery report waits for the file (§4.5).
    pub fn file_missing(&self, env_id: &str) -> bool {
        let body: Option<String> = self
            .store
            .db
            .query_row("SELECT body FROM messages WHERE env_id = ?1 AND deleted = 0", params![env_id], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten();
        body.and_then(|b| file_parts(&Body::parse(&b))).is_some_and(|p| p.iter().any(|s| !self.has_blob(s)))
    }

    /// Delivery report items (sender → `(env_id, random_id)`) for contacts' messages whose file
    /// just became whole (`FileReady`, §4.5).
    pub fn ready_file_reports(&self, events: &[Event]) -> Vec<(PublicKey, (String, i64))> {
        let me = self.root();
        let mut out = Vec::new();
        for ev in events {
            let Event::FileReady { message_id, .. } = ev else { continue };
            let row: Option<(String, i64, Vec<u8>, bool)> = self
                .store
                .db
                .query_row(
                    "SELECT env_id, random_id, sender_root, outgoing FROM messages WHERE id = ?1",
                    params![message_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .ok()
                .flatten();
            if let Some((env_id, rid, sender, false)) = row
                && let Ok(sender) = key32(&sender)
                && sender != me
            {
                out.push((sender, (env_id, rid)));
            }
        }
        out
    }

    fn put_blob(&self, sha: &str, data: &[u8], now_ms: i64) -> Result<()> {
        self.store.db.execute(
            "INSERT OR IGNORE INTO blobs (sha256, data, stored_ms) VALUES (?1, ?2, ?3)",
            params![sha, data, now_ms],
        )?;
        Ok(())
    }

    /// An encrypted blob held on this device.
    pub fn blob(&self, sha256_hex: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .store
            .db
            .query_row(
                "SELECT data FROM blobs WHERE sha256 = ?1",
                params![sha256_hex.to_ascii_lowercase()],
                |r| r.get(0),
            )
            .optional()?)
    }

    fn has_blob(&self, sha256_hex: &str) -> bool {
        self.store
            .db
            .query_row(
                "SELECT 1 FROM blobs WHERE sha256 = ?1",
                params![sha256_hex.to_ascii_lowercase()],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    /// The blobs of the file a stored message points at, part 0 first (§5.3); empty for none.
    fn blob_refs_of(&self, env_id: &str) -> Result<Vec<String>> {
        let body: Option<String> = self
            .store
            .db
            .query_row("SELECT body FROM messages WHERE env_id = ?1 AND deleted = 0", params![env_id], |r| {
                r.get(0)
            })
            .optional()?;
        match body {
            None => Ok(self.avatar_of_env(env_id)?.filter(|s| is_sha_hex(s)).into_iter().collect()),
            Some(b) => Ok(file_parts(&Body::parse(&b)).unwrap_or_default()),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Relay mailboxes (PROTOCOL §9)

    /// The relay mailboxes this account uses (at most 2). When the list changes, every approved
    /// contact is told, each with its own pass.
    pub fn set_own_mailboxes(&mut self, list: &[MailboxAddr], now_ms: i64) -> Result<()> {
        let list: Vec<MailboxAddr> = list.iter().take(mailbox::MAX_MAILBOXES).cloned().collect();
        let json = serde_json::to_vec(&list).map_err(|_| Error::Invalid("mailboxes"))?;
        if self.store.meta("own_mailboxes")?.as_deref() == Some(&json[..]) {
            return Ok(());
        }
        self.store.set_meta("own_mailboxes", &json)?;
        for root in self.approved_roots()? {
            self.send_helper(&root, now_ms)?;
        }
        Ok(())
    }

    /// The relay mailboxes this account uses.
    pub fn own_mailboxes(&self) -> Result<Vec<MailboxAddr>> {
        Ok(self
            .store
            .meta("own_mailboxes")?
            .and_then(|j| serde_json::from_slice(&j).ok())
            .unwrap_or_default())
    }

    /// The public halves of the passes of every approved contact: what a mailbox registration
    /// lists (§9.2).
    pub fn own_passes(&self) -> Result<Vec<String>> {
        // Our own root's pass first: our other devices leave notes with it (§9.2).
        let me = self.root();
        Ok(std::iter::once(me)
            .chain(self.approved_roots()?)
            .map(|r| hex::encode(mailbox::pass_public(&mailbox::pass_seed(&self.root, &r))))
            .collect())
    }

    /// Tells one contact where our mail waits, with the pass made for them.
    fn send_helper(&mut self, to: &PublicKey, now_ms: i64) -> Result<()> {
        let list = self.own_mailboxes()?;
        if list.is_empty() {
            return Ok(());
        }
        let helper = MailboxHelper {
            updated_ms: now_ms,
            relay_mailboxes: list,
            pass_hex: hex::encode(&mailbox::pass_seed(&self.root, to)[..]),
            ..MailboxHelper::default()
        };
        self.send(to, Kind::Edit, &Body::note(|b| b.mailbox_helper = Some(helper)), false, now_ms)?;
        Ok(())
    }

    fn note_contact_mailboxes(&mut self, root: &PublicKey, h: &MailboxHelper) -> Result<()> {
        let older: Option<i64> = self
            .store
            .db
            .query_row("SELECT updated_ms FROM contact_mailboxes WHERE root = ?1", params![&root[..]], |r| {
                r.get(0)
            })
            .optional()?;
        if older.is_some_and(|t| t >= h.updated_ms) {
            return Ok(());
        }
        let list: Vec<MailboxAddr> = h
            .relay_mailboxes
            .iter()
            .filter(|m| m.endpoint_id_hex.len() == 64 && m.relay_url.parse::<iroh::RelayUrl>().is_ok())
            .take(mailbox::MAX_MAILBOXES)
            .cloned()
            .collect();
        let mut seed = Zeroizing::new([0u8; 32]);
        if hex::decode_to_slice(&h.pass_hex, &mut seed[..]).is_err() {
            seed.fill(0);
        }
        self.store.db.execute(
            "INSERT INTO contact_mailboxes (root, mailboxes, pass_seed, updated_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(root) DO UPDATE SET mailboxes = ?2,
                 pass_seed = CASE WHEN ?3 = zeroblob(32) THEN pass_seed ELSE ?3 END, updated_ms = ?4",
            params![
                &root[..],
                serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()),
                &seed[..],
                h.updated_ms
            ],
        )?;
        Ok(())
    }

    /// Where a contact's mail waits, and the pass they gave us, if both are known.
    pub fn contact_mailboxes(&self, root: &PublicKey) -> Result<Option<ContactMailboxes>> {
        let row: Option<(String, Vec<u8>)> = self
            .store
            .db
            .query_row(
                "SELECT mailboxes, pass_seed FROM contact_mailboxes WHERE root = ?1",
                params![&root[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((json, seed)) = row else { return Ok(None) };
        let list: Vec<MailboxAddr> = serde_json::from_str(&json).unwrap_or_default();
        let seed = Zeroizing::new(key32(&seed)?);
        if list.is_empty() || seed.iter().all(|b| *b == 0) {
            return Ok(None);
        }
        Ok(Some((list, seed)))
    }

    /// Mail that failed to reach a contact's devices directly at least once, for contacts whose
    /// relay mailbox we know (§9.4). Grouped by contact, each envelope once.
    pub fn due_for_mailbox(&self, now_ms: i64) -> Result<Vec<MailOut>> {
        let me = self.root();
        let mut st = self.store.db.prepare(
            "SELECT DISTINCT o.root, e.json FROM outbox o JOIN envelopes e ON e.env_id = o.env_id
             WHERE o.attempts > 0 AND o.mailed = 0 AND o.next_at_ms <= ?1 + 3600000
             ORDER BY o.root, e.hlc_ms",
        )?;
        let rows: Vec<(Vec<u8>, String)> =
            st.query_map(params![now_ms], |r| Ok((r.get(0)?, r.get(1)?)))?.filter_map(|r| r.ok()).collect();
        drop(st);
        let mut out: Vec<MailOut> = Vec::new();
        for (root, json) in rows {
            let root = key32(&root)?;
            if root == me {
                continue;
            }
            let Ok(env) = Envelope::from_json(&json) else { continue };
            // Group messages never go to relay mailboxes (§4.8.4).
            if json.len() > mailbox::MAX_MAIL_ENVELOPE || env.group_epoch.is_some() {
                continue;
            }
            match out.last_mut() {
                Some(o) if o.root == root => {
                    if !o.envelopes.iter().any(|e| e.id == env.id) {
                        o.envelopes.push(env)
                    }
                }
                _ => {
                    if let Some((mailboxes, pass_seed)) = self.contact_mailboxes(&root)? {
                        out.push(MailOut { root, mailboxes, pass_seed, envelopes: vec![env] });
                    }
                }
            }
        }
        Ok(out)
    }

    /// These envelopes wait in the contact's relay mailbox now: stop trying its devices directly.
    /// Relays never hold files, so a message whose file we hold stays queued for direct pushes
    /// (never mailed again) until a push of it is acked, which brings the file across (§9.4).
    pub fn mailboxed(&mut self, root: &PublicKey, env_ids: &[String]) -> Result<()> {
        let mut with_file = Vec::new();
        for id in env_ids {
            let blobs = self.blob_refs_of(id)?;
            with_file.push(!blobs.is_empty() && blobs.iter().any(|s| self.has_blob(s)));
        }
        let tx = self.store.db.unchecked_transaction()?;
        for (id, file) in env_ids.iter().zip(with_file) {
            if file {
                tx.execute(
                    "UPDATE outbox SET mailed = 1 WHERE env_id = ?1 AND root = ?2",
                    params![id, &root[..]],
                )?;
            } else {
                tx.execute("DELETE FROM outbox WHERE env_id = ?1 AND root = ?2", params![id, &root[..]])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Where fetching from one of our own mailboxes left off.
    pub fn mail_seq(&self, relay_url: &str) -> Result<u64> {
        Ok(self
            .store
            .meta(&format!("mail_seq:{relay_url}"))?
            .and_then(|v| v.try_into().ok())
            .map(u64::from_be_bytes)
            .unwrap_or(0))
    }

    pub fn set_mail_seq(&self, relay_url: &str, seq: u64) -> Result<()> {
        self.store.set_meta(&format!("mail_seq:{relay_url}"), &seq.to_be_bytes())
    }

    /// The device keys and certificate a mailbox registration needs.
    pub fn register_sig(&self, relay_id: &PublicKey, challenge: &[u8; 32]) -> [u8; 64] {
        mailbox::register_sig(&self.dev, relay_id, challenge)
    }

    /// A number kept in the store's meta table (0 when unset).
    pub fn store_meta_i64(&self, k: &str) -> Result<i64> {
        Ok(self
            .store
            .meta(k)?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map(i64::from_be_bytes)
            .unwrap_or(0))
    }

    pub fn set_store_meta_i64(&self, k: &str, v: i64) -> Result<()> {
        self.store.set_meta(k, &v.to_be_bytes())
    }

    pub(crate) fn approved_roots(&self) -> Result<Vec<PublicKey>> {
        let mut st = self.store.db.prepare("SELECT root FROM contacts WHERE state = ?1")?;
        let rows: Vec<Vec<u8>> = st
            .query_map(params![ContactState::Approved.as_str()], |r| r.get(0))?
            .filter_map(|r| r.ok())
            .collect();
        rows.iter().map(|r| key32(r)).collect()
    }

    // -----------------------------------------------------------------------------------------
    // Outbox

    /// What is due now, grouped per device (at most `envelopes::MAX_PUSH` each).
    pub fn due(&self, now_ms: i64) -> Result<Vec<Outgoing>> {
        self.store.db.execute("DELETE FROM outbox WHERE expires_at_ms < ?1", params![now_ms])?;
        let mut st = self.store.db.prepare(
            "SELECT o.device_sign, o.root, e.json FROM outbox o JOIN envelopes e ON e.env_id = o.env_id
             WHERE o.next_at_ms <= ?1 ORDER BY o.device_sign, e.hlc_ms",
        )?;
        let rows = st.query_map(params![now_ms], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(2)?))
        })?;
        let mut out: Vec<Outgoing> = Vec::new();
        for row in rows {
            let (dev, root, json) = row?;
            let (dev, root) = (key32(&dev)?, key32(&root)?);
            let Ok(env) = Envelope::from_json(&json) else { continue };
            match out.last_mut() {
                Some(o)
                    if o.device_sign_pub == dev
                        && o.envelopes.len() < veasna_proto::frames::MAX_PUSH_ENVELOPES =>
                {
                    o.envelopes.push(env)
                }
                _ => out.push(Outgoing { device_sign_pub: dev, root, envelopes: vec![env] }),
            }
        }
        Ok(out)
    }

    /// A device acknowledged these envelopes. Returns a `MessageUpdated` for each message that
    /// got its delivered tick now, so the chat on screen redraws it.
    pub fn delivered(&mut self, device_sign: &PublicKey, env_ids: &[String]) -> Result<Vec<Event>> {
        let tx = self.store.db.unchecked_transaction()?;
        let mut ticked = Vec::new();
        for id in env_ids {
            tx.execute(
                "DELETE FROM outbox WHERE env_id = ?1 AND device_sign = ?2",
                params![id, &device_sign[..]],
            )?;
            let n = tx.execute(
                "UPDATE messages SET delivered = 1 WHERE env_id = ?1 AND outgoing = 1 AND delivered = 0
                 AND (SELECT root FROM devices WHERE device_sign = ?2) != ?3",
                params![id, &device_sign[..], &self.root()[..]],
            )?;
            if n > 0 {
                ticked.push(id.clone());
            }
        }
        tx.commit()?;
        let mut events = Vec::new();
        for id in ticked {
            if let Some(ev) = self.updated_event(&id)? {
                events.push(ev);
            }
        }
        Ok(events)
    }

    /// `MessageUpdated` for one of our messages, named by the chat it is in (contact or group).
    fn updated_event(&self, env_id: &str) -> Result<Option<Event>> {
        let conv: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT conv FROM messages WHERE env_id = ?1", params![env_id], |r| r.get(0))
            .optional()?;
        let Some(conv) = conv.and_then(|c| key32(&c).ok()) else { return Ok(None) };
        Ok(self
            .peer_of_conv(&conv)?
            .map(|peer| Event::MessageUpdated { contact_hex: hex::encode(peer), env_id: env_id.to_string() }))
    }

    /// Delivery to a device failed: try again later, backing off from 5 s up to 1 h.
    pub fn retry_later(&mut self, device_sign: &PublicKey, env_ids: &[String], now_ms: i64) -> Result<()> {
        let tx = self.store.db.unchecked_transaction()?;
        for id in env_ids {
            tx.execute(
                "UPDATE outbox SET attempts = attempts + 1,
                 next_at_ms = ?3 + min(CASE WHEN mailed = 1 THEN 600000 ELSE 3600000 END,
                                       5000 * (1 << min(attempts, 10)))
                 WHERE env_id = ?1 AND device_sign = ?2",
                params![id, &device_sign[..], now_ms],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Makes everything waiting for a device due now (it just came online).
    pub fn wake(&mut self, device_sign: &PublicKey) -> Result<()> {
        self.store
            .db
            .execute("UPDATE outbox SET next_at_ms = 0 WHERE device_sign = ?1", params![&device_sign[..]])?;
        Ok(())
    }

    /// Where a device said (in its card) it can be dialled: `(relay URLs, public addresses)`,
    /// the home relay first.
    pub fn card_hint(&self, device_sign: &PublicKey) -> Result<Option<(Vec<String>, Vec<SocketAddr>)>> {
        let mut st = self.store.db.prepare("SELECT hints FROM contacts")?;
        let want = hex::encode(device_sign);
        for row in st.query_map([], |r| r.get::<_, String>(0))? {
            // Each hint is `[device, relay, [addrs], [relays]?]`; older rows have no relays.
            let hints: Vec<Vec<serde_json::Value>> = serde_json::from_str(&row?).unwrap_or_default();
            for h in hints {
                if h.first().and_then(|d| d.as_str()) != Some(want.as_str()) {
                    continue;
                }
                let strings = |v: Option<&serde_json::Value>| -> Vec<String> {
                    v.and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                        .unwrap_or_default()
                };
                let mut relays = strings(h.get(3));
                if relays.is_empty()
                    && let Some(r) = h.get(1).and_then(|r| r.as_str()).filter(|r| !r.is_empty())
                {
                    relays.push(r.to_string());
                }
                let addrs = strings(h.get(2)).iter().filter_map(|a| a.parse().ok()).collect();
                return Ok(Some((relays, addrs)));
            }
        }
        // A group member who isn't a contact: the relays a member told us (§4.8.6).
        Ok(self.group_relays(device_sign)?.map(|r| (r, Vec::new())))
    }

    /// Device keys of everyone we know (contacts and our own other devices), for recognising
    /// their LAN beacons (PROTOCOL §6.3).
    pub fn known_device_keys(&self) -> Result<Vec<PublicKey>> {
        let mut st = self.store.db.prepare("SELECT device_sign FROM devices WHERE device_sign != ?1")?;
        let rows = st.query_map(params![&self.cert.device_sign_pub[..]], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|k| key32(&k).ok()).collect())
    }

    /// Who may connect to us directly: our own devices and every non-blocked contact or
    /// requester. A stranger may connect only to send a contact request (PROTOCOL §6.2).
    pub fn is_blocked(&self, root: &PublicKey) -> Result<bool> {
        Ok(self.contact_state(root)? == Some(ContactState::Blocked))
    }

    /// True when blobs may be accepted from this root (own account or approved contact).
    pub fn is_approved(&self, root: &PublicKey) -> Result<bool> {
        Ok(*root == self.root() || self.contact_state(root)? == Some(ContactState::Approved))
    }
}

fn random_i64() -> i64 {
    use rand_core::{OsRng, RngCore};
    // Positive, so ids read the same in every language.
    (OsRng.next_u64() >> 1) as i64
}

/// A file name safe to show and to save under: no folders, no control characters, at most 255
/// bytes.
pub fn clean_file_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut out: String = base.chars().filter(|c| !c.is_control()).collect();
    while out.len() > 255 {
        out.pop();
    }
    let out = out.trim().trim_start_matches('.').to_string();
    if out.is_empty() { "file".into() } else { out }
}

fn is_sha_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// The blobs of a message's file, part 0 first (PROTOCOL §5.3): `blob.sha256_hex`, then
/// `blob.parts` (or the top-level `parts` earlier notes of the format used). `None` for no file or
/// a malformed list.
pub(crate) fn file_parts(body: &Body) -> Option<Vec<String>> {
    let b = body.blob.as_ref()?;
    let rest = b.parts.as_ref().filter(|p| !p.is_empty()).or(body.parts.as_ref());
    let mut out = vec![b.sha256_hex.to_ascii_lowercase()];
    out.extend(rest.into_iter().flatten().map(|s| s.to_ascii_lowercase()));
    if out.len() > blob::MAX_PARTS || !out.iter().all(|s| is_sha_hex(s)) {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod target_tests {
    use super::*;

    const T0: i64 = 1_767_225_600_000;

    fn friends() -> (Core, Core) {
        let mk = |n: &str| {
            Core::create(Store::open(":memory:", &[7; 32]).expect("store"), n, T0).expect("account")
        };
        let (mut a, mut b) = (mk("Alice"), mk("Bob"));
        let link = b.card_link("https://relay.example.org/", &[], T0).expect("link");
        a.add_contact(&link, "hi", T0).expect("add");
        carry(&mut a, &mut b, T0 + 1);
        b.accept_contact(&a.root(), T0 + 2).expect("accept");
        carry(&mut b, &mut a, T0 + 3);
        (a, b)
    }

    fn carry(from: &mut Core, to: &mut Core, now: i64) {
        for o in from.due(now).expect("due") {
            if o.device_sign_pub != to.cert().device_sign_pub {
                continue;
            }
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            for e in &o.envelopes {
                to.receive(e, now).expect("receive");
            }
            from.delivered(&o.device_sign_pub, &ids).expect("delivered");
        }
    }

    /// PROTOCOL §4.5: targets are the decimal `random_id` (what Nokor IM sends); an envelope id
    /// from an earlier Lite build still names its message.
    #[test]
    fn targets_by_random_id_and_by_envelope_id() {
        let (mut a, mut b) = friends();
        let m = a.send_text(&b.root(), "Hello", None, T0 + 4).expect("send");
        carry(&mut a, &mut b, T0 + 5);
        let conv = b.conv_of(&a.root()).expect("conv");
        let got = &b.messages(&a.root(), 10).expect("m")[0];
        assert_eq!(a.target_ref(&m.env_id).expect("ref"), m.random_id.to_string());
        let by_rid = b.resolve_target(&conv, &a.root(), &m.random_id.to_string()).expect("rid");
        assert_eq!(by_rid.as_deref(), Some(got.env_id.as_str()));
        let legacy = b.resolve_target(&conv, &a.root(), &got.env_id).expect("env");
        assert_eq!(legacy.as_deref(), Some(got.env_id.as_str()));
        assert_eq!(b.resolve_target(&conv, &a.root(), "12345").expect("none"), None);
    }

    /// A reply names its message by `random_id` on the wire; an own reply from an earlier Lite
    /// build (which put its local id there) still finds its message.
    #[test]
    fn reply_quotes_by_random_id_and_old_local_ids() {
        let (mut a, mut b) = friends();
        let m = a.send_text(&b.root(), "Hello", None, T0 + 4).expect("send");
        carry(&mut a, &mut b, T0 + 5);
        let conv = b.conv_of(&a.root()).expect("conv");
        let got = b.messages(&a.root(), 10).expect("m")[0].clone();
        assert_eq!(b.reply_local_id(&conv, m.random_id, false), Some(got.id));
        assert_eq!(b.reply_local_id(&conv, got.id, true), Some(got.id), "old own reply");
        assert_eq!(b.reply_local_id(&conv, got.id, false), None, "a contact's local id means nothing here");
    }

    #[test]
    fn pin_and_unpin_messages_per_chat() {
        let (mut a, b) = friends();
        let m1 = a.send_text(&b.root(), "First", None, T0 + 4).expect("m1");
        let m2 = a.send_text(&b.root(), "Second", None, T0 + 5).expect("m2");
        assert!(a.pinned_messages(&b.root()).expect("empty").is_empty());

        a.pin_message(&b.root(), m1.id, T0 + 10).expect("pin1");
        a.pin_message(&b.root(), m2.id, T0 + 20).expect("pin2");
        let pins = a.pinned_messages(&b.root()).expect("pins");
        assert_eq!(pins.len(), 2);
        assert_eq!(pins[0].id, m2.id, "newest pinned first");
        assert_eq!(pins[1].id, m1.id);

        a.unpin_message(&b.root(), m2.id).expect("unpin2");
        let pins = a.pinned_messages(&b.root()).expect("pins after unpin");
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].id, m1.id);

        // Deleting a pinned message hides it from pinned_messages.
        a.delete_message(&b.root(), &m1.env_id, T0 + 30).expect("del");
        assert!(a.pinned_messages(&b.root()).expect("deleted hidden").is_empty());
    }

    #[test]
    fn send_file_with_caption_and_album_grouping() {
        let (mut a, mut b) = friends();
        let m1 = a
            .send_file_with_caption(
                &b.root(),
                b"img1",
                "a.jpg",
                "image/jpeg",
                Some("Trip photos"),
                None,
                T0 + 10,
            )
            .expect("img1");
        let m2 = a
            .send_file_with_caption(&b.root(), b"img2", "b.jpg", "image/jpeg", None, None, T0 + 11)
            .expect("img2");
        assert_eq!(m1.text, "Trip photos");
        assert_eq!(m2.text, "");
        carry(&mut a, &mut b, T0 + 12);
        let msgs = b.messages(&a.root(), 10).expect("msgs");
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].text, "Trip photos");
        assert_eq!(msgs[0].album_id, msgs[0].id);
        assert_eq!(msgs[1].album_id, msgs[0].id);
    }
}
