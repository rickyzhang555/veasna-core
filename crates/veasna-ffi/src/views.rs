//! What the app shows: plain records UniFFI can pass to Kotlin and Swift.

use veasna_core::{ContactState, Event};

#[derive(Debug, Clone, uniffi::Record)]
pub struct AppStatus {
    /// An account exists on this phone.
    pub account: bool,
    /// It is open and the device is running.
    pub open: bool,
    pub name: String,
    pub fingerprint: String,
    /// The 24 words were shown and checked.
    pub backed_up: bool,
}

/// One change for the app. `kind`: `request`, `accepted`, `message`, `updated`, `file`, `read`,
/// `profile`, `badges`, `refresh`, `devices`, `nearby` (Nearby changed: read `nearby_state`), or for a code this phone showed `paired` (with the
/// new contact) or `pair_failed` (with `error`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct UiEvent {
    pub kind: String,
    pub contact_hex: String,
    /// The message id, for `message` and `file`.
    pub id: i64,
    /// The name and note of a contact request.
    pub name: String,
    pub note: String,
    pub error: String,
}

impl UiEvent {
    pub(crate) fn simple(kind: &str, contact_hex: &str) -> Self {
        Self {
            kind: kind.into(),
            contact_hex: contact_hex.into(),
            id: 0,
            name: String::new(),
            note: String::new(),
            error: String::new(),
        }
    }

    pub(crate) fn of(ev: Event) -> Option<Self> {
        Some(match ev {
            Event::ContactRequest { root_hex, name, note } => {
                Self { name, note, ..Self::simple("request", &root_hex) }
            }
            Event::ContactAccepted { root_hex } => Self::simple("accepted", &root_hex),
            Event::MessageAdded { contact_hex, message_id } => {
                Self { id: message_id, ..Self::simple("message", &contact_hex) }
            }
            Event::MessageUpdated { contact_hex, .. } => Self::simple("updated", &contact_hex),
            Event::FileReady { contact_hex, message_id } => {
                Self { id: message_id, ..Self::simple("file", &contact_hex) }
            }
            Event::MessagesRead { contact_hex, .. } => Self::simple("read", &contact_hex),
            Event::ProfileChanged { root_hex } => Self::simple("profile", &root_hex),
            Event::BadgesChanged { root_hex } => Self::simple("badges", &root_hex),
            Event::ContactsChanged | Event::HistoryAdded { .. } => Self::simple("refresh", ""),
            Event::DevicesChanged { root_hex } => Self::simple("devices", &root_hex),
            Event::RelayAdminLinked => Self::simple("relay_admin", ""),
            Event::GroupChanged { group_hex } => Self::simple("group", &group_hex),
            Event::GroupInvite { group_hex, .. } => Self::simple("group_invite", &group_hex),
            Event::Duplicate | Event::Ignored | Event::RelaysChanged | Event::RelayAdminInvited => {
                return None;
            }
        })
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FileView {
    pub file_name: String,
    pub mime_type: String,
    pub size: u64,
    /// On this phone: it can be opened, saved or shown.
    pub available: bool,
    /// A file over 32 MiB, sent in parts (PROTOCOL §5.3).
    pub multi_part: bool,
    /// Parts on this phone and in all (1 and 1 for a one-blob file), for progress.
    pub parts_here: u32,
    pub parts_total: u32,
    /// A photo's or video's preview (PROTOCOL §5.4), shown before the file is here.
    pub preview: Option<PreviewView>,
}

/// A photo's or video's size, length and tiny JPEG (PROTOCOL §5.4). Every field may be missing.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PreviewView {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    /// Standard base64 of a JPEG, its long side at most 96 px.
    pub thumb_b64: Option<String>,
}

/// A sticker: a reference to one file in a pack (PROTOCOL §5.6). Show the app's own copy of a
/// built-in sticker only when `sha256` matches it; any other file comes from `sticker_file`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct StickerView {
    /// `builtin`, `server:<host>` or `p2p:<root hex>`.
    pub src: String,
    pub pack: String,
    pub id: String,
    pub sha256: String,
    pub size: u64,
    pub w: u32,
    pub h: u32,
    pub emoji: String,
    pub relays: Vec<String>,
}

impl From<veasna_core::stickers::Sticker> for StickerView {
    fn from(s: veasna_core::stickers::Sticker) -> Self {
        Self {
            src: s.src,
            pack: s.pack,
            id: s.id,
            sha256: s.sha256,
            size: s.size,
            w: s.w,
            h: s.h,
            emoji: s.emoji,
            relays: s.relays,
        }
    }
}

impl From<StickerView> for veasna_core::stickers::Sticker {
    fn from(s: StickerView) -> Self {
        Self {
            src: s.src,
            pack: s.pack,
            id: s.id,
            sha256: s.sha256,
            size: s.size,
            w: s.w,
            h: s.h,
            emoji: s.emoji,
            kind: "webp".into(),
            relays: s.relays,
        }
    }
}

/// A voice message's length and waveform (PROTOCOL §5.1).
#[derive(Debug, Clone, uniffi::Record)]
pub struct VoiceView {
    pub duration_ms: u64,
    /// 100 loudness samples of 0..=31.
    pub waveform: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Reaction {
    pub emoji: String,
    pub by_hex: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MessageView {
    pub id: i64,
    pub env_id: String,
    pub outgoing: bool,
    pub hlc_ms: i64,
    pub text: String,
    pub reply_to_id: Option<i64>,
    pub edited: bool,
    pub deleted: bool,
    pub delivered: bool,
    pub read: bool,
    pub reactions: Vec<Reaction>,
    pub file: Option<FileView>,
    /// A voice message: its file is the recording.
    pub voice: Option<VoiceView>,
    /// Played: by the contact (our message) or by us on any device (theirs).
    pub listened: bool,
    /// Who sent it: in a group, any member.
    pub sender_hex: String,
    /// The name the sender put on it, for group members who aren't contacts.
    pub sender_name: String,
    /// The `id` of the album's first item for a photo or video in an album, else 0: the first item
    /// draws the grid, the others have no row of their own.
    pub album_id: i64,
    /// A sticker message (its `text` is the emoji, shown until the file is here).
    pub sticker: Option<StickerView>,
}

/// A group chat (PROTOCOL §4.8). Its `uid_hex` stands wherever a chat takes a `root_hex`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupView {
    pub uid_hex: String,
    pub title: String,
    pub members: Vec<GroupMemberView>,
    /// This account left: the history stays, nothing is sent or received.
    pub left: bool,
    /// An admin took this account out (PROTOCOL §4.8.9); `left` is set too.
    pub removed: bool,
    /// Admins of the newest epoch, root hex (§4.8.7). Empty: no admin.
    pub admins: Vec<String>,
    pub i_admin: bool,
    /// Every member's app supports admins (§4.8.10): show admin tools, Claim admin and invites only then.
    pub all_support_admin: bool,
    /// Every member's app supports the owner rules (§4.8.10): show Remove admin, Step down, Make
    /// owner and Claim back only then.
    pub all_support_admin_v2: bool,
    /// The owner (§4.8.7), root hex; empty when the group has no admin.
    pub owner_hex: String,
    pub i_owner: bool,
    /// The owner the members replaced (§4.8.7.1), while they may claim the group back; else empty.
    pub prev_owner_hex: String,
    /// Until when the replaced owner may claim back and the owner can't hand on; 0 when not set.
    pub succession_until_ms: i64,
    /// This account may claim the group back (`claim_group_back`).
    pub can_claim_back: bool,
    /// The owner hasn't been seen for 30 days: the members' apps are replacing them.
    pub owner_away: bool,
    /// The last refused change or ownership change, in plain words; empty when none.
    pub notice: String,
    pub last: Option<MessageView>,
    pub unread: u32,
    pub updated_ms: i64,
    /// Muted until then (ms); 0 or a time passed: not muted.
    pub muted_until_ms: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupMemberView {
    pub root_hex: String,
    pub name: String,
    pub me: bool,
    pub contact: bool,
    pub admin: bool,
    pub supports_admin: bool,
    pub supports_admin_v2: bool,
    /// The owner (§4.8.7).
    pub owner: bool,
    /// Their place in the order of joining, from 0 (§4.8.7).
    pub joined: u32,
    /// When they last signed anything this device got (their clock), 0 when never.
    pub heard_ms: i64,
}

/// An invite into a group, waiting for an answer (PROTOCOL §4.8.8).
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupInviteView {
    pub group_hex: String,
    pub title: String,
    pub from_hex: String,
    pub from_name: String,
    pub members: Vec<String>,
    pub received_ms: i64,
    pub expires_ms: i64,
}

impl From<veasna_core::GroupInviteView> for GroupInviteView {
    fn from(i: veasna_core::GroupInviteView) -> Self {
        Self {
            group_hex: i.group_hex,
            title: i.title,
            from_hex: i.from_hex,
            from_name: i.from_name,
            members: i.members,
            received_ms: i.received_ms,
            expires_ms: i.expires_ms,
        }
    }
}

impl From<veasna_core::Group> for GroupView {
    fn from(g: veasna_core::Group) -> Self {
        Self {
            uid_hex: g.uid_hex,
            title: g.title,
            members: g
                .members
                .into_iter()
                .map(|m| GroupMemberView {
                    root_hex: m.root_hex,
                    name: m.name,
                    me: m.me,
                    contact: m.contact,
                    admin: m.admin,
                    supports_admin: m.supports_admin,
                    supports_admin_v2: m.supports_admin_v2,
                    owner: m.owner,
                    joined: m.joined,
                    heard_ms: m.heard_ms,
                })
                .collect(),
            left: g.left,
            removed: g.removed,
            admins: g.admins,
            i_admin: g.i_admin,
            all_support_admin: g.all_support_admin,
            all_support_admin_v2: g.all_support_admin_v2,
            owner_hex: g.owner_hex,
            i_owner: g.i_owner,
            prev_owner_hex: g.prev_owner_hex,
            succession_until_ms: g.succession_until_ms,
            can_claim_back: g.can_claim_back,
            owner_away: g.owner_away,
            notice: g.notice,
            last: g.last.map(MessageView::from),
            unread: g.unread,
            updated_ms: g.updated_ms,
            muted_until_ms: g.muted_until_ms,
        }
    }
}

impl From<veasna_core::Message> for MessageView {
    fn from(m: veasna_core::Message) -> Self {
        Self {
            id: m.id,
            env_id: m.env_id,
            outgoing: m.outgoing,
            hlc_ms: m.hlc_ms,
            text: m.text,
            reply_to_id: m.reply_to_id,
            edited: m.edited,
            deleted: m.deleted,
            delivered: m.delivered,
            read: m.read,
            reactions: m.reactions.into_iter().map(|(emoji, by_hex)| Reaction { emoji, by_hex }).collect(),
            file: m.file.map(|f| FileView {
                file_name: f.file_name,
                mime_type: f.mime_type,
                size: f.size,
                available: f.available,
                multi_part: f.multi_part,
                parts_here: f.parts_here,
                parts_total: f.parts_total,
                preview: f.preview.map(|p| PreviewView {
                    width: p.width,
                    height: p.height,
                    duration_ms: p.duration_ms,
                    thumb_b64: p.thumb_b64,
                }),
            }),
            voice: m.voice.map(|v| VoiceView { duration_ms: v.duration_ms, waveform: v.waveform }),
            listened: m.listened,
            sender_hex: m.sender_hex,
            sender_name: m.sender_name,
            album_id: m.album_id,
            sticker: m.sticker.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ContactView {
    pub root_hex: String,
    pub name: String,
    /// `approved`, `requested_in`, `requested_out` or `blocked`.
    pub state: String,
    pub note: String,
    pub fingerprint: String,
    pub safety_number: String,
    pub unread: u32,
    pub avatar: Option<String>,
    pub badges: u32,
    pub last: Option<MessageView>,
    /// Muted until then (ms); 0 or a time passed: not muted.
    pub muted_until_ms: i64,
}

impl ContactView {
    pub(crate) fn of(c: veasna_core::Contact, last: Option<MessageView>) -> Self {
        Self {
            state: state_name(c.state).into(),
            root_hex: c.root_hex,
            name: c.name,
            note: c.note,
            fingerprint: c.fingerprint,
            safety_number: c.safety_number,
            unread: c.unread,
            avatar: c.avatar,
            badges: c.badges,
            last,
            muted_until_ms: c.muted_until_ms,
        }
    }
}

fn state_name(s: ContactState) -> &'static str {
    match s {
        ContactState::Approved => "approved",
        ContactState::RequestedIn => "requested_in",
        ContactState::RequestedOut => "requested_out",
        ContactState::Blocked => "blocked",
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SearchHitView {
    pub root_hex: String,
    pub name: String,
    pub message: MessageView,
}

impl From<veasna_core::SearchHit> for SearchHitView {
    fn from(h: veasna_core::SearchHit) -> Self {
        Self { root_hex: h.root_hex, name: h.name, message: h.message.into() }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Connection {
    /// Connected to a home relay: contacts on other networks can reach this phone.
    pub online: bool,
    pub home_relay: Option<String>,
    pub relays: u32,
    pub mailboxes: u32,
    /// Messages waiting to go out.
    pub waiting: u32,
    pub relay_list_seq: Option<u64>,
}

impl From<veasna_core::net::NetStatus> for Connection {
    fn from(s: veasna_core::net::NetStatus) -> Self {
        Self {
            online: s.online,
            home_relay: s.home_relay,
            relays: s.relays as u32,
            mailboxes: s.mailboxes as u32,
            waiting: s.waiting as u32,
            relay_list_seq: s.relay_list_seq,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub this_device: bool,
    pub since_ms: i64,
}

/// The 4 pictures of the link check, and their names for screen readers.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Check {
    pub emoji: Vec<String>,
    pub names: Vec<String>,
}

impl Check {
    pub(crate) fn of(sas: [u8; 4]) -> Self {
        let pick = |i: &u8| veasna_proto::link::EMOJI[usize::from(*i) % 64];
        Self {
            emoji: sas.iter().map(|i| pick(i).0.to_string()).collect(),
            names: sas.iter().map(|i| pick(i).1.to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LinkAsk {
    pub device_name: String,
    pub check: Check,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Alert {
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Picture {
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ReputationView {
    pub score: u32,
    pub level: u8,
    pub level_name: String,
    pub username: String,
    pub witnesses: u32,
}

/// How a contact is (PROTOCOL §9.8).
#[derive(Debug, Clone, uniffi::Record)]
pub struct StatusView {
    pub root_hex: String,
    /// `online`, `away`, `offline` or `recently` (unknown or hidden).
    pub state: String,
    /// When they were last online (ms), 0 when unknown.
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PersonView {
    pub root_hex: String,
    pub name: String,
    pub own: bool,
    pub fingerprint: String,
    pub safety_number: String,
    pub badges: u32,
    pub avatar: Option<String>,
    pub avatar_ready: bool,
    pub reputation: Option<ReputationView>,
    /// "safe", "partial", "none", or empty for yourself (PROTOCOL §2.4).
    pub pq_status: String,
    pub pq_devices: u32,
    /// Devices that also sign every message with ML-DSA (PROTOCOL §2.4.1).
    pub pq_signing: u32,
}

impl From<veasna_core::Person> for PersonView {
    fn from(p: veasna_core::Person) -> Self {
        Self {
            root_hex: p.root_hex,
            name: p.name,
            own: p.own,
            fingerprint: p.fingerprint,
            safety_number: p.safety_number,
            badges: p.badges,
            avatar: p.avatar,
            avatar_ready: p.avatar_ready,
            pq_status: p.pq_status,
            pq_devices: p.pq_devices,
            pq_signing: p.pq_signing,
            reputation: p.reputation.map(|r| ReputationView {
                score: r.score,
                level: r.level,
                level_name: r.level_name,
                username: r.username,
                witnesses: r.witnesses,
            }),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct EndorseView {
    /// `not_contact`, `too_soon`, `done`, `need_trusted` or `yes`.
    pub state: String,
    /// For `too_soon`: from when.
    pub from_ms: i64,
}

impl From<veasna_core::EndorseState> for EndorseView {
    fn from(s: veasna_core::EndorseState) -> Self {
        use veasna_core::EndorseState as S;
        let (state, from_ms) = match s {
            S::NotContact => ("not_contact", 0),
            S::TooSoon { from_ms } => ("too_soon", from_ms),
            S::Done => ("done", 0),
            S::NeedTrusted => ("need_trusted", 0),
            S::Yes => ("yes", 0),
        };
        Self { state: state.into(), from_ms }
    }
}

/// A `@@name` certificate and how many people vouch for it (PROTOCOL §2.7.3).
#[derive(Debug, Clone, uniffi::Record)]
pub struct NameCertView {
    pub name: String,
    pub registrar_hex: String,
    pub issued_ms: i64,
    /// Witnesses besides the registrar.
    pub witnesses: u32,
    /// The name may be shown (at least one witness besides the registrar).
    pub shown: bool,
    /// The `.veasna-cert` file text, to save or share.
    pub file: String,
}

impl From<veasna_core::NameView> for NameCertView {
    fn from(v: veasna_core::NameView) -> Self {
        let others = v.witnesses.iter().filter(|w| w.witness != v.cert.registrar).count();
        Self {
            name: v.cert.name.clone(),
            registrar_hex: hex::encode(v.cert.registrar),
            issued_ms: v.cert.issued_at_ms as i64,
            witnesses: others as u32,
            shown: v.shown(),
            file: v.file(),
        }
    }
}

/// One person found in the member directory (PROTOCOL §2.7.5).
#[derive(Debug, Clone, uniffi::Record)]
pub struct DirEntryView {
    pub root_hex: String,
    /// Without the `@@`.
    pub name: String,
    pub level: u8,
    pub display: String,
    /// For `dir_thumb`; empty when they have no public photo.
    pub thumb_sha: String,
    pub in_contacts: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DirSettingsView {
    pub by_display: bool,
    pub photo: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct StandingView {
    pub score: u32,
    pub level: u8,
    pub endorsements_left: Option<u32>,
    pub can_endorse: bool,
    pub name: Option<String>,
    /// `first`, `change`, `repick` or "" (can't pick a name now).
    pub may_pick: String,
}

impl From<veasna_proto::mailbox::RepStanding> for StandingView {
    fn from(s: veasna_proto::mailbox::RepStanding) -> Self {
        Self {
            score: s.score,
            level: s.level,
            endorsements_left: s.endorsements_left,
            can_endorse: s.can_endorse,
            name: s.name,
            may_pick: s.may_pick,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct EndorsementView {
    pub root_hex: String,
    pub name: String,
    pub reason: String,
    pub issued_ms: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SettingsView {
    pub relays: Vec<String>,
    pub mailboxes: Vec<String>,
    pub lan: bool,
    pub backed_up: bool,
    pub notify: bool,
    pub notify_text: bool,
}

impl From<crate::settings::Settings> for SettingsView {
    fn from(s: crate::settings::Settings) -> Self {
        Self {
            relays: s.relays,
            mailboxes: s.mailboxes,
            lan: s.lan,
            backed_up: s.backed_up,
            notify: s.notify,
            notify_text: s.notify_text,
        }
    }
}

/// A picture made into a sticker file (`make_sticker`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct MadeStickerView {
    pub webp: Vec<u8>,
    pub w: u32,
    pub h: u32,
}

/// One sticker of a pack being published (`publish_sticker_pack`): an id (a-z, 0-9, `_`, `-`),
/// the file `make_sticker` made, its emoji and search words.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NewStickerView {
    pub id: String,
    pub webp: Vec<u8>,
    pub emoji: String,
    pub keywords: Vec<String>,
}

/// A link's preview card, once the person pressed Preview ([`crate::Messenger::link_preview`]).
#[derive(Debug, Clone, uniffi::Record)]
pub struct LinkPreviewView {
    /// The link as it was in the message.
    pub url: String,
    /// The site's name ("YouTube"), else the host without `www.`.
    pub site: String,
    pub title: String,
    /// The page's description; for YouTube, the channel.
    pub description: String,
    /// A JPEG of at most 640 px a side, made by the engine, or empty.
    pub picture: Vec<u8>,
    /// A video: draw a play button on the picture.
    pub video: bool,
}
