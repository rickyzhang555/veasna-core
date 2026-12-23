//! The direct transport: one iroh endpoint per device, the §6.2 exchange, and the delivery
//! loop. PROTOCOL §6.1 and §6.2; ARCHITECTURE.md §5.
//!
//! [`Node`] owns the [`Core`] behind a mutex. The engine stays synchronous; this module does the
//! waiting.

use crate::{Core, Event};
use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, broadcast};
use veasna_proto::beacon;
use veasna_proto::frames::{self, Frame, Hint, Message};
use veasna_proto::identity::{DeviceCert, PublicKey};
use veasna_proto::mailbox;
use veasna_proto::pairing;
use zeroize::Zeroizing;

pub mod partial;
mod pins;
mod public_relays;
mod relay_admin;
mod stickers;
pub use relay_admin::AdminActionDone;

/// The ALPN of the direct transport (PROTOCOL §6.1).
pub const ALPN: &[u8] = b"imcloud/p2p/1";
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// A transfer gives up only when no bytes move for this long, never after a fixed total (§6.2).
const STALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Bytes read or written per step of a big frame, each step under [`STALL_TIMEOUT`].
const STEP: usize = 64 * 1024;
const DIAL_TIMEOUT: Duration = Duration::from_secs(12);
/// How long a presence lookup may take (a mesh relay waits up to 1.5 s for its peers).
const LOCATE_TIMEOUT: Duration = Duration::from_secs(4);
/// Ask presence for one contact at most this often (§9.6).
const LOCATE_EVERY: Duration = Duration::from_secs(20);
/// Ask a contact's status at most this often (§9.8).
const STATUS_EVERY: Duration = Duration::from_secs(60);
/// How long a status question or a goodbye may take.
const STATUS_TIMEOUT: Duration = Duration::from_secs(4);
const GOODBYE_BUDGET: Duration = Duration::from_secs(2);
/// No beats this long after a goodbye.
const GOODBYE_QUIET: Duration = Duration::from_secs(60);
const TICK: Duration = Duration::from_secs(30);
/// The main round while the app is in the background.
const TICK_BACKGROUND: Duration = Duration::from_secs(120);

/// The route words in delivery reports for envelopes that came straight from the sender's device.
pub const VIA_DIRECT: &str = "direct P2P";

/// How the endpoint reaches the world.
#[derive(Clone, Debug, Default)]
pub struct NetConfig {
    /// Relays the user added. The relays of the signed relay list (§10) are used besides these:
    /// the list in the store, or the one built into this crate when that is newer.
    pub relays: Vec<RelayUrl>,
    /// Use only `relays`, `mailboxes` and a list already in the store: not the built-in list, and
    /// never the public iroh relays, which otherwise step in when no other relay works. With no
    /// relays at all, this device is reached on the LAN and by direct addresses only.
    pub own_relays_only: bool,
    /// Bind to this IPv4 address and port (port 0 = any).
    pub bind: Option<SocketAddr>,
    /// The app's version, sent in `hello` (§6.2).
    pub app: String,
    /// Send and listen for LAN beacons (§6.3).
    pub beacon: bool,
    /// Relay mailboxes this account keeps its offline mail in (PROTOCOL §9.2), at most 2. Their
    /// relays are added to `relays`.
    pub mailboxes: Vec<veasna_proto::mailbox::MailboxAddr>,
    /// More places to fetch the signed relay list (§10) from: `relays.json` URLs. A device with a
    /// list, such as the built-in one, also fetches from the relays in it, every 6 hours.
    pub relay_list_urls: Vec<String>,
    /// This device's name in plain words ("Lite on the command line"), shown to contacts in
    /// delivery reports (§4.5). Never an address. Empty: no name.
    pub device_name: String,
    /// This device's rank in the identity's task lease (§2.7.5): 1 always-on desktop, 2 desktop,
    /// 3 phone on Wi-Fi and charging, 4 other phone. `None`: take only a free lease.
    pub lease_rank: Option<u8>,
    /// Quick Drop on the LAN (§6.5): where taken drops are saved. `None`: off.
    pub quick_drop: Option<std::path::PathBuf>,
}

/// An open connection a device made to us, and the addresses it came from.
type Inbound = (Connection, BTreeSet<TransportAddr>);

/// A running device: the engine, its endpoint and its background tasks.
/// Direction of a live blob transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Send,
    Receive,
}

/// Lifecycle state of a live blob transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Active,
    Done,
    Cancelled,
    Failed,
}

/// Progress update for a blob upload or download (PROTOCOL §5 / §6.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferEvent {
    pub sha256_hex: String,
    pub direction: TransferDirection,
    pub done: u64,
    pub total: u64,
    pub bytes_per_sec: u64,
    pub state: TransferState,
}

/// Chunk size for streaming blob reads/writes so progress updates and cancellation stay responsive.
const BLOB_CHUNK: usize = 64 * 1024;
/// Minimum interval between intermediate progress events for one transfer.
const PROGRESS_EVERY: Duration = Duration::from_millis(100);

pub struct Node {
    core: Mutex<Core>,
    endpoint: Endpoint,
    /// Fresh dial hints from `hello` / `hello_ok` and from the app (beacon, tests).
    addrs: Mutex<HashMap<PublicKey, BTreeSet<TransportAddr>>>,
    /// Open connections other devices made to us, with the addresses they came from.
    inbound: Mutex<HashMap<PublicKey, Vec<Inbound>>>,
    /// The passes our mailbox sessions registered last; a change restarts them (§9.2).
    passes_seen: Mutex<Vec<String>>,
    mail_wake: Notify,
    /// Own mailboxes with a registered session now (relay URL).
    mail_up: Mutex<BTreeSet<String>>,
    /// Own mailbox relays that offer `presence` (§9.6): URL → (relay endpoint id, `presence_mesh`).
    presence: Mutex<HashMap<String, (PublicKey, bool)>>,
    /// Own mailbox relays that take beats (`presence_beat`, §9.8): URL → relay endpoint id.
    beat_relays: Mutex<HashMap<String, PublicKey>>,
    /// What we last told each of them, and when.
    beats_sent: Mutex<HashMap<String, (mailbox::BeatState, std::time::Instant)>>,
    /// When we said goodbye (§9.8): no beats for a minute after it.
    goodbye_at: Mutex<Option<std::time::Instant>>,
    /// Contacts' status answers this run, and when we asked: at most once a minute each.
    statuses: Mutex<HashMap<PublicKey, (std::time::Instant, crate::status::ContactStatus)>>,
    /// When we last asked presence for a contact, so we ask at most once every 20 s.
    located: Mutex<HashMap<PublicKey, std::time::Instant>>,
    /// When each device last said hello to us or answered ours (ms), this run.
    heard: Mutex<HashMap<PublicKey, i64>>,
    events: broadcast::Sender<Event>,
    transfers: broadcast::Sender<TransferEvent>,
    /// Blob sha256 hashes the user explicitly cancelled; skipped until resumed.
    cancelled_transfers: Mutex<HashSet<String>>,
    /// Blobs arriving now, readable before they are whole (§5.5).
    partials: Arc<partial::Partials>,
    kick: Notify,
    /// Envelopes being pushed to a device right now, `(device, env id)`: a round never waits
    /// for them, and never pushes them twice.
    in_flight: Mutex<HashSet<(PublicKey, String)>>,
    /// A relay mailbox put round is running.
    mail_busy: std::sync::atomic::AtomicBool,
    app: String,
    device_name: String,
    /// The task-lease rank (§2.7.5), 0 = none. Phones change it as they charge or leave Wi-Fi.
    lease_rank: std::sync::atomic::AtomicU8,
    quick_drop: std::sync::OnceLock<Arc<crate::quickdrop::QuickDrop>>,
    /// The app is in the background (a phone's screen is elsewhere): no timed LAN beacons, and the
    /// main round comes less often. Listening and answering go on.
    background: std::sync::atomic::AtomicBool,
    /// Coming back to the foreground: beacon at once.
    beacon_now: Notify,
}

/// Why a network step failed. Delivery failures are retried; they never reach the UI as errors.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("bind: {0}")]
    Bind(String),
    #[error("connect: {0}")]
    Connect(String),
    #[error("i/o: {0}")]
    Io(String),
    #[error("refused: {0}")]
    Refused(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("timed out")]
    Timeout,
    /// Pairing with a code failed; the text says why in plain words.
    #[error("{0}")]
    Pairing(String),
    /// The user cancelled an in-flight blob transfer.
    #[error("transfer cancelled")]
    Cancelled,
}

type NetResult<T> = Result<T, NetError>;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn io<E: std::fmt::Display>(e: E) -> NetError {
    NetError::Io(e.to_string())
}

async fn timed<T>(f: impl std::future::Future<Output = NetResult<T>>) -> NetResult<T> {
    tokio::time::timeout(IO_TIMEOUT, f).await.map_err(|_| NetError::Timeout)?
}

/// Reading or writing a blob frame of up to 100 MiB may take a while on a slow link.
async fn stalled<T>(f: impl std::future::Future<Output = NetResult<T>>) -> NetResult<T> {
    tokio::time::timeout(STALL_TIMEOUT, f).await.map_err(|_| NetError::Timeout)?
}

/// Writes a (big) frame in steps, giving up only when a step makes no progress for a minute.
#[allow(dead_code)]
async fn write_steps(send: &mut SendStream, bytes: &[u8]) -> NetResult<()> {
    for step in bytes.chunks(STEP) {
        stalled(async { send.write_all(step).await.map_err(io) }).await?;
    }
    Ok(())
}

/// Reads a frame of any size, giving up only when no bytes arrive for a minute (§6.2): a 32 MiB
/// part on a slow link takes as long as it takes.
async fn read_frame_steps(recv: &mut RecvStream) -> NetResult<Frame> {
    let mut h = [0u8; frames::HEADER];
    stalled(async { recv.read_exact(&mut h).await.map_err(io) }).await?;
    let (t, len) = frames::read_header(&h).map_err(|e| NetError::Protocol(e.to_string()))?;
    let mut payload = vec![0u8; len];
    let mut at = 0;
    while at < len {
        let end = (at + STEP).min(len);
        let got = stalled(async { recv.read(&mut payload[at..end]).await.map_err(io) }).await?;
        match got {
            Some(n) if n > 0 => at += n,
            _ => return Err(NetError::Protocol("stream ended inside a frame".into())),
        }
    }
    frames::decode_payload(t, payload).map_err(|e| NetError::Protocol(e.to_string()))
}

async fn write_msg(send: &mut SendStream, m: &Message) -> NetResult<()> {
    let bytes = frames::encode_json(m).map_err(|e| NetError::Protocol(e.to_string()))?;
    send.write_all(&bytes).await.map_err(io)
}

async fn read_frame(recv: &mut RecvStream) -> NetResult<Frame> {
    let mut h = [0u8; frames::HEADER];
    recv.read_exact(&mut h).await.map_err(io)?;
    let (t, len) = frames::read_header(&h).map_err(|e| NetError::Protocol(e.to_string()))?;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await.map_err(io)?;
    frames::decode_payload(t, payload).map_err(|e| NetError::Protocol(e.to_string()))
}

async fn read_msg(recv: &mut RecvStream) -> NetResult<Message> {
    match read_frame(recv).await? {
        Frame::Json(m) => Ok(m),
        Frame::Blob { .. } => Err(NetError::Protocol("unexpected blob".into())),
    }
}

/// A UDP socket on the beacon port, shared with other apps on this machine, joined to the group.
fn beacon_socket() -> std::io::Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let (group, port) = beacon::BEACON_ADDR;
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    s.join_multicast_v4(&group.into(), &std::net::Ipv4Addr::UNSPECIFIED)?;
    s.set_multicast_loop_v4(true)?;
    tokio::net::UdpSocket::from_std(s.into())
}

fn endpoint_id(key: &PublicKey) -> NetResult<iroh::EndpointId> {
    iroh::PublicKey::from_bytes(key).map_err(|e| NetError::Protocol(e.to_string()))
}

impl Node {
    /// Binds the endpoint with the device signing key and starts the accept and delivery loops.
    pub async fn start(mut core: Core, cfg: NetConfig) -> NetResult<Arc<Self>> {
        let secret = SecretKey::from_bytes(&core.endpoint_secret());
        let mut cfg = cfg;
        // The list built into this crate is taken only when it is newer than the one in the store,
        // so a new device, or a fork, has relays before it ever fetched a list.
        if !cfg.own_relays_only
            && let Err(e) = core.offer_relay_list(crate::relays::BUILT_IN_LIST, now_ms())
        {
            tracing::warn!("built-in relay list: {e}");
        }
        // The signed relay list (§10) gives the relays, and the mailboxes unless the app chose some.
        let list = core.relay_list(now_ms()).ok().flatten();
        if let Some(list) = &list {
            for u in crate::relays::relay_urls(list) {
                if let Ok(u) = u.parse::<RelayUrl>()
                    && !cfg.relays.contains(&u)
                {
                    cfg.relays.push(u);
                }
            }
            if cfg.mailboxes.is_empty() {
                cfg.mailboxes = crate::relays::list_mailboxes(list);
            }
        }
        let mut own_mailboxes = Vec::new();
        for m in cfg.mailboxes.iter().take(veasna_proto::mailbox::MAX_MAILBOXES) {
            let url = relay_url(&m.relay_url)
                .ok_or_else(|| NetError::Bind(format!("mailbox relay: {} is not a URL", m.relay_url)))?;
            let mut id = [0u8; 32];
            hex::decode_to_slice(&m.endpoint_id_hex, &mut id)
                .map_err(|_| NetError::Bind("mailbox endpoint id must be 64 hex".into()))?;
            if !cfg.relays.contains(&url) {
                cfg.relays.push(url.clone());
            }
            let m = veasna_proto::mailbox::MailboxAddr { relay_url: url.to_string(), ..m.clone() };
            own_mailboxes.push((url, id, m));
        }
        // No relay at all (a fork with its own list key and no list yet): the public ones, from
        // the start. With relays, `public_relays_loop` steps in only when none of them works.
        let public_now = cfg.relays.is_empty() && !cfg.own_relays_only;
        let relay_mode = if public_now {
            RelayMode::Custom(public_relays::relay_map())
        } else if cfg.relays.is_empty() {
            RelayMode::Disabled
        } else {
            let map = RelayMap::empty();
            for url in &cfg.relays {
                map.insert(url.clone(), Arc::new(iroh::RelayConfig::new(url.clone(), None)));
            }
            RelayMode::Custom(map)
        };
        let mut b = Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .relay_mode(relay_mode)
            .alpns(vec![ALPN.to_vec()]);
        if let Some(addr) = cfg.bind {
            b = b.bind_addr(addr).map_err(|e| NetError::Bind(e.to_string()))?;
        }
        let endpoint = b.bind().await.map_err(|e| NetError::Bind(e.to_string()))?;
        // §6.4: find devices by key at the list's pkarr services, and publish our home relay
        // there (never our addresses), so a contact whose card has no usable hint, or who moved
        // to another relay, is still found.
        let lookups: Vec<url::Url> = list
            .iter()
            .flat_map(|l| l.relays.iter())
            .filter(|r| r.has("dns"))
            .filter_map(|r| r.dns.as_deref()?.parse().ok())
            .filter(|u: &url::Url| u.scheme() == "https")
            .collect();
        public_relays::set_lookups(&endpoint, &lookups, public_now)?;
        let (events, _) = broadcast::channel(256);
        let (transfers, _) = broadcast::channel(256);
        let node = Arc::new(Self {
            core: Mutex::new(core),
            endpoint,
            addrs: Mutex::new(HashMap::new()),
            events,
            transfers,
            cancelled_transfers: Mutex::new(HashSet::new()),
            kick: Notify::new(),
            in_flight: Mutex::new(HashSet::new()),
            mail_busy: std::sync::atomic::AtomicBool::new(false),
            app: cfg.app,
            inbound: Mutex::new(HashMap::new()),
            passes_seen: Mutex::new(Vec::new()),
            mail_wake: Notify::new(),
            mail_up: Mutex::new(BTreeSet::new()),
            presence: Mutex::new(HashMap::new()),
            beat_relays: Mutex::new(HashMap::new()),
            beats_sent: Mutex::new(HashMap::new()),
            partials: Arc::default(),
            goodbye_at: Mutex::new(None),
            statuses: Mutex::new(HashMap::new()),
            located: Mutex::new(HashMap::new()),
            heard: Mutex::new(HashMap::new()),
            device_name: cfg.device_name,
            lease_rank: std::sync::atomic::AtomicU8::new(cfg.lease_rank.unwrap_or(0)),
            quick_drop: std::sync::OnceLock::new(),
            background: std::sync::atomic::AtomicBool::new(false),
            beacon_now: Notify::new(),
        });
        let list: Vec<_> = own_mailboxes.iter().map(|(_, _, m)| m.clone()).collect();
        node.core().set_own_mailboxes(&list, now_ms()).map_err(|e| NetError::Bind(e.to_string()))?;
        tokio::spawn(Self::accept_loop(node.clone()));
        tokio::spawn(Self::delivery_loop(node.clone()));
        for (url, id, _) in own_mailboxes {
            tokio::spawn(Self::mailbox_loop(node.clone(), url, id));
        }
        tokio::spawn(Self::relay_list_loop(node.clone(), cfg.relay_list_urls.clone()));
        if !cfg.own_relays_only && !public_now {
            tokio::spawn(Self::public_relays_loop(node.clone(), cfg.relays.clone(), lookups));
        }
        tokio::spawn(Self::reputation_loop(node.clone()));
        tokio::spawn(Self::history_loop(node.clone()));
        tokio::spawn(Self::relay_admin_loop(node.clone()));
        tokio::spawn(Self::pins_loop(node.clone()));
        if let Some(dir) = cfg.quick_drop {
            match crate::quickdrop::QuickDrop::start(&node, dir).await {
                Ok(q) => {
                    let _ = node.quick_drop.set(q);
                }
                Err(e) => tracing::warn!("Quick Drop off: {e}"),
            }
        }
        if cfg.beacon {
            match beacon_socket() {
                Ok(sock) => {
                    let sock = Arc::new(sock);
                    tokio::spawn(Self::beacon_send(node.clone(), sock.clone()));
                    tokio::spawn(Self::beacon_listen(node.clone(), sock));
                }
                Err(e) => tracing::warn!("LAN beacon off: {e}"),
            }
        }
        Ok(node)
    }

    /// Quick Drop (§6.5), when it is on.
    pub fn quick_drop(&self) -> Option<Arc<crate::quickdrop::QuickDrop>> {
        self.quick_drop.get().cloned()
    }

    /// This device's name in plain words.
    pub fn device_name(&self) -> String {
        self.device_name.clone()
    }

    /// The engine. Hold the guard briefly: the network tasks share it.
    pub fn core(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Events for the UI (messages, requests, accepts).
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    /// This device's endpoint id and current addresses.
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// The local sockets the endpoint listens on.
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Adds a way to reach a device (from the LAN beacon, a QR code, or a test).
    /// How this device is connected right now, for the app's status line.
    pub fn status(&self) -> NetStatus {
        use iroh::Watcher as _;
        let homes = self.endpoint.home_relay_status().get();
        let home = homes.iter().find(|r| r.is_connected()).map(|r| r.url().to_string());
        let (waiting, relay_list_seq) = {
            let c = self.core();
            let waiting = c.due(i64::MAX / 2).map(|d| d.iter().map(|o| o.envelopes.len()).sum()).unwrap_or(0);
            (waiting, c.relay_list(now_ms()).ok().flatten().map(|l| l.seq))
        };
        NetStatus {
            online: home.is_some(),
            home_relay: home,
            relays: homes.len(),
            mailboxes: self.mail_up.lock().unwrap_or_else(|p| p.into_inner()).len(),
            waiting,
            relay_list_seq,
        }
    }

    pub fn add_addr(&self, device: &PublicKey, addr: TransportAddr) {
        self.addrs.lock().unwrap_or_else(|p| p.into_inner()).entry(*device).or_default().insert(addr);
    }

    /// Wakes the delivery loop now (after sending something).
    pub fn kick(&self) {
        self.kick.notify_one();
    }

    /// Subscribes to live blob upload/download progress and cancellation updates.
    pub fn subscribe_transfers(&self) -> broadcast::Receiver<TransferEvent> {
        self.transfers.subscribe()
    }

    /// Cancels an active or pending blob transfer by its `sha256_hex`.
    /// Plaintext of a message's file from `offset` for a player, also from a part that is
    /// arriving right now (§5.5). `None`: not here yet; the part that holds `offset` is then asked
    /// for first in the next `need`. See [`Core::read_range`].
    pub fn read_range(
        &self,
        message_id: i64,
        offset: u64,
        max_len: usize,
    ) -> crate::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        let core = self.core();
        let got = core.read_range_from(message_id, offset, max_len, &|sha| self.partials.get(sha))?;
        if got.is_none()
            && let Some(sha) = core.part_at(message_id, offset)?
        {
            self.partials.want_first(&sha);
        }
        Ok(got)
    }

    pub fn cancel_transfer(&self, sha256_hex: &str) {
        let sha = sha256_hex.to_ascii_lowercase();
        self.cancelled_transfers.lock().unwrap_or_else(|p| p.into_inner()).insert(sha.clone());
        let _ = self.transfers.send(TransferEvent {
            sha256_hex: sha,
            direction: TransferDirection::Receive,
            done: 0,
            total: 0,
            bytes_per_sec: 0,
            state: TransferState::Cancelled,
        });
    }

    /// Clears a previous cancellation for `sha256_hex` and wakes the delivery loop to retry.
    pub fn resume_transfer(&self, sha256_hex: &str) {
        let sha = sha256_hex.to_ascii_lowercase();
        self.cancelled_transfers.lock().unwrap_or_else(|p| p.into_inner()).remove(&sha);
        self.kick();
    }

    fn is_transfer_cancelled(&self, sha256_hex: &str) -> bool {
        let sha = sha256_hex.to_ascii_lowercase();
        self.cancelled_transfers.lock().unwrap_or_else(|p| p.into_inner()).contains(&sha)
    }

    fn emit_transfer(
        &self,
        sha256_hex: &str,
        direction: TransferDirection,
        done: u64,
        total: u64,
        started: Instant,
        state: TransferState,
    ) {
        let elapsed = started.elapsed().as_secs_f64();
        let bytes_per_sec = if elapsed > 0.01 { (done as f64 / elapsed) as u64 } else { 0 };
        let _ = self.transfers.send(TransferEvent {
            sha256_hex: sha256_hex.to_string(),
            direction,
            done,
            total,
            bytes_per_sec,
            state,
        });
    }

    /// Streams a blob frame in chunks, reporting upload progress and aborting if cancelled.
    async fn write_blob_with_progress(&self, send: &mut SendStream, sha: &str, data: &[u8]) -> NetResult<()> {
        let frame = frames::encode_blob(data).map_err(|e| NetError::Protocol(e.to_string()))?;
        let header_end = (frames::HEADER + 64).min(frame.len());
        let total = data.len() as u64;
        let started = Instant::now();
        let mut last_emit = started;
        self.emit_transfer(sha, TransferDirection::Send, 0, total, started, TransferState::Active);

        if let Err(e) = stalled(async { send.write_all(&frame[..header_end]).await.map_err(io) }).await {
            self.emit_transfer(sha, TransferDirection::Send, 0, total, started, TransferState::Failed);
            return Err(e);
        }

        let mut offset = header_end;
        let mut done: u64 = 0;
        while offset < frame.len() {
            if self.is_transfer_cancelled(sha) {
                self.emit_transfer(
                    sha,
                    TransferDirection::Send,
                    done,
                    total,
                    started,
                    TransferState::Cancelled,
                );
                return Err(NetError::Cancelled);
            }
            let end = (offset + BLOB_CHUNK).min(frame.len());
            if let Err(e) = stalled(async { send.write_all(&frame[offset..end]).await.map_err(io) }).await {
                self.emit_transfer(sha, TransferDirection::Send, done, total, started, TransferState::Failed);
                return Err(e);
            }
            done += (end - offset) as u64;
            offset = end;
            if last_emit.elapsed() >= PROGRESS_EVERY {
                last_emit = Instant::now();
                self.emit_transfer(sha, TransferDirection::Send, done, total, started, TransferState::Active);
            }
        }
        self.emit_transfer(sha, TransferDirection::Send, total, total, started, TransferState::Done);
        Ok(())
    }

    /// Reads one frame; for a blob frame, streams chunks with download progress and cancellation.
    async fn read_frame_with_progress(&self, recv: &mut RecvStream) -> NetResult<Frame> {
        let mut h = [0u8; frames::HEADER];
        stalled(async { recv.read_exact(&mut h).await.map_err(io) }).await?;
        let (t, len) = frames::read_header(&h).map_err(|e| NetError::Protocol(e.to_string()))?;
        if t != frames::F_BLOB || len < 64 {
            let mut payload = vec![0u8; len];
            let mut at = 0;
            while at < len {
                let end = (at + STEP).min(len);
                let got = stalled(async { recv.read(&mut payload[at..end]).await.map_err(io) }).await?;
                match got {
                    Some(n) if n > 0 => at += n,
                    _ => return Err(NetError::Protocol("stream ended inside a frame".into())),
                }
            }
            return frames::decode_payload(t, payload).map_err(|e| NetError::Protocol(e.to_string()));
        }

        let mut head = [0u8; 64];
        stalled(async { recv.read_exact(&mut head).await.map_err(io) }).await?;
        let sha = std::str::from_utf8(&head).unwrap_or("").to_ascii_lowercase();
        let total = (len - 64) as u64;
        // The bytes collect where a player can read them as they come (§5.5).
        let incoming = self.partials.start(&sha, len - 64);
        let mut step = vec![0u8; BLOB_CHUNK];
        let started = Instant::now();
        let mut last_emit = started;
        self.emit_transfer(&sha, TransferDirection::Receive, 0, total, started, TransferState::Active);

        let mut offset = 64;
        while offset < len {
            if self.is_transfer_cancelled(&sha) {
                self.emit_transfer(
                    &sha,
                    TransferDirection::Receive,
                    (offset - 64) as u64,
                    total,
                    started,
                    TransferState::Cancelled,
                );
                return Err(NetError::Cancelled);
            }
            let end = (offset + BLOB_CHUNK).min(len);
            let piece = &mut step[..end - offset];
            if let Err(e) = stalled(async { recv.read_exact(piece).await.map_err(io) }).await {
                self.emit_transfer(
                    &sha,
                    TransferDirection::Receive,
                    (offset - 64) as u64,
                    total,
                    started,
                    TransferState::Failed,
                );
                return Err(e);
            }
            incoming.push(&step[..end - offset]);
            offset = end;
            if last_emit.elapsed() >= PROGRESS_EVERY {
                last_emit = Instant::now();
                self.emit_transfer(
                    &sha,
                    TransferDirection::Receive,
                    (offset - 64) as u64,
                    total,
                    started,
                    TransferState::Active,
                );
            }
        }
        // The same checks as `frames::decode_payload`, without copying the blob again.
        let bytes = incoming.finish();
        let mut sha256 = [0u8; 32];
        if hex::decode_to_slice(&sha, &mut sha256).is_err() || veasna_proto::sha256(&[&bytes]) != sha256 {
            self.emit_transfer(
                &sha,
                TransferDirection::Receive,
                total,
                total,
                started,
                TransferState::Failed,
            );
            return Err(NetError::Protocol("blob does not match its hash".into()));
        }
        let decoded = Frame::Blob { sha256, bytes };
        self.emit_transfer(&sha, TransferDirection::Receive, total, total, started, TransferState::Done);
        Ok(decoded)
    }

    /// Says goodbye to the relays (offline at once, §9.8), then stops the endpoint.
    pub async fn shutdown(&self) {
        self.say_goodbye().await;
        self.endpoint.close().await;
    }

    /// The relay our endpoint is homed on now, if connected.
    fn home_relay(&self) -> Option<String> {
        use iroh::Watcher as _;
        let homes = self.endpoint.home_relay_status().get();
        homes.iter().find(|r| r.is_connected()).map(|r| r.url().to_string())
    }

    /// The relays to reach this device through (§6.2 `relays`, §3.1 tag 0x03): the home relay,
    /// then another relay we keep a mailbox session on.
    pub fn my_relays(&self) -> Vec<String> {
        let mut out: Vec<String> = self.home_relay().into_iter().collect();
        let up = self.mail_up.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(second) = up.into_iter().find(|u| !out.contains(u)) {
            out.push(second);
        }
        out.truncate(frames::MAX_HINT_RELAYS);
        out
    }

    /// Adds relay paths to a device (from a hint, a card or a presence answer).
    fn add_relays<'a>(&self, device: &PublicKey, urls: impl IntoIterator<Item = &'a str>) -> usize {
        let set: BTreeSet<TransportAddr> =
            urls.into_iter().filter_map(relay_url).map(TransportAddr::Relay).collect();
        let n = set.len();
        if n > 0 {
            self.addrs.lock().unwrap_or_else(|p| p.into_inner()).entry(*device).or_default().extend(set);
        }
        n
    }

    /// Whether `device` said hello to us, or answered ours, in the last `ms`.
    pub(crate) fn heard_within(&self, device: &PublicKey, now: i64, ms: i64) -> bool {
        self.heard.lock().unwrap_or_else(|p| p.into_inner()).get(device).is_some_and(|t| now - *t <= ms)
    }

    fn note_hint(&self, device: &PublicKey, hint: Option<&Hint>) {
        {
            let mut heard = self.heard.lock().unwrap_or_else(|p| p.into_inner());
            if heard.len() > 4096 {
                heard.clear();
            }
            heard.insert(*device, now_ms());
        }
        let Some(h) = hint else { return };
        let mut set = BTreeSet::new();
        for url in h.relay_urls().into_iter().filter_map(relay_url) {
            set.insert(TransportAddr::Relay(url));
        }
        for a in h.addrs.iter().take(frames::MAX_HINT_ADDRS) {
            if let Ok(sa) = a.parse::<SocketAddr>() {
                set.insert(TransportAddr::Ip(sa));
            }
        }
        if !set.is_empty() {
            self.addrs.lock().unwrap_or_else(|p| p.into_inner()).entry(*device).or_default().extend(set);
        }
    }

    /// The hint we send: our home relay and public addresses only (§6.2, §7.3).
    fn my_hint(&self) -> Option<Hint> {
        let addr = self.endpoint.addr();
        let mut h = Hint::default();
        for a in &addr.addrs {
            match a {
                TransportAddr::Relay(url) if h.relay.is_empty() => h.relay = url.to_string(),
                TransportAddr::Ip(sa)
                    if veasna_proto::card::is_public(&sa.ip()) && h.addrs.len() < frames::MAX_HINT_ADDRS =>
                {
                    h.addrs.push(sa.to_string())
                }
                _ => {}
            }
        }
        let relays = self.my_relays();
        if relays.len() > 1 && relays.first() == Some(&h.relay) {
            h.relays = relays;
        }
        (!h.relay.is_empty() || !h.addrs.is_empty()).then_some(h)
    }

    // -----------------------------------------------------------------------------------------
    // LAN beacon (§6.3)

    fn quic_port(&self) -> Option<u16> {
        self.endpoint.bound_sockets().iter().find(|s| s.is_ipv4()).map(|s| s.port())
    }

    async fn beacon_send(self: Arc<Self>, sock: Arc<tokio::net::UdpSocket>) {
        let (group, port) = beacon::BEACON_ADDR;
        let to = SocketAddr::from((group, port));
        loop {
            if !self.in_background()
                && let Some(quic) = self.quic_port()
            {
                let me = self.core().cert().device_sign_pub;
                let _ = sock.send_to(&beacon::packet(&me, now_ms(), quic), to).await;
            }
            self.beacon_wait(Duration::from_millis(beacon::BEACON_EVERY_MS)).await;
        }
    }

    async fn beacon_listen(self: Arc<Self>, sock: Arc<tokio::net::UdpSocket>) {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
            let Some((tag, quic_port)) = beacon::parse(&buf[..n]) else { continue };
            let known = self.core().known_device_keys().unwrap_or_default();
            let now = now_ms();
            if let Some(dev) = known.iter().find(|k| beacon::matches(&tag, k, now)) {
                let addr = TransportAddr::Ip(SocketAddr::new(from.ip(), quic_port));
                let fresh = self
                    .addrs
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .entry(*dev)
                    .or_default()
                    .insert(addr);
                if fresh {
                    let _ = self.core().wake(dev);
                    self.kick();
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Receiving side

    async fn accept_loop(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let node = self.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                if conn.alpn() != ALPN {
                    return;
                }
                node.note_inbound(&conn);
                while let Ok((send, recv)) = conn.accept_bi().await {
                    let node = node.clone();
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        if let Err(e) = node.serve(&conn, send, recv).await {
                            tracing::debug!("serve: {e}");
                        }
                    });
                }
            });
        }
    }

    /// A device that dials in from a new address has restarted: its older connections to us are
    /// dead, and iroh would keep routing our own dials through them until they time out. Close them.
    fn note_inbound(&self, conn: &Connection) {
        let remote: PublicKey = *conn.remote_id().as_bytes();
        let here: BTreeSet<TransportAddr> = conn.paths().iter().map(|p| p.remote_addr().clone()).collect();
        let mut map = self.inbound.lock().unwrap_or_else(|p| p.into_inner());
        let list = map.entry(remote).or_default();
        list.retain(|(c, from)| {
            if c.close_reason().is_some() {
                return false;
            }
            if !here.is_empty() && from.is_disjoint(&here) {
                tracing::debug!(
                    "{}: dialed in from a new address, closing its old connection",
                    hex::encode(&remote[..4])
                );
                c.close(1u32.into(), b"superseded");
                return false;
            }
            true
        });
        list.push((conn.clone(), here));
    }

    async fn serve(&self, conn: &Connection, mut send: SendStream, mut recv: RecvStream) -> NetResult<()> {
        let remote: PublicKey = *conn.remote_id().as_bytes();
        let Message::Hello { cert_hex, hint, relay_list, .. } = timed(read_msg(&mut recv)).await? else {
            return Err(NetError::Protocol("expected hello".into()));
        };
        self.take_relay_list(&relay_list);
        let now = now_ms();
        let check = DeviceCert::verify_hex(&cert_hex, now, &[])
            .map_err(|e| e.to_string())
            .and_then(|c| {
                if c.device_sign_pub == remote {
                    Ok(c)
                } else {
                    Err("certificate is not for this connection".into())
                }
            })
            .and_then(|c| match self.core().is_blocked(&c.user_root_pub) {
                Ok(false) => Ok(c),
                _ => Err("blocked".into()),
            });
        let cert = match check {
            Ok(c) => c,
            Err(reason) => {
                let _ = write_msg(&mut send, &Message::Refused { reason: reason.clone() }).await;
                let _ = send.finish();
                return Err(NetError::Refused(reason));
            }
        };
        self.note_hint(&remote, hint.as_ref());
        // A device that reached us can be reached the same way (PROTOCOL §6.4): mail for it goes
        // out even when we never heard its beacon and its card had no address. These are fresh, so
        // they replace what we knew (an app that restarted listens on a new port).
        let fresh: BTreeSet<TransportAddr> = conn.paths().iter().map(|p| p.remote_addr().clone()).collect();
        if !fresh.is_empty() {
            self.addrs.lock().unwrap_or_else(|p| p.into_inner()).insert(remote, fresh);
        }
        let mine = hex::encode(self.core().cert().to_bytes());
        let my_list = self.core().signed_relay_list().ok().flatten().unwrap_or_default();
        write_msg(
            &mut send,
            &Message::HelloOk {
                cert_hex: mine,
                relay_list: my_list,
                app: self.app.clone(),
                hint: self.my_hint(),
            },
        )
        .await?;
        let envelopes = match timed(read_msg(&mut recv)).await? {
            Message::Push { envelopes } => envelopes,
            // History sync, only between devices of one account (§7.2).
            Message::SyncOffer { chats, since_ms } if cert.user_root_pub == self.core().root() => {
                return self.serve_sync(&cert, send, recv, chats, since_ms).await;
            }
            _ => return Err(NetError::Protocol("expected push".into())),
        };
        let mut accepted = 0u32;
        let mut events = Vec::new();
        // Messages from a contact that reached this device, for its delivery report (§4.5).
        let mut reached: Vec<(String, i64)> = Vec::new();
        let wanted = {
            let mut core = self.core();
            for env in envelopes.iter().take(frames::MAX_PUSH_ENVELOPES) {
                match core.receive(env, now) {
                    Ok(Event::Duplicate) => {}
                    Ok(ev) => {
                        tracing::debug!("envelope {} kind {}: {ev:?}", env.id, env.kind);
                        if matches!(ev, Event::MessageAdded { .. }) {
                            reached.push((env.id.clone(), env.random_id));
                        }
                        accepted += 1;
                        events.push(ev);
                    }
                    Err(e) => {
                        tracing::debug!("envelope {} from {}: {e}", env.id, hex::encode(cert.user_root_pub))
                    }
                }
            }
            // Files of messages we now hold (only approved senders' messages are stored, so an
            // unapproved sender is asked for nothing).
            let mut wanted = core
                .wanted_blobs(&envelopes)
                .unwrap_or_default()
                .into_iter()
                .filter(|sha| !self.is_transfer_cancelled(sha))
                .collect::<Vec<_>>();
            // A part someone is waiting to play comes first (§5.5).
            self.partials.order(&mut wanted);
            wanted
        };
        write_msg(&mut send, &Message::Need { blobs: wanted.clone() }).await?;
        loop {
            match self.read_frame_with_progress(&mut recv).await? {
                Frame::Json(Message::BlobsDone) => break,
                Frame::Blob { sha256, bytes } => {
                    let sha = hex::encode(sha256);
                    // Keep only what we asked for; the frame decoder already checked the hash.
                    if wanted.contains(&sha) {
                        match self.core().store_blob(&sha, &bytes, now_ms()) {
                            Ok(ready) => events.extend(ready),
                            Err(e) => tracing::debug!("blob {sha}: {e}"),
                        }
                    }
                }
                _ => return Err(NetError::Protocol("expected blobs_done".into())),
            }
        }
        {
            let mut core = self.core();
            if cert.user_root_pub != core.root() {
                // A message with a file is reported once the whole file is here (§4.5), from this
                // push or a later one that brought its last part.
                let mut items: Vec<(String, i64)> =
                    reached.into_iter().filter(|(id, _)| !core.file_missing(id)).collect();
                for (sender, item) in core.ready_file_reports(&events) {
                    if sender == cert.user_root_pub && !items.contains(&item) {
                        items.push(item);
                    }
                }
                if !items.is_empty() {
                    let _ = core.report_delivered(
                        &cert.user_root_pub,
                        &items,
                        VIA_DIRECT,
                        &self.device_name,
                        now,
                    );
                }
            }
            // The device is online: anything waiting for it can go now.
            let _ = core.wake(&remote);
        }
        write_msg(&mut send, &Message::Ack { accepted }).await?;
        let _ = send.finish();
        for ev in events {
            let _ = self.events.send(ev);
        }
        self.kick();
        // Let the ack reach the dialer before the stream is dropped.
        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Sending side

    /// Sends what is due. A round only starts work and never waits for it: each push runs on its
    /// own and records its device's result the moment it answers, so a new message goes out at
    /// once even while another device (an offline own device, a contact taking a large file) is
    /// still being dialled. Offline devices back off in the outbox (5 s up to 1 h).
    async fn delivery_loop(self: Arc<Self>) {
        loop {
            // A contact was approved or removed: mailbox sessions register their passes again.
            let passes = self.core().own_passes().unwrap_or_default();
            {
                let mut seen = self.passes_seen.lock().unwrap_or_else(|p| p.into_inner());
                if *seen != passes {
                    *seen = passes;
                    self.mail_wake.notify_waiters();
                }
            }
            if let Err(e) = self.core().announce_self(now_ms()) {
                tracing::debug!("announce this device: {e}");
            }
            if let Err(e) = self.core().sync_contacts(now_ms()) {
                tracing::debug!("contact snapshot: {e}");
            }
            let _ = self.core().set_own_relays(&self.my_relays());
            if let Err(e) = self.core().announce_pq(now_ms()) {
                tracing::debug!("post-quantum key record: {e}");
            }
            if let Err(e) = self.core().announce_pq_sig(now_ms()) {
                tracing::debug!("post-quantum signature records: {e}");
            }
            // Group healing rekeys, invites going again and capability notes (§4.8.7–§4.8.10).
            if let Err(e) = self.core().run_group_tasks(now_ms()) {
                tracing::debug!("group tasks: {e}");
            }
            // Unanswered contact requests go again, above all once we can be reached (§3.3).
            match self.core().resend_requests(now_ms()) {
                Ok(n) if n > 0 => tracing::debug!("sent {n} unanswered contact requests again"),
                Ok(_) => {}
                Err(e) => tracing::debug!("resending contact requests: {e}"),
            }
            self.start_pushes();
            self.start_mailbox_puts();
            let tick = if self.in_background() { TICK_BACKGROUND } else { TICK };
            tokio::select! {
                _ = self.kick.notified() => {}
                _ = tokio::time::sleep(tick) => {}
            }
        }
    }

    /// Starts a push for every device with due envelopes that aren't already on their way.
    fn start_pushes(self: &Arc<Self>) {
        let due = match self.core().due(now_ms()) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!("start_pushes due() failed: {e}");
                return;
            }
        };
        if !due.is_empty() {
            tracing::debug!("start_pushes: {} device(s) due", due.len());
        }
        for mut out in due {
            {
                let mut busy = self.in_flight.lock().unwrap_or_else(|p| p.into_inner());
                out.envelopes.retain(|e| !busy.contains(&(out.device_sign_pub, e.id.clone())));
                if out.envelopes.is_empty() {
                    continue;
                }
                for e in &out.envelopes {
                    busy.insert((out.device_sign_pub, e.id.clone()));
                }
            }
            let node = self.clone();
            tokio::spawn(async move {
                let ids: Vec<String> = out.envelopes.iter().map(|e| e.id.clone()).collect();
                // No fresh path to this device: ask presence first (§9.6), briefly.
                let fresh =
                    node.addrs.lock().unwrap_or_else(|p| p.into_inner()).contains_key(&out.device_sign_pub);
                if !fresh {
                    let _ = tokio::time::timeout(LOCATE_TIMEOUT, node.locate(&out.root)).await;
                }
                let mut r = node.push(&out.device_sign_pub, &out.root, out.envelopes.clone()).await;
                // The dial failed: ask where the contact is now, and try once more if that
                // turned up a path.
                if matches!(r, Err(NetError::Connect(_) | NetError::Timeout))
                    && tokio::time::timeout(LOCATE_TIMEOUT, node.locate(&out.root)).await.unwrap_or(0) > 0
                {
                    r = node.push(&out.device_sign_pub, &out.root, out.envelopes).await;
                }
                let ticked = {
                    let mut core = node.core();
                    match &r {
                        Ok(n) => {
                            tracing::debug!(
                                "pushed {} to {}: {n} accepted",
                                ids.len(),
                                hex::encode(out.device_sign_pub)
                            );
                            core.delivered(&out.device_sign_pub, &ids).unwrap_or_default()
                        }
                        Err(e) => {
                            tracing::debug!("push to {}: {e}", hex::encode(out.device_sign_pub));
                            let _ = core.retry_later(&out.device_sign_pub, &ids, now_ms());
                            Vec::new()
                        }
                    }
                };
                // The delivered ticks, for the chat on screen (sent without holding the core).
                for ev in ticked {
                    let _ = node.events.send(ev);
                }
                {
                    let mut busy = node.in_flight.lock().unwrap_or_else(|p| p.into_inner());
                    for id in ids {
                        busy.remove(&(out.device_sign_pub, id));
                    }
                }
                // More may have queued for this device while it was busy.
                if r.is_ok() {
                    node.kick();
                }
            });
        }
    }

    /// Leaves mail in relay mailboxes, beside direct pushes; one such round at a time.
    fn start_mailbox_puts(self: &Arc<Self>) {
        use std::sync::atomic::Ordering;
        if self.mail_busy.swap(true, Ordering::AcqRel) {
            return;
        }
        let node = self.clone();
        tokio::spawn(async move {
            node.put_own_mail().await;
            let mail = node.core().due_for_mailbox(now_ms()).unwrap_or_default();
            for out in mail {
                let ids: Vec<String> = out.envelopes.iter().map(|e| e.id.clone()).collect();
                match node.put_mail(&out).await {
                    Ok(done) if !done.is_empty() => {
                        tracing::debug!(
                            "{} of {} envelopes left in {}'s mailbox",
                            done.len(),
                            ids.len(),
                            hex::encode(&out.root[..4])
                        );
                        let _ = node.core().mailboxed(&out.root, &done);
                    }
                    Ok(_) => {}
                    Err(e) => tracing::debug!("mailbox put for {}: {e}", hex::encode(&out.root[..4])),
                }
            }
            node.mail_busy.store(false, Ordering::Release);
        });
    }

    fn dial_addr(&self, device: &PublicKey) -> NetResult<EndpointAddr> {
        let mut addrs: BTreeSet<TransportAddr> =
            self.addrs.lock().unwrap_or_else(|p| p.into_inner()).get(device).cloned().unwrap_or_default();
        if let Ok(Some((relays, ips))) = self.core().card_hint(device) {
            addrs.extend(relays.iter().filter_map(|r| relay_url(r)).map(TransportAddr::Relay));
            addrs.extend(ips.into_iter().map(TransportAddr::Ip));
        }
        Ok(EndpointAddr { id: endpoint_id(device)?, addrs })
    }

    /// One §6.2 exchange: hello + push (+ blobs_done) pipelined, then hello_ok, need, ack.
    async fn push(
        &self,
        device: &PublicKey,
        root: &PublicKey,
        envelopes: Vec<veasna_proto::envelope::Envelope>,
    ) -> NetResult<u32> {
        let target = self.dial_addr(device)?;
        tracing::debug!("dial {} at {:?}", hex::encode(&device[..4]), target.addrs);
        let conn = tokio::time::timeout(DIAL_TIMEOUT, self.endpoint.connect(target, ALPN))
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Connect(e.to_string()))?;
        tracing::debug!("connected {}", hex::encode(&device[..4]));
        let (mut send, mut recv) = conn.open_bi().await.map_err(io)?;
        let cert_hex = hex::encode(self.core().cert().to_bytes());
        let my_list = self.core().signed_relay_list().ok().flatten().unwrap_or_default();
        write_msg(
            &mut send,
            &Message::Hello {
                v: 1,
                cert_hex,
                relay_list: my_list,
                app: self.app.clone(),
                hint: self.my_hint(),
            },
        )
        .await?;
        // Files these envelopes point at, which the receiver may ask for (§6.2).
        let offered = self.core().blobs_of(&envelopes).unwrap_or_default();
        write_msg(&mut send, &Message::Push { envelopes }).await?;
        if offered.is_empty() {
            write_msg(&mut send, &Message::BlobsDone).await?;
        }
        let result = timed(async {
            match read_msg(&mut recv).await? {
                Message::HelloOk { cert_hex, hint, relay_list, .. } => {
                    self.take_relay_list(&relay_list);
                    let c = DeviceCert::verify_hex(&cert_hex, now_ms(), &[])
                        .map_err(|e| NetError::Protocol(e.to_string()))?;
                    if c.device_sign_pub != *device
                        || c.user_root_pub != *root
                        || conn.remote_id().as_bytes() != device
                    {
                        return Err(NetError::Protocol("device key mismatch".into()));
                    }
                    self.note_hint(device, hint.as_ref());
                }
                Message::Refused { reason } => return Err(NetError::Refused(reason)),
                _ => return Err(NetError::Protocol("unexpected reply".into())),
            }
            tracing::debug!("hello_ok from {}", hex::encode(&device[..4]));
            let Message::Need { blobs } = read_msg(&mut recv).await? else {
                return Err(NetError::Protocol("expected need".into()));
            };
            Ok(blobs)
        })
        .await;
        let result = match result {
            Ok(need) if !offered.is_empty() => {
                tracing::debug!("need {} of {} offered blobs", need.len(), offered.len());
                // Send at most what was asked, and only blobs of this push.
                for sha in need.iter().map(|h| h.to_ascii_lowercase()).filter(|h| offered.contains(h)) {
                    if self.is_transfer_cancelled(&sha) {
                        continue;
                    }
                    let data = self.core().blob(&sha).ok().flatten();
                    if let Some(data) = data {
                        self.write_blob_with_progress(&mut send, &sha, &data).await?;
                    }
                }
                write_msg(&mut send, &Message::BlobsDone).await?;
                Ok(())
            }
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };
        let result = match result {
            Err(e) => Err(e),
            Ok(()) => {
                timed(async {
                    match read_msg(&mut recv).await? {
                        Message::Ack { accepted } => Ok(accepted),
                        _ => Err(NetError::Protocol("expected ack".into())),
                    }
                })
                .await
            }
        };
        let _ = send.finish();
        conn.close(0u32.into(), b"done");
        result
    }

    // -----------------------------------------------------------------------------------------
    // History between own devices (PROTOCOL §7.2)

    /// The answering side: sync_reply, then sync_wanted → ack and fetch_blobs → blobs, until the
    /// dialer closes the stream.
    async fn serve_sync(
        &self,
        peer: &DeviceCert,
        mut send: SendStream,
        mut recv: RecvStream,
        chats: Vec<frames::SyncChat>,
        since_ms: i64,
    ) -> NetResult<()> {
        let (give, want) =
            self.core().sync_answer(&chats, since_ms, peer).map_err(|e| NetError::Protocol(e.to_string()))?;
        tracing::debug!(
            "history for {}: giving {}, wanting {}",
            hex::encode(&peer.device_sign_pub[..4]),
            give.len(),
            want.len()
        );
        write_msg(&mut send, &Message::SyncReply { envelopes: give, want }).await?;
        loop {
            let msg = match tokio::time::timeout(Duration::from_secs(60), read_msg(&mut recv)).await {
                Ok(Ok(m)) => m,
                // The dialer is done (or gone).
                _ => break,
            };
            match msg {
                Message::SyncWanted { envelopes } => {
                    let (n, events) = self.core().take_history(&envelopes, now_ms());
                    write_msg(&mut send, &Message::Ack { accepted: n }).await?;
                    self.history_events(n, events);
                }
                Message::FetchBlobs { blobs } => {
                    for w in blobs.iter().take(frames::MAX_FETCH_BLOBS) {
                        let sha = w.sha256_hex.to_ascii_lowercase();
                        if self.is_transfer_cancelled(&sha) {
                            continue;
                        }
                        let data = self.core().blob(&sha).ok().flatten();
                        if let Some(data) = data {
                            self.write_blob_with_progress(&mut send, &sha, &data).await?;
                        }
                    }
                    write_msg(&mut send, &Message::BlobsDone).await?;
                }
                _ => break,
            }
        }
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
        Ok(())
    }

    /// Old messages from an own device are not news: one HistoryAdded instead of an event (and a
    /// notification) for each message. Other events pass on.
    fn history_events(&self, n: u32, events: Vec<Event>) {
        if n == 0 {
            return;
        }
        for ev in events {
            match ev {
                Event::MessageAdded { .. } | Event::MessageUpdated { .. } | Event::MessagesRead { .. } => {}
                ev => {
                    let _ = self.events.send(ev);
                }
            }
        }
        let _ = self.events.send(Event::HistoryAdded { count: n });
    }

    /// The dialing side of a history sync with another device of ours. Returns how many
    /// envelopes and files arrived.
    pub async fn sync_history(&self, device: &PublicKey) -> NetResult<(u32, u32)> {
        let me = self.core().root();
        let target = self.dial_addr(device)?;
        let conn = tokio::time::timeout(DIAL_TIMEOUT, self.endpoint.connect(target, ALPN))
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Connect(e.to_string()))?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(io)?;
        let (cert_hex, my_list, chats) = {
            let c = self.core();
            (
                hex::encode(c.cert().to_bytes()),
                c.signed_relay_list().ok().flatten().unwrap_or_default(),
                c.sync_offer(0).map_err(|e| NetError::Protocol(e.to_string()))?,
            )
        };
        write_msg(
            &mut send,
            &Message::Hello {
                v: 1,
                cert_hex,
                relay_list: my_list,
                app: self.app.clone(),
                hint: self.my_hint(),
            },
        )
        .await?;
        write_msg(&mut send, &Message::SyncOffer { chats, since_ms: 0 }).await?;
        let peer = timed(async {
            match read_msg(&mut recv).await? {
                Message::HelloOk { cert_hex, relay_list, hint, .. } => {
                    self.take_relay_list(&relay_list);
                    let c = DeviceCert::verify_hex(&cert_hex, now_ms(), &[])
                        .map_err(|e| NetError::Protocol(e.to_string()))?;
                    if c.device_sign_pub != *device
                        || c.user_root_pub != me
                        || conn.remote_id().as_bytes() != device
                    {
                        return Err(NetError::Protocol("not one of our devices".into()));
                    }
                    self.note_hint(device, hint.as_ref());
                    Ok(c)
                }
                Message::Refused { reason } => Err(NetError::Refused(reason)),
                _ => Err(NetError::Protocol("unexpected reply".into())),
            }
        })
        .await?;
        let (envelopes, want) = match read_frame_steps(&mut recv).await? {
            Frame::Json(Message::SyncReply { envelopes, want }) => (envelopes, want),
            _ => return Err(NetError::Protocol("expected sync_reply".into())),
        };
        let (got, events) = self.core().take_history(&envelopes, now_ms());
        self.history_events(got, events);
        let give = self.core().sync_give(&want, &peer).map_err(|e| NetError::Protocol(e.to_string()))?;
        if !give.is_empty() {
            write_msg(&mut send, &Message::SyncWanted { envelopes: give }).await?;
            let _ = timed(read_msg(&mut recv)).await?;
        }
        let missing: Vec<_> = self
            .core()
            .missing_blobs()
            .unwrap_or_default()
            .into_iter()
            .filter(|w| !self.is_transfer_cancelled(&w.sha256_hex))
            .collect();
        let mut files = 0;
        if !missing.is_empty() {
            write_msg(&mut send, &Message::FetchBlobs { blobs: missing }).await?;
            loop {
                match self.read_frame_with_progress(&mut recv).await {
                    Ok(Frame::Json(Message::BlobsDone)) => break,
                    Ok(Frame::Blob { sha256, bytes }) => {
                        let ready = self.core().store_blob(&hex::encode(sha256), &bytes, now_ms());
                        if let Ok(ready) = ready {
                            files += 1;
                            for ev in ready {
                                let _ = self.events.send(ev);
                            }
                        }
                    }
                    // An app that doesn't do fetch_blobs answers nothing (§7.2).
                    _ => break,
                }
            }
        }
        let _ = send.finish();
        conn.close(0u32.into(), b"done");
        Ok((got, files))
    }

    /// Keeps history in step with the account's other devices: each one at start, and every 10
    /// minutes while it can be reached.
    async fn history_loop(self: Arc<Self>) {
        let last: Arc<Mutex<HashMap<PublicKey, std::time::Instant>>> = Arc::default();
        tokio::time::sleep(Duration::from_secs(8)).await;
        loop {
            let (devices, me) = {
                let c = self.core();
                (c.devices_of(&c.root(), now_ms()).unwrap_or_default(), c.cert().device_sign_pub)
            };
            // All own devices at once: an offline one never holds up the others.
            let mut round = tokio::task::JoinSet::new();
            for d in devices.into_iter().filter(|d| d.device_sign_pub != me) {
                let dev = d.device_sign_pub;
                let fresh = last
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&dev)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(600));
                if fresh {
                    continue;
                }
                let (node, last) = (self.clone(), last.clone());
                round.spawn(async move {
                    let r = node.sync_history(&dev).await;
                    let mut last = last.lock().unwrap_or_else(|p| p.into_inner());
                    match r {
                        Ok((n, f)) => {
                            tracing::debug!("history with {}: {n} new, {f} files", hex::encode(&dev[..4]));
                            last.insert(dev, std::time::Instant::now());
                        }
                        Err(e) => {
                            tracing::debug!("history with {}: {e}", hex::encode(&dev[..4]));
                            // Not reachable now: try again in 2 minutes, not every round.
                            if let Some(t) = std::time::Instant::now().checked_sub(Duration::from_secs(480)) {
                                last.insert(dev, t);
                            }
                        }
                    }
                });
            }
            while round.join_next().await.is_some() {}
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }

    // -----------------------------------------------------------------------------------------
    // The signed relay list (PROTOCOL §10)

    /// A list a peer passed on in `hello` / `hello_ok`.
    fn take_relay_list(&self, signed_json: &str) {
        if signed_json.is_empty() {
            return;
        }
        if self.core().offer_relay_list(signed_json, now_ms()).unwrap_or(false) {
            tracing::debug!("newer relay list from a peer");
            let _ = self.events.send(Event::RelaysChanged);
        }
    }

    /// Fetches the list soon after start, then every 6 hours.
    async fn relay_list_loop(self: Arc<Self>, bootstrap: Vec<String>) {
        let client = match list_client() {
            Ok(c) => c,
            Err(e) => return tracing::warn!("relay list fetch off: {e}"),
        };
        tokio::time::sleep(Duration::from_secs(2)).await;
        loop {
            let mut urls = self
                .core()
                .relay_list(now_ms())
                .ok()
                .flatten()
                .map(|l| crate::relays::list_urls(&l))
                .unwrap_or_default();
            urls.extend(bootstrap.iter().cloned());
            urls.dedup();
            for u in urls {
                let body = match client.get(&u).send().await {
                    Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(),
                    Ok(r) => {
                        tracing::debug!("relay list {u}: {}", r.status());
                        continue;
                    }
                    Err(e) => {
                        tracing::debug!("relay list {u}: {e}");
                        continue;
                    }
                };
                if self.core().offer_relay_list(&body, now_ms()).unwrap_or(false) {
                    tracing::debug!("newer relay list from {u}");
                    let _ = self.events.send(Event::RelaysChanged);
                }
                // One good answer is enough: all relays serve the same list.
                if !body.is_empty() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Reputation and badges from the relays (PROTOCOL §2.6, §2.7; veasna-relay `reputation`)

    /// Asks the list's relays for a person's score stamp and badge certificates, and keeps the
    /// valid ones. Anyone may ask. Returns true when something changed (and sends the event).
    pub async fn refresh_reputation(&self, root: &PublicKey) -> NetResult<bool> {
        let list = self
            .core()
            .relay_list(now_ms())
            .ok()
            .flatten()
            .ok_or_else(|| NetError::Refused("no relay list yet".into()))?;
        let mut last = NetError::Refused("no relay in the list keeps reputation".into());
        for r in list.relays.iter().filter(|r| r.has("reputation")) {
            let (Some(ep), Ok(url)) =
                (r.endpoint.as_deref(), crate::relays::base_url(&r.url).parse::<RelayUrl>())
            else {
                continue;
            };
            let mut id = [0u8; 32];
            if hex::decode_to_slice(ep, &mut id).is_err() {
                continue;
            }
            match self.ask_reputation(&url, &id, root).await {
                Ok(changed) => {
                    if changed {
                        let _ = self.events.send(Event::BadgesChanged { root_hex: hex::encode(root) });
                    }
                    return Ok(changed);
                }
                Err(e) => {
                    tracing::debug!("reputation from {}: {e}", r.name);
                    last = e;
                }
            }
        }
        Err(last)
    }

    async fn ask_reputation(
        &self,
        url: &RelayUrl,
        relay_id: &PublicKey,
        root: &PublicKey,
    ) -> NetResult<bool> {
        let mut s = self.relay_session_for(url, relay_id, mailbox::MAILBOX_VERSION, "reputation").await?;
        let root_hex = hex::encode(root);
        s.write(&mailbox::Frame::RepStamp { root: root_hex.clone() }).await?;
        let stamp = loop {
            match s.read().await? {
                mailbox::Frame::RepStampOk { stamp } => break stamp,
                mailbox::Frame::Error { code, message } => {
                    return Err(NetError::Refused(format!("{code}: {message}")));
                }
                _ => {}
            }
        };
        s.write(&mailbox::Frame::RepBadges { root: root_hex }).await?;
        let certs = loop {
            match s.read().await? {
                mailbox::Frame::RepBadgesOk { certs } => break certs,
                mailbox::Frame::Error { .. } => break Vec::new(),
                _ => {}
            }
        };
        s.close();
        let now = now_ms();
        let mut core = self.core();
        let mut changed = core.keep_stamp(&stamp, Some(root), now).unwrap_or(false);
        let honour = core.keep_honour(&certs).map_err(|e| NetError::Protocol(e.to_string()))?;
        if honour.contains(&core.root()) {
            let _ = core.honour_changed(now);
        }
        changed |= !honour.is_empty();
        Ok(changed)
    }

    /// Keeps our own and our contacts' stamps and badges fresh: soon after start, then every
    /// 6 hours (stamps are re-signed after 7 days and last 30).
    async fn reputation_loop(self: Arc<Self>) {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let mut round: u64 = 0;
        loop {
            // Stamps and badges every 6 hours; names, witnesses, the lease and waiting records
            // every hour.
            if round.is_multiple_of(6) {
                let mut people = vec![self.core().root()];
                people.extend(self.core().approved_roots().unwrap_or_default());
                for p in people {
                    if let Err(e) = self.refresh_reputation(&p).await {
                        tracing::debug!("reputation of {}: {e}", hex::encode(&p[..4]));
                    }
                }
            }
            if let Err(e) = self.rep_upkeep(round.is_multiple_of(24)).await {
                tracing::debug!("reputation upkeep: {e}");
            }
            round += 1;
            self.kick();
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    }

    /// Our name certificate and its witnesses from the relays, witnesses we owe contacts, the
    /// records waiting for a relay, and the task lease with its daily `recalc` (§2.7.3, §2.7.5).
    pub async fn rep_upkeep(&self, names: bool) -> NetResult<()> {
        let me = self.core().root();
        if names {
            let relays = self.rep_relays();
            for (url, id) in relays {
                match self.ask_name_cert(&url, &id, &me).await {
                    Ok(Some((cert, witnesses))) => {
                        if self.core().keep_name(&me, &cert, &witnesses, now_ms()).unwrap_or(false) {
                            let _ = self.core().rep_changed(now_ms());
                        }
                    }
                    Ok(None) => {}
                    Err(e) => tracing::debug!("name certificate from {url}: {e}"),
                }
            }
        }
        if let Ok(n) = self.core().witness_due(now_ms())
            && n > 0
        {
            tracing::debug!("witnessed {n} contact name(s)");
            self.kick();
        }
        let pending = self.core().rep_pending().unwrap_or_default();
        let rank = self.lease_rank.load(std::sync::atomic::Ordering::Relaxed);
        let lease = rank > 0 || !pending.is_empty();
        if !lease {
            return Ok(());
        }
        let mut s = self.rep_session_mine().await?;
        if !pending.is_empty() {
            let r = self
                .rep_write(&mut s, &mailbox::Frame::RepSubmit { recs: pending.clone(), recalc: false })
                .await;
            match r {
                Ok(mailbox::Frame::RepResults { results }) => {
                    // Try again later only what the relay was too busy for.
                    let done: Vec<_> = pending
                        .iter()
                        .zip(results.iter().map(String::as_str).chain(std::iter::repeat("")))
                        .filter(|(_, r)| !matches!(*r, "busy" | "rate_limited" | ""))
                        .map(|(p, _)| p.clone())
                        .collect();
                    let _ = self.core().rep_submitted(&done);
                }
                Ok(other) => tracing::debug!("rep_submit: {other:?}"),
                Err(e) => tracing::debug!("rep_submit: {e}"),
            }
        }
        if rank > 0 {
            s.write(&mailbox::Frame::RepLease { rank }).await?;
            let mine = loop {
                match s.read().await? {
                    mailbox::Frame::RepLeaseOk { mine, .. } => break mine,
                    mailbox::Frame::Error { code, .. } => {
                        tracing::debug!("rep_lease: {code}");
                        break false;
                    }
                    _ => {}
                }
            };
            let last: i64 = self.core().store_meta_i64("rep_recalc_ms").unwrap_or(0);
            if mine && now_ms() - last > 23 * 3600 * 1000 {
                let recs = self.core().evidence().unwrap_or_default();
                if !recs.is_empty() {
                    match self.rep_write(&mut s, &mailbox::Frame::RepSubmit { recs, recalc: true }).await {
                        Ok(mailbox::Frame::RepResults { .. }) => {
                            let _ = self.core().set_store_meta_i64("rep_recalc_ms", now_ms());
                        }
                        Ok(other) => tracing::debug!("recalc: {other:?}"),
                        Err(e) => tracing::debug!("recalc: {e}"),
                    }
                }
            }
        }
        s.close();
        Ok(())
    }

    /// This device's task-lease rank (§2.7.5): 1 always-on desktop, 2 desktop, 3 phone on Wi-Fi
    /// and charging, 4 other phone; 0 takes no lease.
    pub fn set_lease_rank(&self, rank: u8) {
        self.lease_rank.store(rank.min(4), std::sync::atomic::Ordering::Relaxed);
    }

    /// The app went to the background or came back. In the background the node sends no timed LAN
    /// or Quick Drop beacons and runs its main round every 2 minutes instead of 30 s, to save the
    /// battery; it still listens, answers probes and takes pushes. Coming back beacons at once and
    /// runs a round.
    pub fn set_background(&self, background: bool) {
        let was = self.background.swap(background, std::sync::atomic::Ordering::Relaxed);
        if was && !background {
            self.beacon_now.notify_waiters();
            self.kick();
        }
    }

    /// The app is in the background (see [`Node::set_background`]).
    pub fn in_background(&self) -> bool {
        self.background.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Waits until the next timed beacon is due: `every`, or at once on coming to the foreground.
    pub(crate) async fn beacon_wait(&self, every: Duration) {
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = self.beacon_now.notified() => {}
        }
    }

    /// The listed relays that keep reputation: `(url, endpoint id)`.
    fn rep_relays(&self) -> Vec<(RelayUrl, PublicKey)> {
        let Some(list) = self.core().relay_list(now_ms()).ok().flatten() else { return Vec::new() };
        list.relays.iter().filter(|r| r.has("reputation")).filter_map(|r| relay_target(r).ok()).collect()
    }

    /// A person's name certificate and witnesses at one relay.
    async fn ask_name_cert(
        &self,
        url: &RelayUrl,
        id: &PublicKey,
        root: &PublicKey,
    ) -> NetResult<Option<(String, Vec<String>)>> {
        let mut s = self.relay_session_for(url, id, mailbox::MAILBOX_VERSION, "reputation").await?;
        s.write(&mailbox::Frame::RepCert { root: hex::encode(root) }).await?;
        let r = loop {
            match s.read().await? {
                mailbox::Frame::RepCertOk { cert, witnesses } => {
                    break Ok((!cert.is_empty()).then_some((cert, witnesses)));
                }
                mailbox::Frame::Error { code, message } => {
                    break Err(NetError::Refused(format!("{code}: {message}")));
                }
                _ => {}
            }
        };
        s.close();
        r
    }

    /// Searches the member directory (§2.7.5): an exact `@@name` (anyone), and a search by name
    /// prefix or display name (Trusted and above, at least 3 characters).
    pub async fn dir_search(&self, q: &str) -> NetResult<Vec<mailbox::DirEntry>> {
        let q = q.trim();
        let bare = q.trim_start_matches("@@");
        let mut last = NetError::Refused("no relay in the list keeps reputation".into());
        for (url, id) in self.rep_relays() {
            let r: NetResult<Vec<mailbox::DirEntry>> = async {
                let mut s = self.relay_session_for(&url, &id, mailbox::MAILBOX_VERSION, "reputation").await?;
                let mut out: Vec<mailbox::DirEntry> = Vec::new();
                let mut asks = Vec::new();
                if !bare.is_empty() && bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    asks.push(mailbox::Frame::RepLookup { name: format!("@@{}", bare.to_ascii_lowercase()) });
                }
                if q.chars().count() >= 3 {
                    asks.push(mailbox::Frame::RepSearch { q: q.to_string() });
                }
                for ask in asks {
                    s.write(&ask).await?;
                    loop {
                        match s.read().await? {
                            mailbox::Frame::RepDir { results } => {
                                for r in results {
                                    if !out.iter().any(|o| o.root == r.root) {
                                        out.push(r);
                                    }
                                }
                                break;
                            }
                            mailbox::Frame::Error { code, message }
                                if code == "busy" || code == "rate_limited" =>
                            {
                                return Err(NetError::Refused(format!("{code}: {message}")));
                            }
                            mailbox::Frame::Error { .. } => break,
                            _ => {}
                        }
                    }
                }
                s.close();
                out.truncate(20);
                Ok(out)
            }
            .await;
            match r {
                Ok(v) => return Ok(v),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// A public directory thumbnail by its SHA-256 (checked).
    pub async fn dir_thumb(&self, sha_hex: &str) -> NetResult<Vec<u8>> {
        use sha2::{Digest, Sha256};
        let mut want = [0u8; 32];
        hex::decode_to_slice(sha_hex, &mut want).map_err(|_| NetError::Protocol("thumbnail hash".into()))?;
        let mut last = NetError::Refused("no relay in the list keeps reputation".into());
        for (url, id) in self.rep_relays() {
            let r: NetResult<Vec<u8>> = async {
                let mut s = self.relay_session_for(&url, &id, mailbox::MAILBOX_VERSION, "reputation").await?;
                s.write(&mailbox::Frame::RepThumb { sha: sha_hex.to_string() }).await?;
                let data = loop {
                    match s.read().await? {
                        mailbox::Frame::RepThumbOk { data } => break data,
                        mailbox::Frame::Error { code, message } => {
                            return Err(NetError::Refused(format!("{code}: {message}")));
                        }
                        _ => {}
                    }
                };
                s.close();
                let b = hex::decode(&data).map_err(|_| NetError::Protocol("thumbnail hex".into()))?;
                if b.len() > veasna_proto::rep::MAX_THUMB || <[u8; 32]>::from(Sha256::digest(&b)) != want {
                    return Err(NetError::Protocol("thumbnail doesn't match".into()));
                }
                Ok(b)
            }
            .await;
            match r {
                Ok(b) => return Ok(b),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    // -----------------------------------------------------------------------------------------
    // The loopback test contact

    /// Asks Jassica to chat (docs/features/loopback-test.md), and tells the delivery loop to try.
    pub fn add_loopback(&self) -> Result<PublicKey, crate::Error> {
        let now = now_ms();
        let mut core = self.core();
        let list = core.relay_list(now)?;
        let root = core.add_loopback(list.as_ref(), now)?;
        drop(core);
        self.kick();
        Ok(root)
    }

    // -----------------------------------------------------------------------------------------
    // Pairing codes (PROTOCOL §3.2), through a relay's pairing slots

    /// Opens a pairing slot and makes the code to read out. Finish with [`Node::pair_wait`].
    pub async fn pair_open(&self) -> NetResult<Pairing> {
        let list = self.core().relay_list(now_ms()).ok().flatten().ok_or_else(|| {
            NetError::Pairing("Pairing codes need the internet. Check the connection and try again.".into())
        })?;
        let relay = crate::relays::pairing_relay(&list)
            .ok_or_else(|| NetError::Pairing("No relay offers pairing codes right now.".into()))?;
        let (url, id) = relay_target(relay)?;
        let mut s = self.relay_session_for(&url, &id, mailbox::RENDEZVOUS_VERSION, "rendezvous").await?;
        s.write(&mailbox::Frame::RdvOpen {}).await?;
        let slot = match s.read().await? {
            mailbox::Frame::RdvSlot { slot, .. } => slot,
            mailbox::Frame::Error { code, .. } if code == "rate_limited" => {
                return Err(NetError::Pairing("Too many codes in a short time. Wait a few minutes.".into()));
            }
            other => return Err(NetError::Protocol(format!("expected rdv_slot, got {other:?}"))),
        };
        let code = pairing::Code::new(slot);
        let place = pairing::Place::Relay { endpoint_id_hex: hex::encode(id) };
        Ok(Pairing { code, place, session: s })
    }

    /// Waits for the other device to type the code, swaps cards and adds them. Both sides add each
    /// other, so the contact is approved on both without asking (the code proves both agreed).
    pub async fn pair_wait(&self, p: Pairing) -> NetResult<PublicKey> {
        let Pairing { code, place, mut session } = p;
        let r = self.pair_exchange(&mut session, code, &place, pairing::Role::Creator).await;
        let reason = if r.is_ok() { "done" } else { "cancel" };
        let _ = session.write(&mailbox::Frame::RdvClose { slot: code.slot, reason: reason.into() }).await;
        session.close();
        r
    }

    /// Joins a code someone read out, swaps cards and adds them.
    pub async fn pair_join(&self, code_text: &str) -> NetResult<PublicKey> {
        let code = pairing::Code::parse(code_text)
            .map_err(|_| NetError::Pairing("A code has 8 digits, like 482 51973.".into()))?;
        if code.is_lan() {
            return Err(NetError::Pairing(
                "This code is for the local network, which Veasna Lite can't pair over yet. Ask for a new code."
                    .into(),
            ));
        }
        let list = self.core().relay_list(now_ms()).ok().flatten().ok_or_else(|| {
            NetError::Pairing("Pairing codes need the internet. Check the connection and try again.".into())
        })?;
        let relay = crate::relays::slot_relay(&list, code.slot).ok_or_else(|| {
            NetError::Pairing("That code doesn't exist. Check the first three digits.".into())
        })?;
        let (url, id) = relay_target(relay)?;
        let place = pairing::Place::Relay { endpoint_id_hex: hex::encode(id) };
        let mut s = self.relay_session_for(&url, &id, mailbox::RENDEZVOUS_VERSION, "rendezvous").await?;
        s.write(&mailbox::Frame::RdvJoin { slot: code.slot }).await?;
        match s.read().await? {
            mailbox::Frame::RdvJoined { .. } => {}
            mailbox::Frame::Error { code: c, .. } if c == "no_such_slot" => {
                return Err(NetError::Pairing(
                    "That code has expired or was already used. Ask for a new one.".into(),
                ));
            }
            mailbox::Frame::Error { code: c, .. } if c == "rate_limited" => {
                return Err(NetError::Pairing("Too many tries in a short time. Wait a few minutes.".into()));
            }
            other => return Err(NetError::Protocol(format!("expected rdv_joined, got {other:?}"))),
        }
        let r = self.pair_exchange(&mut s, code, &place, pairing::Role::Joiner).await;
        let reason = match &r {
            Ok(_) => "done",
            Err(NetError::Pairing(m)) if m.contains("didn't match") => "wrong_code",
            Err(_) => "cancel",
        };
        let _ = s.write(&mailbox::Frame::RdvClose { slot: code.slot, reason: reason.into() }).await;
        s.close();
        r
    }

    async fn pair_exchange(
        &self,
        s: &mut RelaySessionV2,
        code: pairing::Code,
        place: &pairing::Place,
        role: pairing::Role,
    ) -> NetResult<PublicKey> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(pairing::CODE_TTL_MS as u64);
        let slot = code.slot;
        let mut joined = role == pairing::Role::Joiner;
        let mut inbox: std::collections::VecDeque<String> = Default::default();
        if role == pairing::Role::Creator {
            rdv_next(s, slot, &mut joined, &mut inbox, deadline, true).await?;
        }
        let (mut hs, mine) = pairing::Handshake::start(role, &code, place);
        s.write(&mailbox::Frame::RdvSend { slot, data: mine }).await?;
        let theirs = rdv_next(s, slot, &mut joined, &mut inbox, deadline, false).await?.unwrap_or_default();
        hs.finish(&theirs)
            .map_err(|_| NetError::Pairing("The other device sent something unexpected.".into()))?;
        let my_link = {
            let relay = self.endpoint.addr().addrs.iter().find_map(|a| match a {
                TransportAddr::Relay(u) => Some(u.to_string()),
                _ => None,
            });
            self.core()
                .card_link(relay.as_deref().unwrap_or(""), &[], now_ms())
                .map_err(|e| NetError::Protocol(e.to_string()))?
        };
        let sealed = hs.seal(&my_link).map_err(|e| NetError::Protocol(e.to_string()))?;
        s.write(&mailbox::Frame::RdvSend { slot, data: sealed }).await?;
        let their_sealed =
            rdv_next(s, slot, &mut joined, &mut inbox, deadline, false).await?.unwrap_or_default();
        let link = hs.open(&their_sealed).map_err(|_| {
            NetError::Pairing("The code didn't match. Check it and try again with a new code.".into())
        })?;
        let root = self
            .core()
            .add_contact(&link, "", now_ms())
            .map_err(|e| NetError::Pairing(format!("Paired, but their card can't be used: {e}.")))?;
        self.kick();
        Ok(root)
    }

    // -----------------------------------------------------------------------------------------
    // Relay mailboxes (PROTOCOL §9)

    /// Opens a session with a relay's own endpoint and agrees on version 2. Returns the stream and
    /// the `welcome` challenge.
    async fn relay_session(&self, url: &RelayUrl, relay_id: &PublicKey) -> NetResult<RelaySessionV2> {
        self.relay_session_for(url, relay_id, mailbox::MAILBOX_VERSION, "mailbox").await
    }

    /// Opens a session with a relay's own endpoint that offers `feature` (veasna-relay PROTOCOL.md).
    async fn relay_session_for(
        &self,
        url: &RelayUrl,
        relay_id: &PublicKey,
        version: u32,
        feature: &str,
    ) -> NetResult<RelaySessionV2> {
        open_relay_session(&self.endpoint, url, relay_id, version, feature).await
    }

    /// Leaves what this device made for its other devices in its own relay mailbox (§7, §9.2).
    async fn put_own_mail(&self) {
        let out = {
            let core = self.core();
            let envelopes = core.own_mail_due().unwrap_or_default();
            let mailboxes = core.own_mailboxes().unwrap_or_default();
            if envelopes.is_empty() || mailboxes.is_empty() {
                return;
            }
            crate::MailOut { root: core.root(), mailboxes, pass_seed: core.own_pass_seed(), envelopes }
        };
        match self.put_mail(&out).await {
            Ok(done) if !done.is_empty() => {
                tracing::debug!("{} envelopes left in our own mailbox", done.len());
                let _ = self.core().own_mailed(&done, now_ms());
            }
            Ok(_) => {}
            Err(e) => tracing::debug!("own mailbox put: {e}"),
        }
    }

    /// Leaves envelopes in one of a contact's mailboxes (§9.4). Returns the ids now held there.
    async fn put_mail(&self, out: &crate::MailOut) -> NetResult<Vec<String>> {
        let mut last = NetError::Refused("no mailbox".into());
        for m in &out.mailboxes {
            let (Some(url), Ok(id)) = (relay_url(&m.relay_url), hex::decode(&m.endpoint_id_hex)) else {
                continue;
            };
            let Ok(id) = <[u8; 32]>::try_from(id) else { continue };
            let pass_pub = hex::encode(mailbox::pass_public(&out.pass_seed));
            let mut done = Vec::new();
            let r: NetResult<()> = async {
                let mut s = self.relay_session(&url, &id).await?;
                for chunk in out.envelopes.chunks(mailbox::MAX_PUT) {
                    let mut envelopes = Vec::new();
                    let mut passes = Vec::new();
                    for e in chunk {
                        let mut env_id = [0u8; 32];
                        if hex::decode_to_slice(&e.id, &mut env_id).is_err() {
                            continue;
                        }
                        let Ok(v) = serde_json::from_str::<serde_json::Value>(&e.to_json()) else { continue };
                        envelopes.push(v);
                        passes.push(mailbox::PutPass {
                            id: e.id.clone(),
                            pass_pub_hex: pass_pub.clone(),
                            sig_hex: hex::encode(mailbox::pass_sign(&out.pass_seed, &env_id)),
                            slot: String::new(),
                        });
                    }
                    s.write(&mailbox::Frame::Put { envelopes, passes }).await?;
                    match s.read().await? {
                        mailbox::Frame::PutResult { items } => {
                            for i in items {
                                if i.delivered() {
                                    done.push(i.id);
                                } else {
                                    tracing::debug!("mailbox refused {}: {}", i.id, i.reason);
                                }
                            }
                        }
                        mailbox::Frame::Error { code, message } => {
                            return Err(NetError::Refused(format!("{code}: {message}")));
                        }
                        _ => return Err(NetError::Protocol("expected put_result".into())),
                    }
                }
                s.close();
                Ok(())
            }
            .await;
            match r {
                Ok(()) => return Ok(done),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// What this device says about itself now: away in the background, else active.
    fn beat_state(&self) -> mailbox::BeatState {
        if self.in_background() { mailbox::BeatState::Away } else { mailbox::BeatState::Active }
    }

    /// Sends a beat in an own mailbox session when one is due (§9.8). The relay's `beat_ok`
    /// comes back before the next `mail` and is skipped there.
    async fn beat_in_session(&self, s: &mut RelaySessionV2, key: &str) -> NetResult<()> {
        if self
            .goodbye_at
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some_and(|t| t.elapsed() < GOODBYE_QUIET)
        {
            return Ok(());
        }
        let state = self.beat_state();
        let last = self.beats_sent.lock().unwrap_or_else(|p| p.into_inner()).get(key).copied();
        if !crate::status::beat_due(last, state) {
            return Ok(());
        }
        let Ok(beat) = self.core().sign_beat(state, now_ms()) else { return Ok(()) };
        s.write(&mailbox::Frame::Beat { beat }).await?;
        // Noted even if the relay refuses it, so a relay that won't take beats isn't asked again
        // before the interval.
        self.beats_sent
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key.to_string(), (state, std::time::Instant::now()));
        tracing::debug!("beat {state:?} to {key}");
        Ok(())
    }

    /// The app is closing (or stopping its network): tells each relay that takes our beats that
    /// we're offline now (§9.8), so contacts see "last seen just now" at once. All relays at once,
    /// within 2 seconds; then no beats for a minute. Returns how many relays took it.
    pub async fn say_goodbye(&self) -> usize {
        *self.goodbye_at.lock().unwrap_or_else(|p| p.into_inner()) = Some(std::time::Instant::now());
        let relays: Vec<(String, PublicKey)> = self
            .beat_relays
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(u, id)| (u.clone(), *id))
            .collect();
        let jobs = relays.into_iter().map(|(url, id)| async move {
            let relay = relay_url(&url)?;
            let beat = self.core().sign_beat(mailbox::BeatState::Offline, now_ms()).ok()?;
            let mut s =
                self.relay_session_for(&relay, &id, mailbox::MAILBOX_VERSION, "presence_beat").await.ok()?;
            s.write(&mailbox::Frame::Beat { beat }).await.ok()?;
            let ok = loop {
                match s.inner.read_within(GOODBYE_BUDGET).await {
                    Ok(mailbox::Frame::BeatOk { results }) => {
                        break results.first().is_some_and(|r| r == "ok");
                    }
                    Ok(mailbox::Frame::Pong { .. } | mailbox::Frame::Unknown) => continue,
                    _ => break false,
                }
            };
            s.close();
            self.beats_sent
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(url.clone(), (mailbox::BeatState::Offline, std::time::Instant::now()));
            tracing::debug!("goodbye to {url}: {}", if ok { "ok" } else { "not taken" });
            ok.then_some(())
        });
        // A device keeps at most 2 own mailboxes (§9.2): both at once.
        let mut jobs: Vec<_> = jobs.collect();
        let second = if jobs.len() > 1 { jobs.pop() } else { None };
        let first = jobs.pop();
        let both = async {
            let (a, b) = tokio::join!(async { if let Some(f) = first { f.await } else { None } }, async {
                if let Some(f) = second { f.await } else { None }
            },);
            usize::from(a.is_some()) + usize::from(b.is_some())
        };
        tokio::time::timeout(GOODBYE_BUDGET, both).await.unwrap_or(0)
    }

    /// How these contacts are (§9.8): asked from their relay mailboxes at most once a minute
    /// each, at most 64 a frame; the best answer of two relays wins. When we hide our own status
    /// we see everyone as "recently" and ask nobody.
    pub async fn contact_statuses(
        &self,
        roots: &[PublicKey],
    ) -> Vec<(PublicKey, crate::status::ContactStatus)> {
        use crate::status::{ContactStatus, Visibility};
        if self.core().status_visibility().unwrap_or_default() == Visibility::Nobody {
            return roots.iter().map(|r| (*r, ContactStatus::RECENTLY)).collect();
        }
        // Who to ask, grouped by relay.
        let mut by_relay: HashMap<(String, PublicKey), Vec<(PublicKey, mailbox::StatusAsk)>> = HashMap::new();
        {
            let cached = self.statuses.lock().unwrap_or_else(|p| p.into_inner());
            let core = self.core();
            for root in roots {
                if cached.get(root).is_some_and(|(t, _)| t.elapsed() < STATUS_EVERY) {
                    continue;
                }
                let Ok(Some((ask, places))) = core.status_ask(root, now_ms()) else { continue };
                for m in places {
                    let mut id = [0u8; 32];
                    if hex::decode_to_slice(&m.endpoint_id_hex, &mut id).is_ok() {
                        by_relay.entry((m.relay_url.clone(), id)).or_default().push((*root, ask.clone()));
                    }
                }
            }
        }
        let mut fresh: HashMap<PublicKey, ContactStatus> = HashMap::new();
        let mut asked: HashSet<PublicKey> = HashSet::new();
        for ((url, id), asks) in by_relay {
            let Some(relay) = relay_url(&url) else { continue };
            for chunk in asks.chunks(64) {
                asked.extend(chunk.iter().map(|(r, _)| *r));
                let items: Vec<mailbox::StatusAsk> = chunk.iter().map(|(_, a)| a.clone()).collect();
                let answer: NetResult<Vec<mailbox::StatusEntry>> = async {
                    let mut s = self
                        .relay_session_for(&relay, &id, mailbox::MAILBOX_VERSION, "presence_status")
                        .await?;
                    s.write(&mailbox::Frame::Status { items }).await?;
                    let list = loop {
                        match s.inner.read_within(STATUS_TIMEOUT).await? {
                            mailbox::Frame::StatusList { items } => break items,
                            mailbox::Frame::Pong { .. } | mailbox::Frame::Unknown => continue,
                            mailbox::Frame::Error { code, .. } => return Err(NetError::Refused(code)),
                            _ => return Err(NetError::Protocol("expected status_list".into())),
                        }
                    };
                    s.close();
                    Ok(list)
                }
                .await;
                match answer {
                    Ok(list) => {
                        for e in list {
                            let Some((root, _)) = chunk.iter().find(|(_, a)| a.mailbox == e.mailbox) else {
                                continue;
                            };
                            let st = ContactStatus { state: e.state, last_seen_ms: e.last_seen_ms };
                            let best = fresh.get(root).map_or(st, |b| b.best(st));
                            fresh.insert(*root, best);
                        }
                    }
                    Err(e) => tracing::debug!("status at {url}: {e}"),
                }
            }
        }
        let mut cached = self.statuses.lock().unwrap_or_else(|p| p.into_inner());
        let now = std::time::Instant::now();
        for root in asked {
            let st = fresh.get(&root).copied().unwrap_or(ContactStatus::RECENTLY);
            cached.insert(root, (now, st));
        }
        roots
            .iter()
            .map(|r| (*r, cached.get(r).map(|(_, s)| *s).unwrap_or(ContactStatus::RECENTLY)))
            .collect()
    }

    /// Starts the own mailbox sessions again, so the relays get a new registration (passes,
    /// status visibility) at once.
    pub fn restart_mailboxes(&self) {
        self.mail_wake.notify_waiters();
    }

    /// Forgets the status answers this run, so the next [`Node::contact_statuses`] asks again
    /// (pull to refresh, tests).
    pub fn forget_statuses(&self) {
        self.statuses.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }

    /// Asks where a contact's devices are online (§9.6) and adds what it hears as dial paths:
    /// the own home relay first when it offers `presence_mesh`, then the contact's own relay
    /// mailboxes. Returns how many devices were found. At most once every 20 s per contact.
    pub async fn locate(&self, root: &PublicKey) -> usize {
        {
            let mut located = self.located.lock().unwrap_or_else(|p| p.into_inner());
            if located.get(root).is_some_and(|t| t.elapsed() < LOCATE_EVERY) {
                return 0;
            }
            located.insert(*root, std::time::Instant::now());
        }
        let Ok(Some((theirs, seed))) = self.core().contact_mailboxes(root) else { return 0 };
        let tag = veasna_proto::identity::mailbox_tag(root);
        let mut targets: Vec<(String, PublicKey)> = Vec::new();
        {
            let home = self.home_relay();
            let p = self.presence.lock().unwrap_or_else(|p| p.into_inner());
            let mut mesh: Vec<(String, PublicKey)> =
                p.iter().filter(|(_, (_, m))| *m).map(|(u, (id, _))| (u.clone(), *id)).collect();
            mesh.sort_by_key(|(u, _)| Some(u) != home.as_ref());
            targets.extend(mesh);
        }
        for m in theirs.iter().take(veasna_proto::mailbox::MAX_MAILBOXES) {
            let mut id = [0u8; 32];
            if hex::decode_to_slice(&m.endpoint_id_hex, &mut id).is_ok()
                && !targets.iter().any(|(u, _)| *u == m.relay_url)
            {
                targets.push((m.relay_url.clone(), id));
            }
        }
        let pass_pub = hex::encode(mailbox::pass_public(&seed));
        for (url, id) in targets {
            let Some(relay) = relay_url(&url) else { continue };
            let at_ms = u64::try_from(now_ms()).unwrap_or(0);
            let ask = mailbox::Frame::Lookup {
                mailbox: hex::encode(tag),
                at_ms,
                pass_pub: pass_pub.clone(),
                sig: hex::encode(mailbox::presence_lookup_sig(&seed, &tag, at_ms)),
            };
            let seen: NetResult<Vec<mailbox::SeenDevice>> = async {
                let mut s = self.relay_session_for(&relay, &id, mailbox::MAILBOX_VERSION, "presence").await?;
                s.write(&ask).await?;
                let devices = loop {
                    match s.inner.read_within(LOCATE_TIMEOUT).await? {
                        mailbox::Frame::Seen { devices, .. } => break devices,
                        mailbox::Frame::Pong { .. } | mailbox::Frame::Unknown => continue,
                        mailbox::Frame::Error { code, .. } => return Err(NetError::Refused(code)),
                        _ => return Err(NetError::Protocol("expected seen".into())),
                    }
                };
                s.close();
                Ok(devices)
            }
            .await;
            match seen {
                Ok(devices) if !devices.is_empty() => {
                    let mut found = 0;
                    for d in devices {
                        let mut key = [0u8; 32];
                        if hex::decode_to_slice(&d.device, &mut key).is_err() {
                            continue;
                        }
                        // Dial through `home` when it said, else through the relay that has it.
                        let n = self.add_relays(&key, [d.home.as_str(), d.relay.as_str()]);
                        if n > 0 {
                            found += 1;
                            let _ = self.core().wake(&key);
                        }
                    }
                    tracing::debug!("presence at {url}: {found} device(s) of {}", hex::encode(&root[..4]));
                    if found > 0 {
                        return found;
                    }
                }
                Ok(_) => tracing::debug!("presence at {url}: nobody online"),
                Err(e) => tracing::debug!("presence at {url}: {e}"),
            }
        }
        0
    }

    /// Keeps this device registered on one of its own mailboxes and takes the mail that waits
    /// there (§9.2), reconnecting with back-off.
    async fn mailbox_loop(self: Arc<Self>, url: RelayUrl, relay_id: PublicKey) {
        let mut backoff = Duration::from_secs(2);
        loop {
            match self.mailbox_session(&url, &relay_id).await {
                Ok(()) => {
                    backoff = Duration::from_secs(2);
                    continue;
                }
                Err(e) => {
                    tracing::debug!("mailbox {url}: {e}");
                    self.mail_up.lock().unwrap_or_else(|p| p.into_inner()).remove(url.as_str());
                    backoff = (backoff * 2).min(Duration::from_secs(120));
                }
            }
            tokio::time::sleep(backoff).await;
        }
    }

    async fn mailbox_session(&self, url: &RelayUrl, relay_id: &PublicKey) -> NetResult<()> {
        let mut s = self.relay_session(url, relay_id).await?;
        let (cert, sig) = {
            let c = self.core();
            (hex::encode(c.cert().to_bytes()), hex::encode(c.register_sig(relay_id, &s.challenge)))
        };
        let mut passes = self.core().own_passes().unwrap_or_default();
        let mut visibility = self.core().status_visibility().unwrap_or_default();
        s.write(&mailbox::Frame::Register {
            cert: cert.clone(),
            sig: sig.clone(),
            passes: passes.clone(),
            visibility: visibility.wire().to_string(),
        })
        .await?;
        let tag = match s.read().await? {
            mailbox::Frame::Registered { mailbox, .. } => mailbox,
            mailbox::Frame::Error { code, message } => {
                return Err(NetError::Refused(format!("{code}: {message}")));
            }
            _ => return Err(NetError::Protocol("expected registered".into())),
        };
        tracing::debug!("mailbox {url} registered");
        self.mail_up.lock().unwrap_or_else(|p| p.into_inner()).insert(url.to_string());
        // §9.6: say we are online here, and through which relay to dial us.
        let presence = s.features.iter().any(|f| f == "presence");
        let mesh = s.features.iter().any(|f| f == "presence_mesh");
        let beats = s.features.iter().any(|f| f == "presence_beat");
        {
            let mut b = self.beat_relays.lock().unwrap_or_else(|p| p.into_inner());
            if beats {
                b.insert(url.to_string(), *relay_id);
            } else {
                b.remove(url.as_str());
            }
        }
        let mut announced: Option<String> = None;
        {
            let mut p = self.presence.lock().unwrap_or_else(|p| p.into_inner());
            if presence {
                p.insert(url.to_string(), (*relay_id, mesh));
            } else {
                p.remove(url.as_str());
            }
        }
        let registered_at = std::time::Instant::now();
        let key = url.to_string();
        let mut ack: Vec<String> = Vec::new();
        loop {
            // New contacts: register again so their passes count (same session, same challenge).
            let now_passes = self.core().own_passes().unwrap_or_default();
            let now_visibility = self.core().status_visibility().unwrap_or_default();
            if now_passes != passes
                || now_visibility != visibility
                || registered_at.elapsed() > Duration::from_secs(86_400)
            {
                passes = now_passes;
                visibility = now_visibility;
                s.write(&mailbox::Frame::Register {
                    cert: cert.clone(),
                    sig: sig.clone(),
                    passes: passes.clone(),
                    visibility: visibility.wire().to_string(),
                })
                .await?;
                if !matches!(s.read().await?, mailbox::Frame::Registered { .. }) {
                    return Err(NetError::Protocol("expected registered".into()));
                }
            }
            if presence {
                let home = self.home_relay().unwrap_or_default();
                if announced.as_ref() != Some(&home) {
                    s.write(&mailbox::Frame::Announce {
                        mailbox: tag.clone(),
                        caps: Vec::new(),
                        home: home.clone(),
                    })
                    .await?;
                    announced = Some(home);
                }
            }
            // §9.8: active or away, at once on a change, else every 5 / 15 minutes.
            if beats {
                self.beat_in_session(&mut s, &key).await?;
            }
            let since = self.core().mail_seq(&key).unwrap_or(0);
            let frame = if ack.is_empty() {
                mailbox::Frame::Wait { mailbox: tag.clone(), since_seq: since, wait_ms: mailbox::MAX_WAIT_MS }
            } else {
                mailbox::Frame::Fetch {
                    mailbox: tag.clone(),
                    since_seq: since,
                    ack: std::mem::take(&mut ack),
                }
            };
            s.write(&frame).await?;
            let (items, next_seq) = loop {
                let frame = tokio::select! {
                    f = s.read_long() => f?,
                    // New passes: start a fresh session, which registers them at once.
                    _ = self.mail_wake.notified() => {
                        s.close();
                        return Ok(());
                    }
                };
                match frame {
                    mailbox::Frame::Mail { items, next_seq, .. } => break (items, next_seq),
                    // A late answer to something else (another feature): skip it.
                    mailbox::Frame::Pong { .. }
                    | mailbox::Frame::Announced { .. }
                    | mailbox::Frame::BeatOk { .. }
                    | mailbox::Frame::Unknown => continue,
                    // An `announce` the relay didn't take must not end the session.
                    mailbox::Frame::Error { code, .. } if code == "unknown" => continue,
                    mailbox::Frame::Error { code, message } => {
                        return Err(NetError::Refused(format!("{code}: {message}")));
                    }
                    _ => return Err(NetError::Protocol("expected mail".into())),
                }
            };
            if !items.is_empty() {
                self.take_mail(&items);
                // Not acknowledged, so they stay for our other devices: certificate
                // announcements (they expire on the relay) and what this device left there.
                let core = self.core();
                ack = items
                    .iter()
                    .filter(|i| {
                        !matches!(
                            i.envelope.get("kind").and_then(|v| v.as_str()),
                            Some("cert" | "revocation")
                        )
                    })
                    .filter_map(|i| i.envelope.get("id").and_then(|v| v.as_str()).map(String::from))
                    .filter(|id| !core.is_own_mail(id).unwrap_or(false))
                    .collect();
                drop(core);
            }
            if next_seq > since {
                let _ = self.core().set_mail_seq(&key, next_seq);
            }
        }
    }

    /// Opens mail fetched from our mailbox, like a push (§9.2), and reports it delivered.
    fn take_mail(&self, items: &[mailbox::MailItem]) {
        tracing::debug!("{} envelopes fetched from our relay mailbox", items.len());
        let now = now_ms();
        let mut events = Vec::new();
        let mut reached: HashMap<PublicKey, Vec<(String, i64)>> = HashMap::new();
        {
            let mut core = self.core();
            let me = core.root();
            for item in items {
                let env = match veasna_proto::envelope::Envelope::from_json(&item.envelope.to_string()) {
                    Ok(env) => env,
                    Err(e) => {
                        tracing::debug!("mail item {} unreadable: {e}", item.seq);
                        continue;
                    }
                };
                match core.receive(&env, now) {
                    Ok(Event::Duplicate) => {}
                    Ok(ev) => {
                        if let Event::MessageAdded { contact_hex, .. } = &ev {
                            let mut root = [0u8; 32];
                            // Its file comes later, straight from the sender; the report waits
                            // for it (§4.5, §9.4).
                            if hex::decode_to_slice(contact_hex, &mut root).is_ok()
                                && root != me
                                && !core.file_missing(&env.id)
                            {
                                reached.entry(root).or_default().push((env.id.clone(), env.random_id));
                            }
                        }
                        events.push(ev);
                    }
                    Err(e) => tracing::debug!("mail {}: {e}", env.id),
                }
            }
            for (root, items) in reached {
                let _ = core.report_delivered(&root, &items, VIA_MAILBOX, &self.device_name, now);
            }
        }
        for ev in events {
            let _ = self.events.send(ev);
        }
        self.kick();
    }
}

/// How a device is connected (see [`Node::status`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct NetStatus {
    /// Connected to a home relay: contacts on other networks can reach this device.
    pub online: bool,
    pub home_relay: Option<String>,
    /// Relays this device may use.
    pub relays: usize,
    /// Own offline-message relays with a live session.
    pub mailboxes: usize,
    /// Envelopes waiting to go out (contacts not reached yet).
    pub waiting: usize,
    /// The signed relay list in use, if any.
    pub relay_list_seq: Option<u64>,
}

/// A pairing slot this device opened, with the code to read out (§3.2).
/// Opens a session with a relay's own endpoint that offers `feature` (veasna-relay PROTOCOL.md).
async fn open_relay_session(
    endpoint: &Endpoint,
    url: &RelayUrl,
    relay_id: &PublicKey,
    version: u32,
    feature: &str,
) -> NetResult<RelaySessionV2> {
    let target =
        EndpointAddr { id: endpoint_id(relay_id)?, addrs: [TransportAddr::Relay(url.clone())].into() };
    let conn = tokio::time::timeout(DIAL_TIMEOUT, endpoint.connect(target, mailbox::RELAY_ALPN))
        .await
        .map_err(|_| NetError::Timeout)?
        .map_err(|e| NetError::Connect(e.to_string()))?;
    let (send, recv) = conn.open_bi().await.map_err(io)?;
    let mut s = RelaySession { conn, send, recv, v2: false };
    s.write(&mailbox::Frame::Hello { v: version }).await?;
    match s.read().await? {
        mailbox::Frame::Welcome { v, features, challenge }
            if v >= 2 && features.iter().any(|f| f == feature) =>
        {
            s.v2 = true;
            let mut c = [0u8; 32];
            if hex::decode_to_slice(&challenge, &mut c).is_err() && feature == "mailbox" {
                return Err(NetError::Protocol("bad challenge".into()));
            }
            Ok(s.with_challenge(c, features))
        }
        mailbox::Frame::Welcome { .. } => Err(NetError::Refused(format!("this relay has no {feature}"))),
        mailbox::Frame::Error { code, message } => Err(NetError::Refused(format!("{code}: {message}"))),
        _ => Err(NetError::Protocol("expected welcome".into())),
    }
}

// Waits for the next message from the other side (or, for the creator, the join).
async fn rdv_next(
    s: &mut RelaySessionV2,
    slot: u16,
    joined: &mut bool,
    inbox: &mut std::collections::VecDeque<String>,
    deadline: tokio::time::Instant,
    want_join_only: bool,
) -> NetResult<Option<String>> {
    loop {
        if want_join_only && *joined {
            return Ok(None);
        }
        if !want_join_only && let Some(m) = inbox.pop_front() {
            return Ok(Some(m));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(NetError::Pairing("The code expired. Make a new one.".into()));
        }
        s.write(&mailbox::Frame::RdvWait { slot, wait_ms: mailbox::MAX_RDV_WAIT_MS, joined: *joined })
            .await?;
        match s.inner.read_within(IO_TIMEOUT + Duration::from_millis(mailbox::MAX_RDV_WAIT_MS)).await? {
            mailbox::Frame::RdvData { joined: j, items, closed, .. } => {
                *joined |= j;
                inbox.extend(items);
                if inbox.is_empty() && !(want_join_only && *joined) {
                    match closed.as_deref() {
                        None => {}
                        Some("wrong_code") => {
                            return Err(NetError::Pairing(
                                "The code didn't match. Check it and try again with a new code.".into(),
                            ));
                        }
                        Some("timeout") => {
                            return Err(NetError::Pairing("The code expired. Make a new one.".into()));
                        }
                        Some("second_join") => {
                            return Err(NetError::Pairing(
                                "Someone else tried this code too, so it was closed. Make a new one.".into(),
                            ));
                        }
                        Some(_) => {
                            return Err(NetError::Pairing("The other device stopped pairing.".into()));
                        }
                    }
                }
            }
            mailbox::Frame::Error { code, message } => {
                return Err(NetError::Refused(format!("{code}: {message}")));
            }
            _ => {}
        }
    }
}

pub struct Pairing {
    pub code: pairing::Code,
    place: pairing::Place,
    session: RelaySessionV2,
}

/// A relay URL to dial. iroh adds `/relay` itself, so a URL that already ends in it (a relay's
/// public URL, as in presence answers and some hints) is cut back to its base.
fn relay_url(u: &str) -> Option<RelayUrl> {
    crate::relays::base_url(u.trim()).parse::<RelayUrl>().ok()
}

fn relay_target(r: &veasna_proto::relay_list::Relay) -> NetResult<(RelayUrl, PublicKey)> {
    let url =
        crate::relays::base_url(&r.url).parse::<RelayUrl>().map_err(|e| NetError::Protocol(e.to_string()))?;
    let mut id = [0u8; 32];
    hex::decode_to_slice(r.endpoint.as_deref().unwrap_or(""), &mut id)
        .map_err(|_| NetError::Protocol("relay endpoint id".into()))?;
    Ok((url, id))
}

/// The route words in delivery reports for mail fetched from our relay mailbox.
pub const VIA_MAILBOX: &str = "relay mailbox";

/// One session with a relay's own endpoint (§9.2).
struct RelaySession {
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    v2: bool,
}

/// A session that agreed on version 2, with its registration challenge.
struct RelaySessionV2 {
    inner: RelaySession,
    challenge: [u8; 32],
    /// What the relay's `welcome` offered.
    features: Vec<String>,
}

impl RelaySession {
    fn with_challenge(self, challenge: [u8; 32], features: Vec<String>) -> RelaySessionV2 {
        RelaySessionV2 { inner: self, challenge, features }
    }

    async fn write(&mut self, f: &mailbox::Frame) -> NetResult<()> {
        let bytes = mailbox::encode_frame(f).map_err(|e| NetError::Protocol(e.to_string()))?;
        timed(async { self.send.write_all(&bytes).await.map_err(io) }).await
    }

    async fn read_within(&mut self, limit: Duration) -> NetResult<mailbox::Frame> {
        let v2 = self.v2;
        let recv = &mut self.recv;
        tokio::time::timeout(limit, async {
            let mut h = [0u8; 4];
            recv.read_exact(&mut h).await.map_err(io)?;
            let len = mailbox::frame_len(h, v2).map_err(|e| NetError::Protocol(e.to_string()))?;
            let mut body = vec![0u8; len];
            recv.read_exact(&mut body).await.map_err(io)?;
            mailbox::decode_frame(&body).map_err(|e| NetError::Protocol(e.to_string()))
        })
        .await
        .map_err(|_| NetError::Timeout)?
    }

    async fn read(&mut self) -> NetResult<mailbox::Frame> {
        self.read_within(IO_TIMEOUT).await
    }
}

impl RelaySessionV2 {
    async fn write(&mut self, f: &mailbox::Frame) -> NetResult<()> {
        self.inner.write(f).await
    }

    async fn read(&mut self) -> NetResult<mailbox::Frame> {
        self.inner.read().await
    }

    /// Reads the answer to a `wait`, which may take up to 25 s.
    async fn read_long(&mut self) -> NetResult<mailbox::Frame> {
        self.inner.read_within(IO_TIMEOUT + Duration::from_millis(mailbox::MAX_WAIT_MS)).await
    }

    fn close(mut self) {
        let _ = self.inner.send.finish();
        self.inner.conn.close(0u32.into(), b"done");
    }
}

/// An HTTPS client with the built-in root certificates (relay lists, sticker files).
pub(crate) fn https_client() -> Result<reqwest::Client, String> {
    list_client()
}

fn list_client() -> Result<reqwest::Client, String> {
    let tls = iroh::tls::CaTlsConfig::embedded()
        .client_config(iroh::tls::default_provider())
        .map_err(|e| e.to_string())?;
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------------------------
// Linking a new device (PROTOCOL §8), through a relay's pairing slots

const NO_INTERNET: &str = "Linking needs the internet. Check the connection and try again.";

/// Fetches and checks the signed relay list for a device that has no account yet. When no URL
/// gives one, it is the list built into this crate.
pub async fn fetch_relay_list(urls: &[String]) -> NetResult<(String, veasna_proto::relay_list::RelayList)> {
    let client = list_client().map_err(NetError::Connect)?;
    for u in urls {
        let Ok(r) = client.get(u).send().await else { continue };
        if !r.status().is_success() {
            continue;
        }
        let body = r.text().await.unwrap_or_default();
        if let Some(list) = crate::relays::verify_list(&body, now_ms()) {
            return Ok((body, list));
        }
    }
    if let Some(list) = crate::relays::verify_list(crate::relays::BUILT_IN_LIST, now_ms()) {
        return Ok((crate::relays::BUILT_IN_LIST.to_string(), list));
    }
    Err(NetError::Pairing(NO_INTERNET.into()))
}

/// A new device waiting to be linked (§8). Show [`NewDeviceLink::code`], then call
/// [`NewDeviceLink::finish`].
pub struct NewDeviceLink {
    /// What to show: a QR code (`display()` is the link) or the 8 digits.
    pub code: veasna_proto::link::LinkCode,
    /// The signed relay list, to keep in the new account's store.
    pub relay_list_json: String,
    endpoint: Endpoint,
    place: pairing::Place,
    session: RelaySessionV2,
    dev: veasna_proto::identity::DeviceKeys,
}

/// What the new device takes away from a link: the grant, its own keys and the relay list.
/// Make the account with [`Core::from_link`].
pub struct Linked {
    pub grant: veasna_proto::link::LinkGrant,
    pub dev: veasna_proto::identity::DeviceKeys,
    pub relay_list_json: String,
}

impl NewDeviceLink {
    /// Opens a slot at a rendezvous relay from the list at `relay_list_urls`. `qr` makes a QR
    /// code with a long secret; otherwise an 8-digit code to type.
    pub async fn open(relay_list_urls: &[String], qr: bool) -> NetResult<Self> {
        let (relay_list_json, list) = fetch_relay_list(relay_list_urls).await?;
        let relay = crate::relays::pairing_relay(&list)
            .ok_or_else(|| NetError::Pairing("No relay offers linking right now.".into()))?;
        let (url, id) = relay_target(relay)?;
        let dev = veasna_proto::identity::DeviceKeys::generate();
        let map = RelayMap::empty();
        map.insert(url.clone(), Arc::new(iroh::RelayConfig::new(url.clone(), None)));
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&dev.sign_seed()))
            .relay_mode(RelayMode::Custom(map))
            .bind()
            .await
            .map_err(|e| NetError::Bind(e.to_string()))?;
        let mut session =
            open_relay_session(&endpoint, &url, &id, mailbox::RENDEZVOUS_VERSION, "rendezvous").await?;
        session.write(&mailbox::Frame::RdvOpen {}).await?;
        let slot = match session.read().await? {
            mailbox::Frame::RdvSlot { slot, .. } => slot,
            mailbox::Frame::Error { code, .. } if code == "rate_limited" => {
                return Err(NetError::Pairing("Too many codes in a short time. Wait a few minutes.".into()));
            }
            other => return Err(NetError::Protocol(format!("expected rdv_slot, got {other:?}"))),
        };
        let code = if qr {
            veasna_proto::link::LinkCode::new_qr(slot, id)
        } else {
            veasna_proto::link::LinkCode::Digits(pairing::Code::new(slot))
        };
        let place = pairing::Place::Relay { endpoint_id_hex: hex::encode(id) };
        Ok(Self { code, relay_list_json, endpoint, place, session, dev })
    }

    /// Waits for the existing device, calls `on_check` with the 4 emoji both devices show, and
    /// waits for the other device's user to approve. `device_name` is what they see.
    pub async fn finish(
        self,
        device_name: &str,
        app: &str,
        on_check: impl FnOnce([u8; 4]) + Send,
    ) -> NetResult<Linked> {
        let Self { code, relay_list_json, endpoint, place, mut session, dev } = self;
        let slot = code.slot();
        let r = async {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(pairing::CODE_TTL_MS as u64);
            let mut joined = false;
            let mut inbox = Default::default();
            rdv_next(&mut session, slot, &mut joined, &mut inbox, deadline, true).await?;
            let (mut hs, mine) = pairing::Handshake::start_link(
                pairing::Role::Creator,
                slot,
                code.password().as_bytes(),
                &place,
            );
            session.write(&mailbox::Frame::RdvSend { slot, data: mine }).await?;
            let theirs = rdv_next(&mut session, slot, &mut joined, &mut inbox, deadline, false)
                .await?
                .unwrap_or_default();
            hs.finish(&theirs)
                .map_err(|_| NetError::Pairing("The other device sent something unexpected.".into()))?;
            on_check(hs.sas().unwrap_or_default());
            let req =
                veasna_proto::link::LinkRequest::new(&dev.sign_public(), &dev.enc_public(), device_name, app);
            let json = serde_json::to_string(&req).map_err(|e| NetError::Protocol(e.to_string()))?;
            let sealed = hs.seal(&json).map_err(|e| NetError::Protocol(e.to_string()))?;
            session.write(&mailbox::Frame::RdvSend { slot, data: sealed }).await?;
            let sealed_grant = rdv_next(&mut session, slot, &mut joined, &mut inbox, deadline, false)
                .await
                .map_err(|e| match e {
                    NetError::Pairing(m) if m.contains("stopped") => {
                        NetError::Pairing("The other device said no.".into())
                    }
                    e => e,
                })?
                .unwrap_or_default();
            let json = Zeroizing::new(
                hs.open(&sealed_grant)
                    .map_err(|_| NetError::Pairing("The other device sent something unexpected.".into()))?,
            );
            let grant: veasna_proto::link::LinkGrant = serde_json::from_str(&json)
                .map_err(|_| NetError::Pairing("The other device sent something unexpected.".into()))?;
            grant.check(&dev.sign_public(), &dev.enc_public(), now_ms()).map_err(|_| {
                NetError::Pairing("The other device sent an account that doesn't fit.".into())
            })?;
            Ok(grant)
        }
        .await;
        let reason = if r.is_ok() { "done" } else { "cancel" };
        let _ = session.write(&mailbox::Frame::RdvClose { slot, reason: reason.into() }).await;
        session.close();
        endpoint.close().await;
        Ok(Linked { grant: r?, dev, relay_list_json })
    }
}

/// A link request an existing device received (§8). Show `device_name` and `check`, then call
/// [`Node::link_approve`] or [`Node::link_decline`].
pub struct LinkOffer {
    pub device_name: String,
    pub app: String,
    /// The 4 emoji indexes (veasna_proto::link::EMOJI) the new device shows too.
    pub check: [u8; 4],
    request: veasna_proto::link::LinkRequest,
    hs: pairing::Handshake,
    session: RelaySessionV2,
    slot: u16,
}

impl Node {
    /// Joins the code a new device shows (a scanned `veasna://link/…` or the 8 digits) and reads
    /// its request. Nothing is given away until [`Node::link_approve`].
    pub async fn link_join(&self, code_text: &str) -> NetResult<LinkOffer> {
        use veasna_proto::link::LinkCode;
        let code = LinkCode::parse(code_text).map_err(|_| {
            NetError::Pairing("That isn't a link code. Scan the QR code or type the 8 digits.".into())
        })?;
        let list = self
            .core()
            .relay_list(now_ms())
            .ok()
            .flatten()
            .ok_or_else(|| NetError::Pairing(NO_INTERNET.into()))?;
        let relay = match &code {
            LinkCode::Digits(c) => crate::relays::slot_relay(&list, c.slot),
            LinkCode::Qr { relay_endpoint, .. } => list.relays.iter().find(|r| {
                r.has("rendezvous") && r.endpoint.as_deref() == Some(hex::encode(relay_endpoint).as_str())
            }),
        }
        .ok_or_else(|| NetError::Pairing("That code doesn't exist. Check it and try again.".into()))?;
        let (url, id) = relay_target(relay)?;
        let place = pairing::Place::Relay { endpoint_id_hex: hex::encode(id) };
        let slot = code.slot();
        let mut s = self.relay_session_for(&url, &id, mailbox::RENDEZVOUS_VERSION, "rendezvous").await?;
        s.write(&mailbox::Frame::RdvJoin { slot }).await?;
        match s.read().await? {
            mailbox::Frame::RdvJoined { .. } => {}
            mailbox::Frame::Error { code: c, .. } if c == "no_such_slot" => {
                return Err(NetError::Pairing(
                    "That code has expired or was already used. Make a new one.".into(),
                ));
            }
            mailbox::Frame::Error { code: c, .. } if c == "rate_limited" => {
                return Err(NetError::Pairing("Too many tries in a short time. Wait a few minutes.".into()));
            }
            other => return Err(NetError::Protocol(format!("expected rdv_joined, got {other:?}"))),
        }
        let r = async {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(pairing::CODE_TTL_MS as u64);
            let mut joined = true;
            let mut inbox = Default::default();
            let (mut hs, mine) = pairing::Handshake::start_link(
                pairing::Role::Joiner,
                slot,
                code.password().as_bytes(),
                &place,
            );
            s.write(&mailbox::Frame::RdvSend { slot, data: mine }).await?;
            let theirs =
                rdv_next(&mut s, slot, &mut joined, &mut inbox, deadline, false).await?.unwrap_or_default();
            hs.finish(&theirs)
                .map_err(|_| NetError::Pairing("The other device sent something unexpected.".into()))?;
            let sealed =
                rdv_next(&mut s, slot, &mut joined, &mut inbox, deadline, false).await?.unwrap_or_default();
            let json = hs.open(&sealed).map_err(|_| {
                NetError::Pairing("The code didn't match. Check it and try again with a new code.".into())
            })?;
            let request: veasna_proto::link::LinkRequest = serde_json::from_str(&json)
                .map_err(|_| NetError::Pairing("The other device sent something unexpected.".into()))?;
            request
                .keys()
                .map_err(|_| NetError::Pairing("The other device sent something unexpected.".into()))?;
            Ok((hs, request))
        }
        .await;
        match r {
            Ok((hs, request)) => Ok(LinkOffer {
                device_name: request.device_name.clone(),
                app: request.app.clone(),
                check: hs.sas().unwrap_or_default(),
                request,
                hs,
                session: s,
                slot,
            }),
            Err(e) => {
                let reason = match &e {
                    NetError::Pairing(m) if m.contains("didn't match") => "wrong_code",
                    _ => "cancel",
                };
                let _ = s.write(&mailbox::Frame::RdvClose { slot, reason: reason.into() }).await;
                s.close();
                Err(e)
            }
        }
    }

    /// Gives the new device the account: a certificate and the root seed. Call only after the
    /// user saw the same 4 emoji on both devices and said yes.
    pub async fn link_approve(&self, offer: LinkOffer) -> NetResult<()> {
        let LinkOffer { request, hs, mut session, slot, .. } = offer;
        let r = async {
            let grant =
                self.core().grant_link(&request, now_ms()).map_err(|e| NetError::Protocol(e.to_string()))?;
            let json =
                Zeroizing::new(serde_json::to_string(&grant).map_err(|e| NetError::Protocol(e.to_string()))?);
            let sealed = hs.seal(&json).map_err(|e| NetError::Protocol(e.to_string()))?;
            session.write(&mailbox::Frame::RdvSend { slot, data: sealed }).await?;
            // Wait until the new device closes (it read the grant), or a short while.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            let mut joined = true;
            let mut inbox = Default::default();
            let _ = rdv_next(&mut session, slot, &mut joined, &mut inbox, deadline, false).await;
            Ok(())
        }
        .await;
        let _ = session.write(&mailbox::Frame::RdvClose { slot, reason: "done".into() }).await;
        session.close();
        if r.is_ok() {
            let _ = self.events.send(Event::DevicesChanged { root_hex: hex::encode(self.core().root()) });
            self.kick();
        }
        r
    }

    /// Says no to a link request.
    pub async fn link_decline(&self, offer: LinkOffer) {
        let LinkOffer { mut session, slot, .. } = offer;
        let _ = session.write(&mailbox::Frame::RdvClose { slot, reason: "cancel".into() }).await;
        session.close();
    }
}

// ---------------------------------------------------------------------------------------------
// Reputation actions (PROTOCOL §2.7, veasna-relay `reputation`): standing, endorse, `@@name`

/// Plain words for a relay's refusal of a reputation write.
fn rep_words(code: &str) -> String {
    match code {
        "new" | "duplicate" => "Done.".into(),
        "endorser_score" => "Your endorsement doesn't count yet: reach Trusted or get a badge first.".into(),
        "quota" | "limit" => "You've used your endorsements for these 30 days.".into(),
        "paused" => "Endorsing is paused on your account for now.".into(),
        "too_new" => "They joined too recently. Try again in a few days.".into(),
        "clock" => "Your computer's clock looks wrong. Set the right time and try again.".into(),
        "name_taken" => "That @@name is taken, or looks too much like one that is.".into(),
        "name_rules" => "That @@name doesn't follow the rules.".into(),
        "no_change" => "You can't change your @@name now.".into(),
        "not_registrar" => "The relay that gives out names isn't reachable. Try again later.".into(),
        "not_allowed" => "That isn't allowed.".into(),
        other => format!("The relay said no ({other})."),
    }
}

impl Node {
    /// A session with a relay that keeps reputation, with our mailbox registered in it (so the
    /// relay knows who we are), preferring one of our own mailbox relays.
    async fn rep_session_mine(&self) -> NetResult<RelaySessionV2> {
        let (list, own) = {
            let c = self.core();
            (c.relay_list(now_ms()).ok().flatten(), c.own_mailboxes().unwrap_or_default())
        };
        let list = list.ok_or_else(|| NetError::Refused("no relay list yet".into()))?;
        let mut relays: Vec<_> =
            list.relays.iter().filter(|r| r.has("reputation") && r.has("mailbox")).collect();
        relays
            .sort_by_key(|r| !own.iter().any(|m| Some(m.endpoint_id_hex.as_str()) == r.endpoint.as_deref()));
        let mut last = NetError::Refused("no relay in the list keeps reputation".into());
        for r in relays {
            let Ok((url, id)) = relay_target(r) else { continue };
            let mut s = match self.relay_session_for(&url, &id, mailbox::MAILBOX_VERSION, "reputation").await
            {
                Ok(s) => s,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let (cert, sig, passes) = {
                let c = self.core();
                (
                    hex::encode(c.cert().to_bytes()),
                    hex::encode(c.register_sig(&id, &s.challenge)),
                    c.own_passes().unwrap_or_default(),
                )
            };
            s.write(&mailbox::Frame::Register { cert, sig, passes, visibility: String::new() }).await?;
            match s.read().await? {
                mailbox::Frame::Registered { .. } => return Ok(s),
                mailbox::Frame::Error { code, message } => {
                    last = NetError::Refused(format!("{code}: {message}"))
                }
                _ => last = NetError::Protocol("expected registered".into()),
            }
        }
        Err(last)
    }

    /// Sends a reputation write; does the proof of work first if the relay asks for it.
    async fn rep_write(&self, s: &mut RelaySessionV2, f: &mailbox::Frame) -> NetResult<mailbox::Frame> {
        s.write(f).await?;
        match s.read().await? {
            mailbox::Frame::Error { code, message } if code == "pow_required" => {
                let bits = message
                    .split(|c: char| !c.is_ascii_digit())
                    .find_map(|d| d.parse::<u32>().ok())
                    .filter(|b| *b <= 24)
                    .unwrap_or(16);
                let ch = s.challenge;
                let nonce = tokio::task::spawn_blocking(move || veasna_proto::rep::pow_nonce(&ch, bits))
                    .await
                    .map_err(|e| NetError::Protocol(e.to_string()))?;
                s.write(&mailbox::Frame::RepPow { nonce: hex::encode(nonce) }).await?;
                match s.read().await? {
                    mailbox::Frame::RepOk {} => {}
                    mailbox::Frame::Error { code, message } => {
                        return Err(NetError::Refused(format!("{code}: {message}")));
                    }
                    other => return Err(NetError::Protocol(format!("expected rep_ok, got {other:?}"))),
                }
                s.write(f).await?;
                s.read().await
            }
            other => Ok(other),
        }
    }

    /// What the relays know about us: score, endorsements left, whether we may pick a name.
    pub async fn rep_standing(&self) -> NetResult<mailbox::RepStanding> {
        let mut s = self.rep_session_mine().await?;
        s.write(&mailbox::Frame::RepStanding { root: String::new() }).await?;
        let r = match s.read().await? {
            mailbox::Frame::RepStandingOk { standing } => {
                if let Some(cert) = &standing.name_cert {
                    let me = self.core().root();
                    let _ = self.core().keep_name(&me, cert, &standing.witnesses, now_ms());
                }
                Ok(standing)
            }
            mailbox::Frame::Error { code, message } => Err(NetError::Refused(format!("{code}: {message}"))),
            other => Err(NetError::Protocol(format!("expected rep_standing_ok, got {other:?}"))),
        };
        s.close();
        r
    }

    /// Endorses an approved contact (§2.7): a relay takes it first, then the contact and our
    /// other devices get it. `Err(Pairing(words))` says why not, in plain words.
    pub async fn endorse(&self, subject: &PublicKey, reason: &str) -> NetResult<()> {
        let note = self.core().prepare_endorsement(subject, reason, now_ms()).map_err(|e| {
            NetError::Pairing(match e {
                crate::Error::NotAContact => "You can endorse only an approved contact.".into(),
                crate::Error::Invalid(w) if w.contains("3 days") => {
                    "You can endorse a contact after 3 days of being contacts.".into()
                }
                crate::Error::Invalid(w) if w.contains("already") => "You already endorsed them.".into(),
                crate::Error::Invalid(w) if w.contains("Trusted") => {
                    "Your endorsement counts once you reach Trusted or have a badge.".into()
                }
                crate::Error::Protocol(_) => "Keep the reason under 80 characters, on one line.".into(),
                e => e.to_string(),
            })
        })?;
        let mut s = self.rep_session_mine().await?;
        let frame = mailbox::Frame::RepEndorse {
            e: note.e.clone(),
            stamp: note.stamp.clone().unwrap_or_default(),
            badges: note.badges.clone().unwrap_or_default(),
        };
        let r = self.rep_write(&mut s, &frame).await;
        s.close();
        let code = match r? {
            mailbox::Frame::RepResults { results } => results.into_iter().next().unwrap_or_default(),
            mailbox::Frame::Error { code, .. } => code,
            other => return Err(NetError::Protocol(format!("expected rep_results, got {other:?}"))),
        };
        if code != "new" && code != "duplicate" {
            return Err(NetError::Pairing(rep_words(&code)));
        }
        self.core().endorsement_taken(&note, now_ms()).map_err(|e| NetError::Protocol(e.to_string()))?;
        self.kick();
        let _ = self.events.send(Event::BadgesChanged { root_hex: hex::encode(subject) });
        Ok(())
    }

    /// Asks the registrar for our own `@@name` (§2.7.3). Returns the name.
    pub async fn pick_name(&self, name: &str) -> NetResult<String> {
        let name = name.trim().trim_start_matches("@@").to_ascii_lowercase();
        let mut s = self.rep_session_mine().await?;
        s.write(&mailbox::Frame::RepStanding { root: String::new() }).await?;
        let standing = match s.read().await? {
            mailbox::Frame::RepStandingOk { standing } => standing,
            mailbox::Frame::Error { code, message } => {
                return Err(NetError::Refused(format!("{code}: {message}")));
            }
            other => return Err(NetError::Protocol(format!("expected rep_standing_ok, got {other:?}"))),
        };
        let kind = match standing.may_pick.as_str() {
            "first" | "change" => 1,
            "repick" => 3,
            _ => {
                return Err(NetError::Pairing(if standing.level == 0 {
                    "You can pick your own @@name once you reach Trusted.".into()
                } else {
                    "You can't change your @@name now. You get one change at each new level.".into()
                }));
            }
        };
        let level = if kind == 3 { standing.level.max(2) } else { standing.level };
        if let Some(why) = veasna_proto::rep::name_problem(&name, level) {
            return Err(NetError::Pairing(why.into()));
        }
        let seq = standing.next_name_seq.max(1);
        let sig =
            self.core().name_request_sig(&name, seq, kind).map_err(|e| NetError::Protocol(e.to_string()))?;
        let frame = mailbox::Frame::RepName {
            name: name.clone(),
            seq,
            kind,
            sig: hex::encode(sig),
            root: String::new(),
        };
        let r = self.rep_write(&mut s, &frame).await;
        s.close();
        let cert = match r? {
            mailbox::Frame::RepNameOk { cert } => cert,
            mailbox::Frame::Error { code, .. } => return Err(NetError::Pairing(rep_words(&code))),
            other => return Err(NetError::Protocol(format!("expected rep_name_ok, got {other:?}"))),
        };
        let raw = hex::decode(&cert).map_err(|_| NetError::Protocol("name cert hex".into()))?;
        let nc = veasna_proto::rep::NameCert::verify(&raw).map_err(|e| NetError::Protocol(e.to_string()))?;
        let me = self.core().root();
        if nc.holder != me || nc.name != name {
            return Err(NetError::Protocol("the relay sent a name certificate for someone else".into()));
        }
        let _ = self.core().keep_name(&me, &cert, &[], now_ms());
        // The new stamp carries the name: fetch it and pass it on.
        if self.refresh_reputation(&me).await.is_ok() {
            let _ = self.core().rep_changed(now_ms());
            self.kick();
        }
        Ok(name)
    }
}
