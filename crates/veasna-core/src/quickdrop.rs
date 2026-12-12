//! Quick Drop on the LAN (PROTOCOL §6.5): beacons, the TCP listener, sending a drop of files and
//! folders, and taking one (own devices at once, contacts after the person says yes).

use crate::net::Node;
use crate::{ContactState, Core};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, oneshot};
use veasna_proto::identity::{DeviceCert, PublicKey};
use veasna_proto::quickdrop::{self as qd, Channel, Control, Initiator, Item, Responder, Role};
use zeroize::Zeroizing;

const STEP_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const RECHECK: Duration = Duration::from_secs(600);
const REFUSED_WAIT: Duration = Duration::from_secs(300);
const META_CAPABLE: &str = "qd_capable:";
const HISTORY: usize = 50;

/// What the UI hears from Quick Drop.
#[derive(Clone, Debug)]
pub enum QdEvent {
    /// Devices nearby came or went.
    Devices,
    /// A contact offers a drop: ask the person, then call [`QuickDrop::answer`].
    Offer(DropInfo),
    /// Bytes moved.
    Progress { id: String, done: u64, total: u64 },
    /// A drop ended, well or not (see the history entry).
    Finished(DropInfo),
}

/// A device on the LAN that Quick Drop can reach.
#[derive(Clone, Debug)]
pub struct Nearby {
    pub device_hex: String,
    pub root_hex: String,
    /// Its own name for itself (from its `hello`), or "" until it answered.
    pub device_name: String,
    pub own: bool,
}

/// One drop, sent or taken.
#[derive(Clone, Debug)]
pub struct DropInfo {
    pub id: String,
    pub incoming: bool,
    pub own: bool,
    pub root_hex: String,
    pub device_hex: String,
    pub device_name: String,
    /// The top-level names in the drop.
    pub names: Vec<String>,
    pub files: u32,
    pub total: u64,
    /// "waiting", "sending", "receiving", "done", "declined", "failed".
    pub state: String,
    /// Why it failed or was declined, in plain words.
    pub reason: String,
    /// Where the files went (incoming, done).
    pub saved_to: Vec<String>,
    pub at_ms: i64,
}

struct Peer {
    root: PublicKey,
    own: bool,
    enc_pub: PublicKey,
    addr: SocketAddr,
    seen: Instant,
    name: String,
    checked: Option<Instant>,
    refused_at: Option<Instant>,
}

/// The running Quick Drop of one device.
pub struct QuickDrop {
    node: Weak<Node>,
    port: u16,
    peers: Mutex<HashMap<PublicKey, Peer>>,
    answers: Mutex<HashMap<String, oneshot::Sender<bool>>>,
    history: Mutex<Vec<DropInfo>>,
    save_dir: Mutex<PathBuf>,
    events: broadcast::Sender<QdEvent>,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Plain words for what went wrong.
#[derive(Debug)]
struct Fail(String);

impl<E: std::fmt::Display> From<E> for Fail {
    fn from(e: E) -> Self {
        Fail(e.to_string())
    }
}

type R<T> = Result<T, Fail>;

fn fail<T>(why: &str) -> R<T> {
    Err(Fail(why.to_owned()))
}

async fn timed<T>(d: Duration, f: impl std::future::Future<Output = R<T>>) -> R<T> {
    tokio::time::timeout(d, f).await.map_err(|_| Fail("The other device stopped answering.".into()))?
}

async fn read_noise(s: &mut TcpStream) -> R<Vec<u8>> {
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    let mut b = vec![0u8; u16::from_be_bytes(h) as usize];
    s.read_exact(&mut b).await?;
    Ok(b)
}

async fn read_plain(s: &mut TcpStream, ch: &mut Channel) -> R<Zeroizing<Vec<u8>>> {
    let n = timed(READ_TIMEOUT, read_noise(s)).await?;
    Ok(ch.open(&n)?)
}

async fn read_control(s: &mut TcpStream, ch: &mut Channel) -> R<Control> {
    let first = read_plain(s, ch).await?;
    let len = qd::control_len(&first)?;
    let mut json = Vec::with_capacity(len.min(1 << 20));
    while json.len() < len {
        json.extend_from_slice(&read_plain(s, ch).await?);
    }
    if json.len() != len {
        return fail("The other device sent a damaged message.");
    }
    Ok(Control::parse(&json)?)
}

async fn send_control(s: &mut TcpStream, ch: &mut Channel, c: &Control) -> R<()> {
    s.write_all(&ch.seal_control(c)?).await?;
    Ok(())
}

fn random32() -> Zeroizing<[u8; 32]> {
    let mut b = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(b.as_mut());
    b
}

/// The UDP socket on the beacon port, shared with other apps, joined to the group.
fn beacon_socket() -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.set_broadcast(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from(([0, 0, 0, 0], qd::BEACON_PORT)).into())?;
    s.join_multicast_v4(&Ipv4Addr::from(qd::MULTICAST), &Ipv4Addr::UNSPECIFIED)?;
    s.set_multicast_loop_v4(true)?;
    UdpSocket::from_std(s.into())
}

/// Every file and empty folder under the chosen paths, as the offer lists them, with where each
/// file is on this disk.
fn collect(paths: &[PathBuf]) -> R<(Vec<Item>, Vec<PathBuf>)> {
    fn walk(dir: &Path, rel: &str, depth: usize, items: &mut Vec<Item>, files: &mut Vec<PathBuf>) -> R<()> {
        if depth > qd::MAX_DEPTH {
            return fail("That folder is nested too deeply.");
        }
        let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        if entries.is_empty() {
            items.push(Item { p: rel.to_owned(), s: 0, d: true });
        }
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let p = format!("{rel}/{name}");
            let ft = e.file_type()?;
            if ft.is_dir() {
                walk(&e.path(), &p, depth + 1, items, files)?;
            } else if ft.is_file() {
                items.push(Item { p, s: e.metadata()?.len(), d: false });
                files.push(e.path());
            }
            // Links are left out: a drop never sends what lies outside the chosen folders.
            if items.len() > qd::MAX_ITEMS {
                return fail("That is too many files for one drop.");
            }
        }
        Ok(())
    }
    let mut items = Vec::new();
    let mut files = Vec::new();
    for path in paths {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if name.is_empty() {
            return fail("Pick files or folders, not a whole drive.");
        }
        let md = std::fs::symlink_metadata(path)?;
        if md.is_dir() {
            walk(path, &name, 1, &mut items, &mut files)?;
        } else if md.is_file() {
            items.push(Item { p: name, s: md.len(), d: false });
            files.push(path.clone());
        }
    }
    if items.is_empty() {
        return fail("There is nothing to send.");
    }
    Ok((items, files))
}

fn top_names(items: &[Item]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for i in items {
        let top = i.p.split('/').next().unwrap_or("").to_owned();
        if !names.contains(&top) {
            names.push(top);
        }
    }
    names
}

impl QuickDrop {
    /// Starts the listener and the beacon. `save_dir`: where taken drops go.
    pub(crate) async fn start(node: &Arc<Node>, save_dir: PathBuf) -> std::io::Result<Arc<Self>> {
        let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 0))).await?;
        let port = listener.local_addr()?.port();
        let (events, _) = broadcast::channel(64);
        let me = Arc::new(Self {
            node: Arc::downgrade(node),
            port,
            peers: Mutex::new(HashMap::new()),
            answers: Mutex::new(HashMap::new()),
            history: Mutex::new(Vec::new()),
            save_dir: Mutex::new(save_dir),
            events,
        });
        tokio::spawn(Self::accept_loop(me.clone(), listener));
        match beacon_socket() {
            Ok(sock) => {
                let sock = Arc::new(sock);
                tokio::spawn(Self::beacon_send(me.clone(), sock.clone()));
                tokio::spawn(Self::beacon_listen(me.clone(), sock));
            }
            Err(e) => tracing::warn!("Quick Drop beacon off: {e}"),
        }
        Ok(me)
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn node(&self) -> R<Arc<Node>> {
        self.node.upgrade().ok_or_else(|| Fail("The app is closing.".into()))
    }

    fn with_core<T>(&self, f: impl FnOnce(&mut Core) -> T) -> R<T> {
        let node = self.node()?;
        let mut core = node.core();
        Ok(f(&mut core))
    }

    /// The TCP port drops are taken on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Tells Quick Drop where a device listens, when its beacon can't reach this one (a phone
    /// without multicast, tests). Only own devices and approved contacts' devices are taken.
    pub fn add_device(&self, device_hex: &str, addr: SocketAddr) -> bool {
        let Some(device) = hex::decode(device_hex).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
            return false;
        };
        if !qd::is_lan(addr.ip()) {
            return false;
        }
        let now = now_ms();
        let found = self.with_core(|c| -> crate::Result<Option<(PublicKey, bool, PublicKey)>> {
            let me = c.root();
            let mut roots = c.approved_roots()?;
            roots.insert(0, me);
            for root in roots {
                if let Some(d) = c.devices_of(&root, now)?.into_iter().find(|d| d.device_sign_pub == device) {
                    return Ok(Some((root, root == me, d.device_enc_pub)));
                }
            }
            Ok(None)
        });
        let Ok(Ok(Some((root, own, enc_pub)))) = found else { return false };
        Self::lock(&self.peers).insert(
            device,
            Peer {
                root,
                own,
                enc_pub,
                addr,
                // Listed for an hour without a beacon.
                seen: Instant::now() + Duration::from_secs(3600),
                name: String::new(),
                checked: None,
                refused_at: None,
            },
        );
        let _ = self.events.send(QdEvent::Devices);
        true
    }

    /// Events for the UI.
    pub fn subscribe(&self) -> broadcast::Receiver<QdEvent> {
        self.events.subscribe()
    }

    /// Where taken drops are saved.
    pub fn set_save_dir(&self, dir: PathBuf) {
        *Self::lock(&self.save_dir) = dir;
    }

    pub fn save_dir(&self) -> PathBuf {
        Self::lock(&self.save_dir).clone()
    }

    /// Devices heard in the last 45 s, own devices first.
    pub fn nearby(&self) -> Vec<Nearby> {
        let gone = Duration::from_secs(qd::GONE_AFTER_S);
        let mut v: Vec<Nearby> = Self::lock(&self.peers)
            .iter()
            .filter(|(_, p)| {
                p.seen.elapsed() < gone && p.refused_at.is_none_or(|t| t.elapsed() > REFUSED_WAIT)
            })
            .map(|(d, p)| Nearby {
                device_hex: hex::encode(d),
                root_hex: hex::encode(p.root),
                device_name: p.name.clone(),
                own: p.own,
            })
            .collect();
        v.sort_by(|a, b| b.own.cmp(&a.own).then(a.device_name.cmp(&b.device_name)));
        v
    }

    /// Drops sent and taken, newest first.
    pub fn history(&self) -> Vec<DropInfo> {
        Self::lock(&self.history).iter().rev().cloned().collect()
    }

    /// The person's answer to an offer from a contact.
    pub fn answer(&self, id: &str, accept: bool) -> bool {
        Self::lock(&self.answers).remove(id).is_some_and(|tx| tx.send(accept).is_ok())
    }

    fn record(&self, d: &DropInfo) {
        let mut h = Self::lock(&self.history);
        if let Some(old) = h.iter_mut().find(|x| x.id == d.id) {
            *old = d.clone();
        } else {
            h.push(d.clone());
            if h.len() > HISTORY {
                h.remove(0);
            }
        }
    }

    fn finish(&self, mut d: DropInfo, r: R<Vec<String>>) {
        match r {
            Ok(saved) => {
                d.state = "done".into();
                d.saved_to = saved;
            }
            Err(Fail(why)) => {
                if d.state != "declined" {
                    d.state = "failed".into();
                }
                d.reason = why;
            }
        }
        self.record(&d);
        let _ = self.events.send(QdEvent::Finished(d));
    }

    // ---- Beacon ----

    async fn beacon_send(me: Arc<Self>, sock: Arc<UdpSocket>) {
        let group = SocketAddr::from((qd::MULTICAST, qd::BEACON_PORT));
        let bcast = SocketAddr::from(([255, 255, 255, 255], qd::BEACON_PORT));
        let _ = sock.send_to(qd::PROBE, group).await;
        loop {
            let Ok(dev) = me.with_core(|c| c.cert().device_sign_pub) else { return };
            let b = qd::beacon(&dev, me.port, now_ms());
            let _ = sock.send_to(&b, group).await;
            let _ = sock.send_to(&b, bcast).await;
            tokio::time::sleep(Duration::from_secs(qd::BEACON_EVERY_S)).await;
        }
    }

    /// Whose beacon this is: one of our devices or an approved contact's.
    fn whose(&self, tag: &[u8; 16]) -> R<Option<(PublicKey, PublicKey, bool, PublicKey)>> {
        let now = now_ms();
        self.with_core(|c| -> R<Option<_>> {
            let me = c.root();
            let mut roots = c.approved_roots()?;
            roots.insert(0, me);
            for root in roots {
                for d in c.devices_of(&root, now)? {
                    if d.device_sign_pub != c.cert().device_sign_pub
                        && qd::tag_matches(tag, &d.device_sign_pub, now)
                    {
                        return Ok(Some((d.device_sign_pub, root, root == me, d.device_enc_pub)));
                    }
                }
            }
            Ok(None)
        })?
    }

    async fn beacon_listen(me: Arc<Self>, sock: Arc<UdpSocket>) {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else { return };
            if !qd::is_lan(from.ip()) {
                continue;
            }
            if &buf[..n] == qd::PROBE {
                if let Ok(dev) = me.with_core(|c| c.cert().device_sign_pub) {
                    let _ = sock.send_to(&qd::beacon(&dev, me.port, now_ms()), from).await;
                }
                continue;
            }
            let Some((tag, port)) = qd::parse_beacon(&buf[..n]) else { continue };
            let Ok(Some((device, root, own, enc_pub))) = me.whose(&tag) else { continue };
            let addr = SocketAddr::new(from.ip(), port);
            let (new, check) = {
                let mut peers = Self::lock(&me.peers);
                let p = peers.entry(device).or_insert(Peer {
                    root,
                    own,
                    enc_pub,
                    addr,
                    seen: Instant::now(),
                    name: String::new(),
                    checked: None,
                    refused_at: None,
                });
                let moved = p.addr != addr;
                let was_gone = p.seen.elapsed() > Duration::from_secs(qd::GONE_AFTER_S);
                p.addr = addr;
                p.seen = Instant::now();
                let check = (moved || p.checked.is_none_or(|t| t.elapsed() > RECHECK))
                    && p.refused_at.is_none_or(|t| t.elapsed() > REFUSED_WAIT);
                if check {
                    p.checked = Some(Instant::now());
                }
                (moved || was_gone || p.name.is_empty() && p.checked.is_none(), check)
            };
            if new {
                let _ = me.events.send(QdEvent::Devices);
            }
            if check {
                tokio::spawn(Self::ping(me.clone(), device));
            }
        }
    }

    /// Learns a device's name and whether it admits us.
    async fn ping(me: Arc<Self>, device: PublicKey) {
        let r = async {
            let (mut s, mut ch, name) = me.dial(&device).await?;
            send_control(&mut s, &mut ch, &Control::Ping).await?;
            match read_control(&mut s, &mut ch).await? {
                Control::Pong => Ok(name),
                _ => fail("no pong"),
            }
        }
        .await;
        let mut peers = Self::lock(&me.peers);
        if let Some(p) = peers.get_mut(&device) {
            match r {
                Ok(name) => {
                    p.name = name;
                    p.refused_at = None;
                }
                Err(Fail(why)) => {
                    tracing::debug!("Quick Drop ping: {why}");
                    if why == REFUSED {
                        p.refused_at = Some(Instant::now());
                    }
                }
            }
        }
        drop(peers);
        let _ = me.events.send(QdEvent::Devices);
    }

    // ---- Channel ----

    fn my_hello(&self, role: Role, hash: &[u8; 32]) -> R<Control> {
        let node = self.node()?;
        let name = node.device_name();
        let core = node.core();
        Ok(qd::hello(core.device_keys(), core.cert(), &name, role, hash))
    }

    /// Admits a device whose hello checked out: ours (not revoked) or an approved contact's.
    fn admits(&self, cert: &DeviceCert) -> R<bool> {
        let now = now_ms();
        self.with_core(|c| -> R<bool> {
            let root = cert.user_root_pub;
            if root == c.root() {
                return Ok(c.revocations(&root)?.iter().all(|r| !r.revokes(cert)));
            }
            Ok(c.contact_state(&root)? == Some(ContactState::Approved)
                && c.devices_of(&root, now)?.iter().any(|d| d.device_sign_pub == cert.device_sign_pub))
        })?
    }

    /// Dials a device, runs the handshake and the hellos. Returns the stream, the channel and the
    /// device's name.
    async fn dial(&self, device: &PublicKey) -> R<(TcpStream, Channel, String)> {
        let (addr, enc_pub) = {
            let peers = Self::lock(&self.peers);
            let p = peers.get(device).ok_or_else(|| Fail("That device is not nearby any more.".into()))?;
            (p.addr, p.enc_pub)
        };
        if !qd::is_lan(addr.ip()) {
            return fail("That device is not on this network.");
        }
        let key = format!("{META_CAPABLE}{}", hex::encode(enc_pub));
        let hybrid = self.with_core(|c| c.meta_flag(&key))?;
        match self.dial_once(device, addr, enc_pub, hybrid).await {
            Err(Fail(why)) if hybrid && why == HYBRID_FAILED => {
                self.with_core(|c| c.set_meta_flag(&key, false))??;
                self.dial_once(device, addr, enc_pub, false).await
            }
            r => r,
        }
    }

    async fn dial_once(
        &self,
        device: &PublicKey,
        addr: SocketAddr,
        enc_pub: PublicKey,
        hybrid: bool,
    ) -> R<(TcpStream, Channel, String)> {
        let mut s = timed(STEP_TIMEOUT, async { Ok(TcpStream::connect(addr).await?) }).await?;
        let _ = s.set_nodelay(true);
        let sk = self.with_core(|c| c.device_keys().enc_secret())?;
        let (mut init, m1) = Initiator::start(&sk, hybrid, &random32(), None)?;
        s.write_all(&qd::frame(&m1)).await?;
        let m2 = timed(STEP_TIMEOUT, read_noise(&mut s)).await?;
        let capable = match init.read_msg2(&m2) {
            Ok(c) => c,
            Err(_) if hybrid => return fail(HYBRID_FAILED),
            Err(e) => return Err(e.into()),
        };
        if init.remote_static() != Some(enc_pub) {
            return fail("That device did not prove who it is.");
        }
        if !hybrid && capable {
            let key = format!("{META_CAPABLE}{}", hex::encode(enc_pub));
            self.with_core(|c| c.set_meta_flag(&key, true))??;
        }
        let (m3, mut ch) = init.finish()?;
        s.write_all(&qd::frame(&m3)).await?;
        let hello = self.my_hello(Role::Dialler, &ch.handshake_hash)?;
        send_control(&mut s, &mut ch, &hello).await?;
        let reply = read_control(&mut s, &mut ch).await?;
        if let Control::Refused { reason } = &reply {
            tracing::debug!("Quick Drop refused: {reason}");
            return fail(REFUSED);
        }
        let (cert, name) = qd::check_hello(&reply, Role::Responder, &ch.handshake_hash, now_ms())?;
        if &cert.device_sign_pub != device || cert.device_enc_pub != enc_pub || !self.admits(&cert)? {
            return fail("That device did not prove who it is.");
        }
        Ok((s, ch, name))
    }

    // ---- Sending ----

    /// Sends files and folders to a nearby device. Returns the drop's id; the outcome comes as
    /// [`QdEvent::Finished`].
    pub fn send(self: &Arc<Self>, device_hex: &str, paths: Vec<PathBuf>) -> Result<String, String> {
        let device: PublicKey = hex::decode(device_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| "That device is not nearby any more.".to_owned())?;
        let (items, files) = collect(&paths).map_err(|Fail(e)| e)?;
        let (root, own, name) = {
            let peers = Self::lock(&self.peers);
            let p = peers.get(&device).ok_or_else(|| "That device is not nearby any more.".to_owned())?;
            (p.root, p.own, p.name.clone())
        };
        let d = DropInfo {
            id: qd::new_drop_id(),
            incoming: false,
            own,
            root_hex: hex::encode(root),
            device_hex: device_hex.to_owned(),
            device_name: name,
            names: top_names(&items),
            files: files.len() as u32,
            total: items.iter().filter(|i| !i.d).map(|i| i.s).sum(),
            state: if own { "sending".into() } else { "waiting".into() },
            reason: String::new(),
            saved_to: vec![],
            at_ms: now_ms(),
        };
        self.record(&d);
        let id = d.id.clone();
        let me = self.clone();
        tokio::spawn(async move {
            let mut d = d;
            let r = me.send_drop(&device, &mut d, items, files).await.map(|_| vec![]);
            me.finish(d, r);
        });
        Ok(id)
    }

    async fn send_drop(
        &self,
        device: &PublicKey,
        d: &mut DropInfo,
        items: Vec<Item>,
        files: Vec<PathBuf>,
    ) -> R<()> {
        let (mut s, mut ch, name) = self.dial(device).await?;
        d.device_name = name;
        let sizes: Vec<u64> = items.iter().filter(|i| !i.d).map(|i| i.s).collect();
        send_control(&mut s, &mut ch, &Control::Offer { id: d.id.clone(), items }).await?;
        let answer =
            timed(Duration::from_secs(qd::SENDER_WAIT_S), async { read_control(&mut s, &mut ch).await })
                .await?;
        match answer {
            Control::Answer { accept: true, .. } => {}
            Control::Answer { reason, .. } | Control::Refused { reason } => {
                d.state = "declined".into();
                return Err(Fail(if reason.is_empty() { "They said no.".into() } else { reason }));
            }
            _ => return fail("The other device sent something unexpected."),
        }
        d.state = "sending".into();
        self.record(d);
        let mut done = 0u64;
        let mut last = Instant::now();
        for (path, size) in files.iter().zip(sizes) {
            let mut f = tokio::fs::File::open(path).await?;
            let mut h = Sha256::new();
            let mut left = size;
            let mut buf = vec![0u8; qd::MAX_PLAIN];
            while left > 0 {
                let want = (left as usize).min(buf.len());
                f.read_exact(&mut buf[..want])
                    .await
                    .map_err(|_| Fail("A file changed while it was being sent.".into()))?;
                h.update(&buf[..want]);
                s.write_all(&ch.seal(&buf[..want])?).await?;
                left -= want as u64;
                done += want as u64;
                if last.elapsed() > Duration::from_millis(250) {
                    last = Instant::now();
                    let _ = self.events.send(QdEvent::Progress { id: d.id.clone(), done, total: d.total });
                }
            }
            send_control(&mut s, &mut ch, &Control::FileEnd { sha256: hex::encode(h.finalize()) }).await?;
        }
        let _ = self.events.send(QdEvent::Progress { id: d.id.clone(), done, total: d.total });
        match read_control(&mut s, &mut ch).await? {
            Control::Done => Ok(()),
            Control::Refused { reason } => Err(Fail(reason)),
            _ => fail("The other device sent something unexpected."),
        }
    }

    // ---- Taking ----

    async fn accept_loop(me: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((s, from)) = listener.accept().await else { return };
            if !qd::is_lan(from.ip()) {
                continue;
            }
            let me = me.clone();
            tokio::spawn(async move {
                if let Err(Fail(why)) = me.serve(s, from.ip()).await {
                    tracing::debug!("Quick Drop from {from}: {why}");
                }
            });
        }
    }

    async fn serve(self: &Arc<Self>, mut s: TcpStream, _from: IpAddr) -> R<()> {
        let _ = s.set_nodelay(true);
        let sk = self.with_core(|c| c.device_keys().enc_secret())?;
        let m1 = timed(STEP_TIMEOUT, read_noise(&mut s)).await?;
        let mut r = Responder::read_msg1(&sk, &m1, None)?;
        let m2 = r.write_msg2(true, &random32())?;
        s.write_all(&qd::frame(&m2)).await?;
        let m3 = timed(STEP_TIMEOUT, read_noise(&mut s)).await?;
        let mut ch = r.finish(&m3)?;
        let hello = read_control(&mut s, &mut ch).await?;
        let (cert, name) = qd::check_hello(&hello, Role::Dialler, &ch.handshake_hash, now_ms())?;
        if cert.device_enc_pub != ch.remote_static || !self.admits(&cert)? {
            let reason = "This device takes drops only from its own devices and contacts.".to_owned();
            send_control(&mut s, &mut ch, &Control::Refused { reason }).await?;
            return Ok(());
        }
        let mine = self.my_hello(Role::Responder, &ch.handshake_hash)?;
        send_control(&mut s, &mut ch, &mine).await?;
        let own = cert.user_root_pub == self.with_core(|c| c.root())?;
        if let Some(p) = Self::lock(&self.peers).get_mut(&cert.device_sign_pub) {
            p.name = name.clone();
        }
        match read_control(&mut s, &mut ch).await? {
            Control::Ping => send_control(&mut s, &mut ch, &Control::Pong).await,
            Control::Offer { id, items } => self.take(s, ch, cert, name, own, id, items).await,
            _ => fail("unexpected message"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn take(
        self: &Arc<Self>,
        mut s: TcpStream,
        mut ch: Channel,
        cert: DeviceCert,
        name: String,
        own: bool,
        id: String,
        items: Vec<Item>,
    ) -> R<()> {
        let total: u64 = items.iter().filter(|i| !i.d).map(|i| i.s).sum();
        let mut d = DropInfo {
            id: if id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
                id
            } else {
                qd::new_drop_id()
            },
            incoming: true,
            own,
            root_hex: hex::encode(cert.user_root_pub),
            device_hex: hex::encode(cert.device_sign_pub),
            device_name: name,
            names: top_names(&items),
            files: items.iter().filter(|i| !i.d).count() as u32,
            total,
            state: "waiting".into(),
            reason: String::new(),
            saved_to: vec![],
            at_ms: now_ms(),
        };
        let decline = |why: &str| Control::Answer { accept: false, reason: why.to_owned() };
        let Some(paths) = qd::check_offer(&items) else {
            send_control(&mut s, &mut ch, &decline("Some names in that drop are not safe to save.")).await?;
            return Ok(());
        };
        if d.history_duplicate(self) {
            send_control(&mut s, &mut ch, &decline("That drop is already here.")).await?;
            return Ok(());
        }
        let dir = self.save_dir();
        std::fs::create_dir_all(&dir)?;
        let free = fs4::available_space(&dir).unwrap_or(u64::MAX);
        if free < total.saturating_add(qd::SPARE_BYTES) {
            send_control(&mut s, &mut ch, &decline("There isn't enough free space on that device.")).await?;
            d.state = "declined".into();
            self.finish(d, Err(Fail("Not enough free space for that drop.".into())));
            return Ok(());
        }
        if !own {
            self.record(&d);
            let (tx, rx) = oneshot::channel();
            Self::lock(&self.answers).insert(d.id.clone(), tx);
            let _ = self.events.send(QdEvent::Offer(d.clone()));
            let yes = tokio::time::timeout(Duration::from_secs(qd::ASK_TIMEOUT_S), rx).await;
            Self::lock(&self.answers).remove(&d.id);
            if !matches!(yes, Ok(Ok(true))) {
                let why = if yes.is_err() { "Nobody answered in time." } else { "They said no." };
                let _ = send_control(&mut s, &mut ch, &decline(why)).await;
                d.state = "declined".into();
                self.finish(d, Err(Fail(why.into())));
                return Ok(());
            }
        }
        send_control(&mut s, &mut ch, &Control::Answer { accept: true, reason: String::new() }).await?;
        d.state = "receiving".into();
        self.record(&d);
        let r = self.receive_files(&mut s, &mut ch, &dir, &items, &paths, &d).await;
        if let Err(Fail(why)) = &r {
            let _ = send_control(&mut s, &mut ch, &Control::Refused { reason: why.clone() }).await;
        }
        self.finish(d, r);
        Ok(())
    }

    async fn receive_files(
        &self,
        s: &mut TcpStream,
        ch: &mut Channel,
        dir: &Path,
        items: &[Item],
        paths: &[Vec<String>],
        d: &DropInfo,
    ) -> R<Vec<String>> {
        // A top-level name that is taken gets " (2)", " (3)"….
        let mut tops: HashMap<String, String> = HashMap::new();
        for p in paths {
            let top = &p[0];
            if !tops.contains_key(top) {
                let mut name = top.clone();
                let mut n = 2;
                while dir.join(&name).exists() || dir.join(format!("{name}{}", qd::PART_SUFFIX)).exists() {
                    name = qd::numbered_name(top, n);
                    n += 1;
                }
                tops.insert(top.clone(), name);
            }
        }
        let target = |p: &[String]| -> PathBuf {
            let mut t = dir.join(&tops[&p[0]]);
            for part in &p[1..] {
                t.push(part);
            }
            t
        };
        let mut done = 0u64;
        let mut last = Instant::now();
        for (item, p) in items.iter().zip(paths) {
            let path = target(p);
            if item.d {
                std::fs::create_dir_all(&path)?;
                continue;
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let part = PathBuf::from(format!("{}{}", path.display(), qd::PART_SUFFIX));
            let r = async {
                let mut f = tokio::fs::File::create(&part).await?;
                let mut h = Sha256::new();
                let mut got = 0u64;
                while got < item.s {
                    let b = read_plain(s, ch).await?;
                    got += b.len() as u64;
                    if got > item.s {
                        return fail("The other device sent more than it offered.");
                    }
                    h.update(&b[..]);
                    f.write_all(&b).await?;
                    done += b.len() as u64;
                    if last.elapsed() > Duration::from_millis(250) {
                        last = Instant::now();
                        let _ =
                            self.events.send(QdEvent::Progress { id: d.id.clone(), done, total: d.total });
                    }
                }
                f.flush().await?;
                f.sync_all().await?;
                match read_control(s, ch).await? {
                    Control::FileEnd { sha256 }
                        if sha256.eq_ignore_ascii_case(&hex::encode(h.finalize())) =>
                    {
                        Ok(())
                    }
                    Control::FileEnd { .. } => fail("A file arrived damaged."),
                    _ => fail("The other device sent something unexpected."),
                }
            }
            .await;
            if let Err(e) = r {
                let _ = tokio::fs::remove_file(&part).await;
                return Err(e);
            }
            tokio::fs::rename(&part, &path).await?;
        }
        let _ = self.events.send(QdEvent::Progress { id: d.id.clone(), done, total: d.total });
        send_control(s, ch, &Control::Done).await?;
        let mut saved: Vec<String> = tops.values().map(|n| dir.join(n).display().to_string()).collect();
        saved.sort();
        Ok(saved)
    }
}

impl Core {
    pub(crate) fn device_keys(&self) -> &veasna_proto::identity::DeviceKeys {
        &self.dev
    }

    fn meta_flag(&self, k: &str) -> bool {
        matches!(self.store.meta(k), Ok(Some(v)) if v == b"1")
    }

    fn set_meta_flag(&self, k: &str, on: bool) -> crate::Result<()> {
        if on {
            self.store.set_meta(k, b"1")
        } else {
            self.store.db.execute("DELETE FROM meta WHERE k = ?1", rusqlite::params![k])?;
            Ok(())
        }
    }
}

impl DropInfo {
    /// True when this drop id is already here, done or under way.
    fn history_duplicate(&self, qd: &QuickDrop) -> bool {
        QuickDrop::lock(&qd.history).iter().any(|h| h.id == self.id && h.incoming && h.state != "failed")
    }
}

const REFUSED: &str = "That device does not take drops from this one.";
const HYBRID_FAILED: &str = "hybrid handshake failed";
