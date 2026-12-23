//! Nearby chat (PROTOCOL §6.6): people on this network who have Nearby open, chatting with no
//! relay and no account. A run has its own session key, so runs can't be linked to each other or
//! to the account; only a chosen name and emoji are shown. Nothing is kept: chats live in memory
//! and end when Nearby stops. Interoperates with Nokor IM's Nearby.

use rand_core::{OsRng, RngCore};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use veasna_proto::nearby::{self as nb, Channel, Handshake, Msg};
use veasna_proto::quickdrop::is_lan;
use zeroize::Zeroizing;

const STEP: Duration = Duration::from_secs(8);
type Key = [u8; 32];

/// Where a chat with someone stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Nothing yet.
    New,
    /// I waved; waiting for them to accept.
    Waiting,
    /// They waved; waiting for my answer.
    Asked,
    Open,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::New => "new",
            Status::Waiting => "waiting",
            Status::Asked => "asked",
            Status::Open => "open",
        }
    }
}

#[derive(Clone, Debug)]
pub struct NearbyMessage {
    pub id: String,
    pub mine: bool,
    pub text: String,
    pub at_ms: i64,
}

/// Someone on Nearby, for the UI.
#[derive(Clone, Debug)]
pub struct NearbyPerson {
    pub key_hex: String,
    pub name: String,
    pub emoji: String,
    pub status: Status,
    /// Heard in the last 20 s.
    pub here: bool,
    /// Their wave, while it waits for an answer.
    pub wave_text: String,
    pub last_text: String,
    pub last_ms: i64,
    pub unread: u32,
    pub they_offer_contact: bool,
    pub i_offered_contact: bool,
    /// When they last shook (Unix ms), if heard via a shake beacon.
    pub shake_at_ms: Option<i64>,
    /// True when their last shake falls within ±`SHAKE_WINDOW_S` of our last shake.
    pub shake_match: bool,
}

/// What Nearby shows.
#[derive(Clone, Debug, Default)]
pub struct NearbyState {
    pub name: String,
    pub emoji: String,
    /// Stays on until then after the screen is left (0: only while it is open).
    pub visible_until_ms: i64,
    /// When this device last shook (Unix ms), if active.
    pub my_shake_at_ms: Option<i64>,
    /// Waves first (at most three), then chats, then shake matches, then everyone else here.
    pub people: Vec<NearbyPerson>,
    /// Waves not shown yet.
    pub more_waiting: u32,
}

struct Person {
    addr: Option<crate::lanaddr::HeldAddr>,
    name: String,
    emoji: String,
    seen: Instant,
    status: Status,
    /// When the wave (either way) was sent, to let it lapse.
    wave_at: Option<Instant>,
    wave_text: String,
    messages: Vec<NearbyMessage>,
    unread: u32,
    their_card: Option<String>,
    i_offered: bool,
    /// Their card was handed to the app to add.
    card_taken: bool,
    tokens: f64,
    refilled: Instant,
    asked_for_card: bool,
    shake_at_ms: Option<i64>,
}

impl Person {
    fn new(addr: Option<SocketAddr>) -> Self {
        Self {
            addr: addr.map(crate::lanaddr::HeldAddr::new),
            name: String::new(),
            emoji: String::new(),
            seen: Instant::now(),
            status: Status::New,
            wave_at: None,
            wave_text: String::new(),
            messages: Vec::new(),
            unread: 0,
            their_card: None,
            i_offered: false,
            card_taken: false,
            tokens: nb::BUCKET,
            refilled: Instant::now(),
            asked_for_card: false,
            shake_at_ms: None,
        }
    }

    fn here(&self) -> bool {
        self.seen.elapsed() < Duration::from_secs(nb::GONE_AFTER_S)
    }

    fn push(&mut self, m: NearbyMessage) {
        if !m.mine {
            self.unread += 1;
        }
        self.messages.push(m);
        if self.messages.len() > nb::MAX_MESSAGES {
            self.messages.remove(0);
        }
    }

    /// Takes one message from the bucket.
    fn take_token(&mut self) -> bool {
        let t = self.refilled.elapsed().as_secs_f64();
        self.tokens = (self.tokens + t * nb::REFILL_PER_S).min(nb::BUCKET);
        self.refilled = Instant::now();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// A wave nobody answered in 10 minutes lapses.
    fn lapse(&mut self) {
        if matches!(self.status, Status::Waiting | Status::Asked)
            && self.wave_at.is_some_and(|t| t.elapsed() > Duration::from_secs(nb::WAVE_LAPSES_S))
        {
            self.status = Status::New;
            self.wave_text.clear();
            self.wave_at = None;
            self.messages.clear();
            self.unread = 0;
        }
    }
}

struct Inner {
    name: String,
    emoji: String,
    people: HashMap<Key, Person>,
    ignored: HashMap<Key, Instant>,
    blocked_keys: HashMap<Key, Instant>,
    blocked_ips: HashMap<IpAddr, Instant>,
    waves: VecDeque<Instant>,
    visible_until_ms: i64,
    my_shake_at_ms: Option<i64>,
}

impl Inner {
    fn blocked(&self, key: Option<&Key>, ip: IpAddr) -> bool {
        let day = Duration::from_secs(nb::BLOCK_S);
        key.and_then(|k| self.blocked_keys.get(k)).is_some_and(|t| t.elapsed() < day)
            || self.blocked_ips.get(&ip).is_some_and(|t| t.elapsed() < day)
    }

    fn ignored(&self, key: &Key) -> bool {
        self.ignored.get(key).is_some_and(|t| t.elapsed() < Duration::from_secs(nb::IGNORE_S))
    }

    /// Returns our shake timestamp while it is still inside `SHAKE_WINDOW_S`, clearing it once
    /// expired so old shakes stop matching.
    fn active_shake_ms(&mut self, now: i64) -> Option<i64> {
        let t = self.my_shake_at_ms?;
        if now.abs_diff(t) <= nb::SHAKE_WINDOW_S * 1000 {
            Some(t)
        } else {
            self.my_shake_at_ms = None;
            None
        }
    }

    /// Counts a wave against the 10-a-minute limit; false when over it.
    fn wave_allowed(&mut self) -> bool {
        while self.waves.front().is_some_and(|t| t.elapsed() > Duration::from_secs(60)) {
            self.waves.pop_front();
        }
        if self.waves.len() >= nb::WAVES_A_MINUTE {
            return false;
        }
        self.waves.push_back(Instant::now());
        true
    }
}

/// Plain words for what went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NearbyError(pub String);

impl std::fmt::Display for NearbyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NearbyError {}

impl<E: Into<veasna_proto::Error>> From<E> for NearbyError {
    fn from(_: E) -> Self {
        NearbyError("They couldn't be reached. They may have left Nearby.".into())
    }
}

type R<T> = Result<T, NearbyError>;

fn err<T>(why: &str) -> R<T> {
    Err(NearbyError(why.to_owned()))
}

fn io<T>(r: std::io::Result<T>) -> R<T> {
    r.map_err(|_| NearbyError("They couldn't be reached. They may have left Nearby.".into()))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn new_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn parse_key(key_hex: &str) -> R<Key> {
    hex::decode(key_hex)
        .ok()
        .and_then(|b| Key::try_from(b).ok())
        .ok_or_else(|| NearbyError("That person isn't on Nearby any more.".into()))
}

async fn read_noise(s: &mut TcpStream) -> R<Vec<u8>> {
    let mut h = [0u8; 2];
    io(tokio::time::timeout(STEP, s.read_exact(&mut h))
        .await
        .unwrap_or(Err(std::io::ErrorKind::TimedOut.into())))?;
    let mut b = vec![0u8; u16::from_be_bytes(h) as usize];
    io(tokio::time::timeout(STEP, s.read_exact(&mut b))
        .await
        .unwrap_or(Err(std::io::ErrorKind::TimedOut.into())))?;
    Ok(b)
}

async fn read_msg(s: &mut TcpStream, ch: &mut Channel) -> R<Msg> {
    let first = ch.open(&read_noise(s).await?)?;
    let len = nb::msg_len(&first)?;
    let mut json = Vec::with_capacity(len);
    while json.len() < len {
        json.extend_from_slice(&ch.open(&read_noise(s).await?)?);
    }
    if json.len() != len {
        return err("They sent a damaged message.");
    }
    Ok(Msg::parse(&json)?)
}

async fn send_msg(s: &mut TcpStream, ch: &mut Channel, m: &Msg) -> R<()> {
    io(s.write_all(&ch.seal_msg(m)?).await)
}

/// The UDP socket on the Nearby port, shared with other apps, joined to the group.
fn beacon_socket() -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.set_broadcast(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from(([0, 0, 0, 0], nb::BEACON_PORT)).into())?;
    s.join_multicast_v4(&Ipv4Addr::from(nb::MULTICAST), &Ipv4Addr::UNSPECIFIED)?;
    s.set_multicast_loop_v4(true)?;
    UdpSocket::from_std(s.into())
}

/// One run of Nearby: from *Be visible* until it stops.
pub struct Nearby {
    sk: Zeroizing<Key>,
    pk: Key,
    port: u16,
    inner: Mutex<Inner>,
    events: broadcast::Sender<()>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    sock: Mutex<Option<Arc<UdpSocket>>>,
    stay: Mutex<Option<JoinHandle<()>>>,
    stopped: std::sync::atomic::AtomicBool,
}

impl Nearby {
    /// Starts a run with this name and emoji: a fresh session key, the listener and the beacon.
    pub async fn start(name: &str, emoji: &str) -> std::io::Result<Arc<Self>> {
        let (sk, pk) = nb::session_keys().map_err(|_| std::io::Error::other("keys"))?;
        let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 0))).await?;
        let port = listener.local_addr()?.port();
        let (events, _) = broadcast::channel(64);
        let me = Arc::new(Self {
            sk,
            pk,
            port,
            inner: Mutex::new(Inner {
                name: nb::clean(name, nb::MAX_NAME),
                emoji: nb::clean(emoji, nb::MAX_EMOJI),
                people: HashMap::new(),
                ignored: HashMap::new(),
                blocked_keys: HashMap::new(),
                blocked_ips: HashMap::new(),
                waves: VecDeque::new(),
                visible_until_ms: 0,
                my_shake_at_ms: None,
            }),
            events,
            tasks: Mutex::new(Vec::new()),
            sock: Mutex::new(None),
            stay: Mutex::new(None),
            stopped: std::sync::atomic::AtomicBool::new(false),
        });
        let mut tasks = vec![tokio::spawn(Self::accept_loop(Arc::downgrade(&me), listener))];
        match beacon_socket() {
            Ok(sock) => {
                let sock = Arc::new(sock);
                *Self::lock(&me.sock) = Some(sock.clone());
                tasks.push(tokio::spawn(Self::beacon_send(Arc::downgrade(&me), sock.clone())));
                tasks.push(tokio::spawn(Self::beacon_listen(Arc::downgrade(&me), sock)));
            }
            Err(e) => tracing::warn!("Nearby beacon off: {e}"),
        }
        Self::lock(&me.tasks).extend(tasks);
        Ok(me)
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        Self::lock(&self.inner)
    }

    fn changed(&self) {
        let _ = self.events.send(());
    }

    /// The TCP port this run listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// This run's session key.
    pub fn key_hex(&self) -> String {
        hex::encode(self.pk)
    }

    /// Fires when anything on Nearby changed.
    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.events.subscribe()
    }

    pub fn set_profile(&self, name: &str, emoji: &str) {
        let mut i = self.inner();
        i.name = nb::clean(name, nb::MAX_NAME);
        i.emoji = nb::clean(emoji, nb::MAX_EMOJI);
    }

    /// Whether this run has stopped.
    pub fn stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Stays visible for `minutes` (at most 30) after the screen is left, then stops by itself.
    /// 0 cancels: then leaving the screen stops it.
    pub fn stay(self: &Arc<Self>, minutes: u32) {
        let minutes = minutes.min(nb::MAX_STAY_MIN);
        if let Some(t) = Self::lock(&self.stay).take() {
            t.abort();
        }
        self.inner().visible_until_ms = if minutes == 0 { 0 } else { now_ms() + i64::from(minutes) * 60_000 };
        if minutes > 0 {
            let me = Arc::downgrade(self);
            *Self::lock(&self.stay) = Some(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(u64::from(minutes) * 60)).await;
                if let Some(me) = me.upgrade() {
                    me.stop().await;
                }
            }));
        }
        self.changed();
    }

    /// The screen was left: stops, unless it was asked to stay visible. Returns whether it stopped.
    pub async fn close(&self) -> bool {
        if self.inner().visible_until_ms > now_ms() {
            return false;
        }
        self.stop().await;
        true
    }

    /// Cards of people who offered theirs after this side offered its own, each once: the app
    /// adds them as contacts.
    pub fn take_cards(&self) -> Vec<(String, String)> {
        let mut i = self.inner();
        let mut out = Vec::new();
        for (k, p) in i.people.iter_mut() {
            if p.i_offered
                && !p.card_taken
                && let Some(c) = &p.their_card
            {
                p.card_taken = true;
                out.push((hex::encode(k), c.clone()));
            }
        }
        out
    }

    /// Tells Nearby where someone listens, when their beacon can't reach this device (tests).
    pub fn add_peer(self: &Arc<Self>, key_hex: &str, addr: SocketAddr) -> bool {
        let Ok(key) = parse_key(key_hex) else { return false };
        if !is_lan(addr.ip()) || key == self.pk {
            return false;
        }
        self.heard(key, addr);
        true
    }

    /// Asks everyone for a beacon now.
    pub async fn scan(&self) {
        let sock = Self::lock(&self.sock).clone();
        if let Some(s) = sock {
            let _ = s.send_to(nb::PROBE, SocketAddr::from((nb::MULTICAST, nb::BEACON_PORT))).await;
            let _ = s.send_to(nb::PROBE, SocketAddr::from(([255, 255, 255, 255], nb::BEACON_PORT))).await;
        }
    }

    /// Triggers a shake event: records the timestamp and immediately broadcasts a shake beacon.
    /// Returns the recorded Unix timestamp in milliseconds.
    pub async fn shake(&self) -> i64 {
        let t = now_ms();
        self.inner().my_shake_at_ms = Some(t);
        self.changed();
        let sock = Self::lock(&self.sock).clone();
        if let Some(s) = sock {
            let b = nb::shake_beacon(&self.pk, t, self.port);
            let _ = s.send_to(&b, SocketAddr::from((nb::MULTICAST, nb::BEACON_PORT))).await;
            let _ = s.send_to(&b, SocketAddr::from(([255, 255, 255, 255], nb::BEACON_PORT))).await;
        }
        t
    }

    /// Records a peer's shake timestamp directly (used by tests and future BLE/relay adapters).
    pub fn note_shake(self: &Arc<Self>, key_hex: &str, shake_at_ms: i64, addr: SocketAddr) -> bool {
        let Ok(key) = parse_key(key_hex) else { return false };
        if !is_lan(addr.ip()) || key == self.pk || shake_at_ms <= 0 {
            return false;
        }
        {
            let mut i = self.inner();
            if i.blocked(Some(&key), addr.ip()) {
                return false;
            }
            let p = i.people.entry(key).or_insert_with(|| Person::new(Some(addr)));
            p.shake_at_ms = Some(shake_at_ms);
        }
        self.heard(key, addr);
        self.changed();
        true
    }

    /// Stops the run: says `bye` to everyone with a chat, then forgets everything.
    pub async fn stop(&self) {
        let talking: Vec<Key> = {
            let i = self.inner();
            i.people.iter().filter(|(_, p)| p.status != Status::New && p.here()).map(|(k, _)| *k).collect()
        };
        let byes = talking.into_iter().map(|k| async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), self.command(&k, Msg::Bye)).await;
        });
        for b in byes {
            b.await;
        }
        for t in Self::lock(&self.tasks).drain(..) {
            t.abort();
        }
        if let Some(t) = Self::lock(&self.stay).take() {
            t.abort();
        }
        self.stopped.store(true, std::sync::atomic::Ordering::Relaxed);
        self.inner().visible_until_ms = 0;
        *Self::lock(&self.sock) = None;
        self.inner().people.clear();
        self.changed();
    }

    /// Everyone here and every chat, for the screen.
    pub fn state(&self) -> NearbyState {
        let mut i = self.inner();
        for p in i.people.values_mut() {
            p.lapse();
        }
        let my_shake_at_ms = i.active_shake_ms(now_ms());
        let mut people: Vec<NearbyPerson> = i
            .people
            .iter()
            .filter(|(_, p)| p.status != Status::New || p.here())
            .filter(|(_, p)| !p.name.is_empty() || p.status != Status::New)
            .map(|(k, p)| {
                let last = p.messages.last();
                let shake_match =
                    my_shake_at_ms.zip(p.shake_at_ms).is_some_and(|(a, b)| nb::shake_matches(a, b));
                NearbyPerson {
                    key_hex: hex::encode(k),
                    name: p.name.clone(),
                    emoji: p.emoji.clone(),
                    status: p.status,
                    here: p.here(),
                    wave_text: if p.status == Status::Asked { p.wave_text.clone() } else { String::new() },
                    last_text: last.map(|m| m.text.clone()).unwrap_or_default(),
                    last_ms: last.map(|m| m.at_ms).unwrap_or(0),
                    unread: p.unread,
                    they_offer_contact: p.their_card.is_some(),
                    i_offered_contact: p.i_offered,
                    shake_at_ms: p.shake_at_ms,
                    shake_match,
                }
            })
            .collect();
        let rank = |s: Status, matched: bool| match s {
            Status::Asked => 0,
            Status::Open | Status::Waiting => 1,
            Status::New if matched => 2,
            Status::New => 3,
        };
        people.sort_by(|a, b| {
            rank(a.status, a.shake_match)
                .cmp(&rank(b.status, b.shake_match))
                .then(b.last_ms.cmp(&a.last_ms))
                .then(a.name.cmp(&b.name))
        });
        let waves = people.iter().filter(|p| p.status == Status::Asked).count();
        let more = waves.saturating_sub(nb::WAVES_SHOWN);
        if more > 0 {
            let mut seen = 0;
            people.retain(|p| {
                if p.status != Status::Asked {
                    return true;
                }
                seen += 1;
                seen <= nb::WAVES_SHOWN
            });
        }
        NearbyState {
            name: i.name.clone(),
            emoji: i.emoji.clone(),
            visible_until_ms: i.visible_until_ms,
            my_shake_at_ms,
            people,
            more_waiting: more as u32,
        }
    }

    /// A chat's messages, oldest first; marks it read.
    pub fn messages(&self, key_hex: &str) -> Vec<NearbyMessage> {
        let Ok(key) = parse_key(key_hex) else { return Vec::new() };
        let mut i = self.inner();
        let Some(p) = i.people.get_mut(&key) else { return Vec::new() };
        p.lapse();
        p.unread = 0;
        p.messages.clone()
    }

    /// Sends text: a wave when there is no chat yet, a message in an open chat.
    pub async fn send(&self, key_hex: &str, text: &str) -> R<()> {
        let key = parse_key(key_hex)?;
        let status = {
            let mut i = self.inner();
            let p = i.people.get_mut(&key).ok_or_else(|| NearbyError("That person left Nearby.".into()))?;
            p.lapse();
            p.status
        };
        let id = new_id();
        let (msg, text) = match status {
            Status::Open => {
                let t = nb::clean(text, nb::MAX_TEXT);
                (Msg::Msg { id: id.clone(), text: t.clone() }, t)
            }
            Status::New => {
                let t = nb::clean(text, nb::MAX_WAVE);
                (Msg::Wave { id: id.clone(), text: t.clone() }, t)
            }
            Status::Waiting => return err("Wait until they accept your wave."),
            Status::Asked => return err("Accept their wave first, or ignore it."),
        };
        if text.is_empty() {
            return err("Write something first.");
        }
        match self.command(&key, msg).await? {
            Msg::Ok => {}
            Msg::Busy => return err("Lots of people are waving right now. Try again in a minute."),
            _ => return err("They can't take messages from you."),
        }
        let mut i = self.inner();
        if let Some(p) = i.people.get_mut(&key) {
            match p.status {
                Status::New => {
                    p.status = Status::Waiting;
                    p.wave_at = Some(Instant::now());
                }
                // They had waved too, and their wave arrived while ours was on the way.
                Status::Asked => p.status = Status::Open,
                _ => {}
            }
            p.push(NearbyMessage { id, mine: true, text, at_ms: now_ms() });
        }
        drop(i);
        self.changed();
        Ok(())
    }

    /// Accepts a wave.
    pub async fn accept(&self, key_hex: &str) -> R<()> {
        let key = parse_key(key_hex)?;
        if self.inner().people.get(&key).map(|p| p.status) != Some(Status::Asked) {
            return err("There is no wave to accept.");
        }
        match self.command(&key, Msg::Accept).await? {
            Msg::Ok => {}
            _ => return err("Their wave has lapsed."),
        }
        if let Some(p) = self.inner().people.get_mut(&key) {
            p.status = Status::Open;
            p.wave_text.clear();
        }
        self.changed();
        Ok(())
    }

    /// Ignores a wave: silent, and their waves are dropped for 10 minutes.
    pub fn ignore(&self, key_hex: &str) {
        let Ok(key) = parse_key(key_hex) else { return };
        let mut i = self.inner();
        i.ignored.insert(key, Instant::now());
        if let Some(p) = i.people.get_mut(&key) {
            p.status = Status::New;
            p.wave_text.clear();
            p.messages.clear();
            p.unread = 0;
        }
        drop(i);
        self.changed();
    }

    /// Blocks someone: forgets the chat and refuses their key and address for 24 hours.
    pub fn block(&self, key_hex: &str) {
        let Ok(key) = parse_key(key_hex) else { return };
        let mut i = self.inner();
        i.blocked_keys.insert(key, Instant::now());
        if let Some(ip) = i.people.get(&key).and_then(|p| p.addr).map(|a| a.addr.ip()) {
            i.blocked_ips.insert(ip, Instant::now());
        }
        i.people.remove(&key);
        drop(i);
        self.changed();
    }

    /// Offers this account's contact card (a §3.1 link) in an open chat. Returns theirs when they
    /// offered too: then each side adds the other.
    pub async fn add_contact(&self, key_hex: &str, my_card: &str) -> R<Option<String>> {
        let key = parse_key(key_hex)?;
        if self.inner().people.get(&key).map(|p| p.status) != Some(Status::Open) {
            return err("Chat first: Add as contact works in an open chat.");
        }
        let card = Msg::Contact { card: serde_json::Value::String(my_card.to_owned()) };
        match self.command(&key, card).await? {
            Msg::Ok => {}
            _ => return err("They can't take your contact card."),
        }
        let theirs = {
            let mut i = self.inner();
            let p = i.people.get_mut(&key).ok_or_else(|| NearbyError("That person left Nearby.".into()))?;
            p.i_offered = true;
            if p.their_card.is_some() {
                p.card_taken = true;
            }
            p.their_card.clone()
        };
        self.changed();
        Ok(theirs)
    }

    /// Their card, once both offered (the caller adds them as a contact).
    pub fn their_card(&self, key_hex: &str) -> Option<String> {
        let key = parse_key(key_hex).ok()?;
        let i = self.inner();
        let p = i.people.get(&key)?;
        if p.i_offered { p.their_card.clone() } else { None }
    }

    // ---- Wire ----

    fn card(&self) -> Msg {
        let i = self.inner();
        Msg::Card { v: 1, name: i.name.clone(), emoji: i.emoji.clone() }
    }

    fn note_card(&self, key: &Key, card: Msg, addr: Option<SocketAddr>) {
        let Msg::Card { name, emoji, .. } = card else { return };
        let mut i = self.inner();
        let p = i.people.entry(*key).or_insert_with(|| Person::new(addr));
        let (name, emoji) = (nb::clean(&name, nb::MAX_NAME), nb::clean(&emoji, nb::MAX_EMOJI));
        let changed = p.name != name || p.emoji != emoji;
        p.name = name;
        p.emoji = emoji;
        drop(i);
        if changed {
            self.changed();
        }
    }

    /// Dials someone, swaps cards, sends one command and returns the answer.
    async fn command(&self, key: &Key, m: Msg) -> R<Msg> {
        let addr = self
            .inner()
            .people
            .get(key)
            .and_then(|p| p.addr)
            .map(|a| a.addr)
            .ok_or_else(|| NearbyError("That person left Nearby.".into()))?;
        let mut s = io(tokio::time::timeout(STEP, TcpStream::connect(addr))
            .await
            .unwrap_or(Err(std::io::ErrorKind::TimedOut.into())))?;
        let (mut hs, m1) = Handshake::dial(&self.sk)?;
        io(s.write_all(&nb::frame(&m1)).await)?;
        hs.read(&read_noise(&mut s).await?)?;
        if hs.remote_static() != Some(*key) {
            return err("Someone else answered at that address.");
        }
        let m3 = hs.write()?;
        io(s.write_all(&nb::frame(&m3)).await)?;
        let mut ch = hs.finish()?;
        let mine = self.card();
        send_msg(&mut s, &mut ch, &mine).await?;
        match read_msg(&mut s, &mut ch).await? {
            Msg::Refused => return Ok(Msg::Refused),
            c @ Msg::Card { .. } => self.note_card(key, c, Some(addr)),
            _ => return err("They sent something unexpected."),
        }
        send_msg(&mut s, &mut ch, &m).await?;
        read_msg(&mut s, &mut ch).await
    }

    async fn accept_loop(me: std::sync::Weak<Self>, listener: TcpListener) {
        loop {
            let Ok((s, from)) = listener.accept().await else { return };
            let Some(this) = me.upgrade() else { return };
            if !is_lan(from.ip()) {
                continue;
            }
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(20), this.serve(s, from)).await;
            });
        }
    }

    /// Answers one dialler: cards, one command, one answer.
    async fn serve(&self, mut s: TcpStream, from: SocketAddr) -> R<()> {
        let mut hs = Handshake::answer(&self.sk)?;
        hs.read(&read_noise(&mut s).await?)?;
        let m2 = hs.write()?;
        io(s.write_all(&nb::frame(&m2)).await)?;
        hs.read(&read_noise(&mut s).await?)?;
        let mut ch = hs.finish()?;
        let key = ch.remote_static;
        if self.inner().blocked(Some(&key), from.ip()) {
            send_msg(&mut s, &mut ch, &Msg::Refused).await?;
            return Ok(());
        }
        let mine = self.card();
        send_msg(&mut s, &mut ch, &mine).await?;
        let theirs = read_msg(&mut s, &mut ch).await?;
        if !matches!(theirs, Msg::Card { .. }) {
            return err("no card");
        }
        self.note_card(&key, theirs, None);
        let cmd = read_msg(&mut s, &mut ch).await?;
        let answer = self.take(&key, cmd);
        send_msg(&mut s, &mut ch, &answer).await
    }

    /// What a command does here, and the answer.
    fn take(&self, key: &Key, cmd: Msg) -> Msg {
        let mut i = self.inner();
        let ignored = i.ignored(key);
        let answer = match cmd {
            Msg::Hi => Msg::Ok,
            Msg::Wave { id, text } => {
                let text = nb::clean(&text, nb::MAX_WAVE);
                let status = i.people.get_mut(key).map(|p| {
                    p.lapse();
                    p.status
                });
                match status {
                    _ if text.is_empty() => Msg::Refused,
                    // Ignore is silent: the sender isn't told.
                    _ if ignored => Msg::Ok,
                    Some(Status::Open) | Some(Status::Asked) => Msg::Ok,
                    s => {
                        if s != Some(Status::Waiting) && !i.wave_allowed() {
                            Msg::Busy
                        } else {
                            let p = i.people.entry(*key).or_insert_with(|| Person::new(None));
                            // Both waved: the chat opens.
                            p.status = if s == Some(Status::Waiting) { Status::Open } else { Status::Asked };
                            p.wave_text = text.clone();
                            p.wave_at = Some(Instant::now());
                            p.push(NearbyMessage { id, mine: false, text, at_ms: now_ms() });
                            Msg::Ok
                        }
                    }
                }
            }
            Msg::Accept => match i.people.get_mut(key) {
                Some(p) if p.status == Status::Waiting => {
                    p.status = Status::Open;
                    Msg::Ok
                }
                Some(p) if p.status == Status::Open => Msg::Ok,
                _ => Msg::Refused,
            },
            Msg::Msg { id, text } => match i.people.get_mut(key) {
                Some(p) if p.status == Status::Open => {
                    let text = nb::clean(&text, nb::MAX_TEXT);
                    if !text.is_empty() && p.take_token() && !p.messages.iter().any(|m| m.id == id) {
                        p.push(NearbyMessage { id, mine: false, text, at_ms: now_ms() });
                    }
                    Msg::Ok
                }
                _ => Msg::Refused,
            },
            Msg::Contact { card } => match (i.people.get_mut(key), nb::card_link(&card)) {
                (Some(p), Some(link)) if p.status == Status::Open => {
                    p.their_card = Some(link);
                    Msg::Ok
                }
                _ => Msg::Refused,
            },
            Msg::Bye => {
                i.people.remove(key);
                Msg::Ok
            }
            _ => Msg::Refused,
        };
        drop(i);
        self.changed();
        answer
    }

    /// Someone's beacon: keep their address; dial once for their card.
    fn heard(self: &Arc<Self>, key: Key, addr: SocketAddr) {
        let ask = {
            let mut i = self.inner();
            if i.blocked(Some(&key), addr.ip()) {
                return;
            }
            let p = i.people.entry(key).or_insert_with(|| Person::new(Some(addr)));
            let was_gone = !p.here();
            match &mut p.addr {
                Some(held) => {
                    held.heard(addr);
                }
                None => p.addr = Some(crate::lanaddr::HeldAddr::new(addr)),
            }
            p.seen = Instant::now();
            let ask = !p.asked_for_card;
            p.asked_for_card = true;
            if was_gone && !p.name.is_empty() {
                drop(i);
                self.changed();
            }
            ask
        };
        if ask {
            let me = self.clone();
            tokio::spawn(async move {
                if me.command(&key, Msg::Hi).await.is_err()
                    && let Some(p) = me.inner().people.get_mut(&key)
                {
                    // Try again at the next beacon.
                    p.asked_for_card = false;
                }
            });
        }
    }

    async fn beacon_send(me: std::sync::Weak<Self>, sock: Arc<UdpSocket>) {
        let group = SocketAddr::from((nb::MULTICAST, nb::BEACON_PORT));
        let bcast = SocketAddr::from(([255, 255, 255, 255], nb::BEACON_PORT));
        let _ = sock.send_to(nb::PROBE, group).await;
        loop {
            let Some(this) = me.upgrade() else { return };
            let b = nb::beacon(&this.pk, this.port);
            drop(this);
            let _ = sock.send_to(&b, group).await;
            let _ = sock.send_to(&b, bcast).await;
            tokio::time::sleep(Duration::from_secs(nb::BEACON_EVERY_S)).await;
        }
    }

    async fn beacon_listen(me: std::sync::Weak<Self>, sock: Arc<UdpSocket>) {
        let mut buf = [0u8; 64];
        // When each address last got our beacon by unicast.
        let mut answered: HashMap<SocketAddr, Instant> = HashMap::new();
        // When each address last got our shake beacon reply by unicast.
        let mut shake_addr_answered: HashMap<SocketAddr, Instant> = HashMap::new();
        // Each (peer_key, shake_at_ms) is answered at most once so two shaking devices settle.
        let mut shake_answered: HashMap<(Key, i64), Instant> = HashMap::new();
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else { return };
            let Some(this) = me.upgrade() else { return };
            if !is_lan(from.ip()) {
                continue;
            }
            if &buf[..n] == nb::PROBE {
                let _ = sock.send_to(&nb::beacon(&this.pk, this.port), from).await;
                continue;
            }
            if let Some((key, shake_at, port)) = nb::parse_shake_beacon(&buf[..n]) {
                if key == this.pk {
                    continue;
                }
                let addr = SocketAddr::new(from.ip(), port);
                let now = now_ms();
                let my_shake = {
                    let mut i = this.inner();
                    if i.blocked(Some(&key), addr.ip()) {
                        continue;
                    }
                    let p = i.people.entry(key).or_insert_with(|| Person::new(Some(addr)));
                    p.shake_at_ms = Some(shake_at);
                    i.active_shake_ms(now)
                };
                if let Some(t) = my_shake
                    && nb::shake_matches(t, shake_at)
                {
                    let every = Duration::from_secs(nb::BEACON_EVERY_S);
                    let keep = Duration::from_secs(nb::SHAKE_WINDOW_S * 2);
                    if shake_answered.len() > 256 {
                        shake_answered.retain(|_, seen| seen.elapsed() < keep);
                    }
                    if shake_addr_answered.len() > 256 {
                        shake_addr_answered.retain(|_, seen| seen.elapsed() < every);
                    }
                    let seen_before =
                        shake_answered.get(&(key, shake_at)).is_some_and(|s| s.elapsed() < keep);
                    let addr_cooled =
                        shake_addr_answered.get(&from).is_none_or(|seen| seen.elapsed() >= every);
                    if !seen_before && addr_cooled {
                        shake_answered.insert((key, shake_at), Instant::now());
                        shake_addr_answered.insert(from, Instant::now());
                        let _ = sock.send_to(&nb::shake_beacon(&this.pk, t, this.port), from).await;
                    }
                }
                this.heard(key, addr);
                this.changed();
                continue;
            }
            let Some((key, port)) = nb::parse_beacon(&buf[..n]) else { continue };
            if key == this.pk {
                continue;
            }
            // Answer each beacon with ours, sent straight back (at most every few seconds per
            // address): a device that can send multicast but never hears it (an iPhone or iPad
            // without Apple's multicast permission) still finds us (§6.6.1).
            let every = Duration::from_secs(nb::BEACON_EVERY_S);
            if answered.get(&from).is_none_or(|t| t.elapsed() >= every) {
                if answered.len() > 256 {
                    answered.retain(|_, t| t.elapsed() < every);
                }
                answered.insert(from, Instant::now());
                let _ = sock.send_to(&nb::beacon(&this.pk, this.port), from).await;
            }
            this.heard(key, SocketAddr::new(from.ip(), port));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pair() -> (Arc<Nearby>, Arc<Nearby>) {
        let a = Nearby::start("Dara", "🌴").await.expect("a");
        let b = Nearby::start("Sokha", "🌸").await.expect("b");
        assert!(a.add_peer(&b.key_hex(), ([127, 0, 0, 1], b.port()).into()));
        assert!(b.add_peer(&a.key_hex(), ([127, 0, 0, 1], a.port()).into()));
        (a, b)
    }

    async fn until(what: &str, f: impl Fn() -> bool) {
        for _ in 0..100 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("never: {what}");
    }

    fn person(n: &Nearby, key: &str) -> Option<NearbyPerson> {
        n.state().people.into_iter().find(|p| p.key_hex == key)
    }

    #[tokio::test]
    async fn cards_then_a_wave_needs_accepting_before_more_messages() {
        let (a, b) = pair().await;
        let (ak, bk) = (a.key_hex(), b.key_hex());
        until("cards", || person(&a, &bk).is_some_and(|p| p.name == "Sokha")).await;
        assert_eq!(person(&a, &bk).expect("b").emoji, "🌸");

        a.send(&bk, "Hi, I'm at the window table").await.expect("wave");
        assert_eq!(person(&a, &bk).expect("b").status, Status::Waiting);
        let p = person(&b, &ak).expect("a");
        assert_eq!((p.status, p.wave_text.as_str()), (Status::Asked, "Hi, I'm at the window table"));
        assert!(a.send(&bk, "again").await.is_err(), "one wave until accepted");
        assert!(b.send(&ak, "hello").await.is_err(), "answer the wave first");

        b.accept(&ak).await.expect("accept");
        assert_eq!(person(&a, &bk).expect("b").status, Status::Open);
        b.send(&ak, "Come over!").await.expect("msg");
        let m = a.messages(&bk);
        assert_eq!(
            m.iter().map(|m| (m.mine, m.text.as_str())).collect::<Vec<_>>(),
            [(true, "Hi, I'm at the window table"), (false, "Come over!")]
        );
    }

    #[tokio::test]
    async fn both_waving_opens_the_chat() {
        let (a, b) = pair().await;
        let (ak, bk) = (a.key_hex(), b.key_hex());
        until("cards", || person(&a, &bk).is_some() && person(&b, &ak).is_some()).await;
        b.send(&ak, "hi a").await.expect("b waves");
        // a's own wave crossed b's on the way.
        let r =
            a.command(&parse_key(&bk).expect("k"), Msg::Wave { id: "x".into(), text: "hi b".into() }).await;
        assert_eq!(r.expect("wave"), Msg::Ok);
        assert_eq!(person(&b, &ak).expect("a").status, Status::Open);
    }

    #[tokio::test]
    async fn ignore_is_silent_and_block_refuses() {
        let (a, b) = pair().await;
        let (ak, bk) = (a.key_hex(), b.key_hex());
        until("cards", || person(&b, &ak).is_some()).await;
        a.send(&bk, "hey").await.expect("wave");
        b.ignore(&ak);
        assert_eq!(person(&b, &ak).expect("a").status, Status::New);
        // a isn't told, and a's next waves are dropped silently.
        assert_eq!(person(&a, &bk).expect("b").status, Status::Waiting);
        b.block(&ak);
        assert!(person(&b, &ak).is_none());
        let r = a.command(&parse_key(&bk).expect("k"), Msg::Hi).await.expect("dial");
        assert_eq!(r, Msg::Refused);
    }

    #[tokio::test]
    async fn too_many_waves_get_busy() {
        let b = Nearby::start("Sokha", "🌸").await.expect("b");
        let mut busy = 0;
        for n in 0..12 {
            let a = Nearby::start(&format!("P{n}"), "").await.expect("a");
            assert!(a.add_peer(&b.key_hex(), ([127, 0, 0, 1], b.port()).into()));
            if a.send(&b.key_hex(), "hi").await.is_err() {
                busy += 1;
            }
        }
        assert_eq!(busy, 2, "10 waves a minute");
        let s = b.state();
        assert_eq!(s.people.iter().filter(|p| p.status == Status::Asked).count(), 3);
        assert_eq!(s.more_waiting, 7);
    }

    #[tokio::test]
    async fn messages_are_rate_limited_and_add_as_contact_needs_both() {
        let (a, b) = pair().await;
        let (ak, bk) = (a.key_hex(), b.key_hex());
        until("cards", || person(&b, &ak).is_some()).await;
        a.send(&bk, "hi").await.expect("wave");
        b.accept(&ak).await.expect("accept");
        for n in 0..8 {
            a.send(&bk, &format!("m{n}")).await.expect("send");
        }
        assert!(b.messages(&ak).len() < 9, "the bucket drops a burst");

        assert_eq!(a.add_contact(&bk, "veasna:card-a").await.expect("offer"), None);
        assert!(person(&b, &ak).expect("a").they_offer_contact);
        assert_eq!(b.their_card(&ak), None, "one tap alone adds no one");
        assert_eq!(
            b.add_contact(&ak, "veasna:card-b").await.expect("offer").as_deref(),
            Some("veasna:card-a")
        );
        assert_eq!(a.their_card(&bk).as_deref(), Some("veasna:card-b"));
    }

    #[tokio::test]
    async fn leaving_says_goodbye_and_forgets_chats() {
        let (a, b) = pair().await;
        let (ak, bk) = (a.key_hex(), b.key_hex());
        until("cards", || person(&b, &ak).is_some()).await;
        a.send(&bk, "hi").await.expect("wave");
        b.accept(&ak).await.expect("accept");
        a.stop().await;
        assert!(person(&b, &ak).is_none(), "bye forgets the chat");
        assert!(a.state().people.is_empty());
    }

    #[tokio::test]
    async fn two_shaking_users_match_and_non_shakers_do_not() {
        let a = Nearby::start("Dara", "🌴").await.expect("a");
        let b = Nearby::start("Sokha", "🌸").await.expect("b");
        let c = Nearby::start("Malis", "🎧").await.expect("c");
        let (bk, ck) = (b.key_hex(), c.key_hex());
        assert!(a.add_peer(&bk, ([127, 0, 0, 1], b.port()).into()));
        assert!(a.add_peer(&ck, ([127, 0, 0, 1], c.port()).into()));
        until("cards", || {
            person(&a, &bk).is_some_and(|p| p.name == "Sokha")
                && person(&a, &ck).is_some_and(|p| p.name == "Malis")
        })
        .await;

        let t_a = a.shake().await;
        assert!(a.note_shake(&bk, t_a + 1_500, ([127, 0, 0, 1], b.port()).into()));
        assert_eq!(a.state().my_shake_at_ms, Some(t_a));

        let s = a.state();
        assert_eq!(s.people[0].key_hex, bk, "shake match sorts first");
        assert!(s.people[0].shake_match);
        assert_eq!(s.people[0].shake_at_ms, Some(t_a + 1_500));
        assert!(!s.people[1].shake_match);
        assert_eq!(s.people[1].shake_at_ms, None);

        // A stale shake outside ±SHAKE_WINDOW_S does not match.
        assert!(a.note_shake(
            &bk,
            t_a + (nb::SHAKE_WINDOW_S as i64 + 5) * 1000,
            ([127, 0, 0, 1], b.port()).into()
        ));
        assert!(!person(&a, &bk).expect("b").shake_match);

        // Local shake expires once SHAKE_WINDOW_S has passed.
        a.inner().my_shake_at_ms = Some(t_a - (nb::SHAKE_WINDOW_S as i64 + 5) * 1000);
        assert_eq!(a.state().my_shake_at_ms, None);
    }

    #[tokio::test]
    async fn two_shaking_devices_reply_once_and_settle() {
        let a = Nearby::start("Dara", "🌴").await.expect("a");
        let t_a = a.shake().await;

        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let (_peer_sk, peer_pk) = nb::session_keys().expect("peer keys");
        let target: SocketAddr = ([127, 0, 0, 1], nb::BEACON_PORT).into();
        let pkt = nb::shake_beacon(&peer_pk, t_a, 45678);

        // Send the same shake beacon twice; `a` should answer at most once.
        peer_sock.send_to(&pkt, target).await.expect("send1");
        let mut buf = [0u8; 64];
        let mut replies = 0u32;
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(400), peer_sock.recv_from(&mut buf)).await
            && let Some((k, _, _)) = nb::parse_shake_beacon(&buf[..n])
            && k == a.pk
        {
            replies += 1;
        }
        peer_sock.send_to(&pkt, target).await.expect("send2");
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(400), peer_sock.recv_from(&mut buf)).await
            && let Some((k, _, _)) = nb::parse_shake_beacon(&buf[..n])
            && k == a.pk
        {
            replies += 1;
        }
        assert!(replies <= 1, "expected at most 1 reply, got {replies}");
    }
}
