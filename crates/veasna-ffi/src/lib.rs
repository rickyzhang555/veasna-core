//! Veasna Messenger Lite for phones (Android now, iOS next): the engine behind one object,
//! [`Messenger`], exported with UniFFI. The app holds no protocol logic, crypto or networking: it
//! calls these methods and draws what they return. Errors come back in plain words.
//!
//! What stays in the app: the key that locks the database (kept in the platform keystore and
//! passed in), pictures (decoding, resizing, QR codes), notifications and file pickers.

mod drop;
mod nearby;
mod relay_admin;
mod settings;
mod views;

use settings::Settings;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;
use veasna_core::net::{LinkOffer, NetConfig, NetError, Node};
use veasna_core::{ContactState, Core, Event, Store};
pub use views::*;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// What a call failed with, in words a person can act on. Flat: Kotlin and Swift get the words as
/// the exception's message.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum VeasnaError {
    #[error("{message}")]
    Failed { message: String },
}

type Res<T> = Result<T, VeasnaError>;

fn fail(message: impl Into<String>) -> VeasnaError {
    VeasnaError::Failed { message: message.into() }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Turns an engine error into words a person can act on.
pub fn plain(e: veasna_core::Error) -> VeasnaError {
    use veasna_core::Error as E;
    fail(match e {
        E::NotAContact => "You can write to this person once they accept your request.".into(),
        E::Blocked => "You blocked this person.".into(),
        E::Invalid(what) if what.contains("empty") => "Write something first.".into(),
        E::Invalid(what) if what.contains("not blocked") => "They aren't blocked.".into(),
        E::Invalid(what) if what.contains("name") => "Use a shorter name.".into(),
        E::Invalid(what) if what.contains("picture") => {
            "That picture can't be used. Pick a JPEG, PNG or WebP picture.".into()
        }
        E::Invalid(what) if what.contains("large") || what.contains("long") || what.contains("big") => {
            "That is too big to send.".into()
        }
        E::Invalid(what) if what.contains("link") || what.contains("card") => {
            "That doesn't look like a Veasna contact link. Ask for a new one.".into()
        }
        E::Protocol(_) => "That link or message could not be read. Ask for a new link.".into(),
        E::Store(_) => "Could not read or write your messages on this phone. Check that it has space.".into(),
        E::NoAccount => "There is no account on this phone yet.".into(),
        E::AccountExists => "There is already an account on this phone.".into(),
        other => format!("Something went wrong: {other}."),
    })
}

/// Network failures while pairing or linking, in plain words.
fn pair_error(e: NetError) -> VeasnaError {
    fail(match e {
        NetError::Pairing(words) => words,
        NetError::Timeout | NetError::Connect(_) | NetError::Io(_) => {
            "Couldn't reach the pairing service. Check the internet connection and try again.".into()
        }
        NetError::Refused(why) if why.contains("rate") => {
            "Too many codes in a short time. Wait a few minutes.".into()
        }
        other => format!("Pairing didn't work: {other}."),
    })
}

/// Relay failures for reputation actions, in plain words.
fn rep_error(e: NetError) -> VeasnaError {
    fail(match e {
        NetError::Pairing(words) => words,
        NetError::Timeout | NetError::Connect(_) | NetError::Io(_) => {
            "Couldn't reach a relay. Check the internet connection and try again.".into()
        }
        NetError::Refused(why) if why.contains("no relay list") => {
            "Veasna Lite hasn't reached a relay yet. Try again in a minute.".into()
        }
        other => format!("The relay couldn't do that now: {other}."),
    })
}

fn key32(key: &[u8]) -> Res<[u8; 32]> {
    key.try_into().map_err(|_| fail("The key that locks your account must be 32 bytes."))
}

fn root_of(hex_str: &str) -> Res<[u8; 32]> {
    let mut r = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut r).map_err(|_| fail("Unknown contact."))?;
    Ok(r)
}

/// Group errors in plain words.
fn group_error(e: veasna_core::Error) -> VeasnaError {
    match e {
        veasna_core::Error::NotAContact => fail("Only your contacts can be added to a group."),
        veasna_core::Error::Invalid(m) if !m.is_empty() => {
            fail(format!("{}{}.", m[..1].to_uppercase(), &m[1..]))
        }
        e => plain(e),
    }
}

fn check_name(name: &str) -> Res<String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(fail("Type the name your contacts will see."));
    }
    if name.chars().count() > 64 {
        return Err(fail("Use a shorter name (64 letters at most)."));
    }
    Ok(name.to_string())
}

/// Longest voice recording held in memory to send.
const MAX_VOICE: u64 = 64 * 1024 * 1024;

/// A file the app reads for the engine, a piece at a time ([`Messenger::send_file_stream`]).
#[uniffi::export(with_foreign)]
pub trait ByteSource: Send + Sync {
    /// Up to `max` more bytes of the file; empty at its end or when it can't be read.
    fn read(&self, max: u32) -> Vec<u8>;
}

/// Where the app writes a file the engine opens, a piece at a time ([`Messenger::save_file_stream`]).
#[uniffi::export(with_foreign)]
pub trait ByteSink: Send + Sync {
    /// Writes these bytes; false when they could not be written (the save stops).
    fn write(&self, bytes: Vec<u8>) -> bool;
}

struct SourceReader(Arc<dyn ByteSource>);

impl std::io::Read for SourceReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let want = buf.len().min(1 << 20) as u32;
        let got = self.0.read(want);
        let n = got.len().min(buf.len());
        buf[..n].copy_from_slice(&got[..n]);
        Ok(n)
    }
}

struct SinkWriter(Arc<dyn ByteSink>);

impl std::io::Write for SinkWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for piece in buf.chunks(1 << 20) {
            if !self.0.write(piece.to_vec()) {
                return Err(std::io::Error::other("write failed"));
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What the app is told when something changes. It reloads what it shows for that contact.
#[uniffi::export(with_foreign)]
pub trait Listener: Send + Sync {
    fn on_event(&self, event: UiEvent);
}

/// The steps of linking this phone to an account another device has (§8).
#[uniffi::export(with_foreign)]
pub trait LinkListener: Send + Sync {
    /// Both devices now show these 4 pictures: the person compares them.
    fn on_check(&self, check: Check);
    /// This phone joined the account and is running.
    fn on_linked(&self);
    fn on_failed(&self, error: String);
}

/// The app's one engine object.
#[derive(uniffi::Object)]
pub struct Messenger {
    data: PathBuf,
    app_name: String,
    device_name: String,
    relay_list_urls: Vec<String>,
    /// The task-lease rank until the app says otherwise: 4 (a phone), 2 on a desktop build.
    lease_rank: u8,
    node: Mutex<Option<Arc<Node>>>,
    key: std::sync::Mutex<Option<Zeroizing<Vec<u8>>>>,
    listener: std::sync::Mutex<Option<Arc<dyn Listener>>>,
    /// The pairing code or link code this phone shows and waits on, if any.
    waiting: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// A new device asking to join this account, waiting for the person's answer (§8).
    link_offer: Mutex<Option<LinkOffer>>,
    /// The Nearby run, while it is on (§6.6).
    nearby: std::sync::Mutex<Option<Arc<veasna_core::nearby::Nearby>>>,
    /// The app is in the background, as it last said (`set_app_background`).
    background: std::sync::atomic::AtomicBool,
}

impl Messenger {
    fn db(&self) -> PathBuf {
        self.data.join("account.db")
    }

    async fn node(&self) -> Res<Arc<Node>> {
        self.node.lock().await.clone().ok_or_else(|| fail("Your account is not open yet."))
    }

    fn emit(&self, event: UiEvent) {
        let l = self.listener.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(l) = l {
            l.on_event(event);
        }
    }

    fn net_config(&self) -> Res<NetConfig> {
        let s = Settings::load(&self.data);
        let mut relays = Vec::new();
        for r in &s.relays {
            relays.push(
                r.parse()
                    .map_err(|_| fail(format!("The relay address {r} is not valid. Fix it in Settings.")))?,
            );
        }
        Ok(NetConfig {
            relays,
            bind: None,
            app: self.app_name.clone(),
            beacon: s.lan,
            mailboxes: s.mailbox_addrs(),
            device_name: self.device_name.clone(),
            relay_list_urls: self.relay_list_urls.clone(),
            lease_rank: Some(self.lease_rank),
            quick_drop: s.lan.then(|| self.data.join("Quick Drop")),
        })
    }

    fn store(&self, key: &[u8]) -> Res<Store> {
        let key = Zeroizing::new(key32(key)?);
        Store::open(&self.db().to_string_lossy(), &key).map_err(|_| {
            fail("Could not open your account: its key does not fit. Restore it from your 24 words.")
        })
    }

    /// Starts the device for an open account and passes its events to the app.
    async fn start(self: &Arc<Self>, core: Core) -> Res<()> {
        let node = Node::start(core, self.net_config()?)
            .await
            .map_err(|e| fail(format!("Could not start the network: {e}.")))?;
        node.set_background(self.background.load(std::sync::atomic::Ordering::Relaxed));
        if let Some(q) = node.quick_drop() {
            let mut qe = q.subscribe();
            let me = Arc::downgrade(self);
            tokio::spawn(async move {
                loop {
                    let ev = qe.recv().await;
                    let Some(this) = me.upgrade() else { break };
                    match ev {
                        Ok(ev) => this.emit(drop::ui_event(ev)),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => break,
                    }
                }
            });
        }
        let mut rx = node.subscribe();
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let ev = rx.recv().await;
                let Some(this) = me.upgrade() else { break };
                match ev {
                    Ok(Event::RelaysChanged) => {
                        let busy = this
                            .waiting
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .as_ref()
                            .is_some_and(|t| !t.is_finished());
                        if !busy {
                            tokio::spawn(async move {
                                if let Err(e) = this.restart().await {
                                    tracing::warn!("restart with the new relay list: {e}");
                                }
                            });
                            break;
                        }
                    }
                    Ok(ev) => {
                        if let Some(ui) = UiEvent::of(ev) {
                            this.emit(ui);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        this.emit(UiEvent::simple("refresh", ""));
                    }
                    Err(_) => break,
                }
            }
        });
        *self.node.lock().await = Some(node);
        Ok(())
    }

    fn new_store(&self, key: &[u8]) -> Res<Store> {
        if self.db().exists() {
            return Err(fail("There is already an account on this phone."));
        }
        let k = Zeroizing::new(key32(key)?);
        let s = Store::open(&self.db().to_string_lossy(), &k).map_err(plain)?;
        *self.key.lock().unwrap_or_else(|p| p.into_inner()) = Some(Zeroizing::new(key.to_vec()));
        Ok(s)
    }

    fn forget(&self) {
        let _ = std::fs::remove_file(self.db());
        *self.key.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    fn stop_waiting(&self) {
        if let Some(t) = self.waiting.lock().unwrap_or_else(|p| p.into_inner()).take() {
            t.abort();
        }
    }

    /// Boxed: a running device restarts itself when a newer relay list arrives.
    fn restart(
        self: &Arc<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Res<()>> + Send + '_>> {
        Box::pin(async move {
            let old = self.node.lock().await.take();
            if let Some(node) = old {
                node.shutdown().await;
                drop(node);
                let key = self
                    .key
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .ok_or_else(|| fail("Locked."))?;
                let core = Core::load(self.store(&key)?).map_err(plain)?;
                self.start(core).await?;
            }
            Ok(())
        })
    }

    async fn finish_link(self: &Arc<Self>, key: Vec<u8>, linked: veasna_core::net::Linked) -> Res<()> {
        let store = self.new_store(&key)?;
        let mut core = match Core::from_link(store, &linked.grant, linked.dev, now()) {
            Ok(c) => c,
            Err(e) => {
                self.forget();
                return Err(plain(e));
            }
        };
        let _ = core.offer_relay_list(&linked.relay_list_json, now());
        let mut s = Settings::load(&self.data);
        s.backed_up = true;
        s.save(&self.data)?;
        self.start(core).await
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Messenger {
    /// `data_dir`: the app's private folder. `app_name` (`veasna-android/0.0.1`) and
    /// `device_name` (`Veasna Lite on Pixel 8`) are what contacts' devices see. `relay_list_urls`
    /// (comma-separated https URLs) is where the first signed relay list comes from (§10).
    #[uniffi::constructor]
    pub fn new(
        data_dir: String,
        app_name: String,
        device_name: String,
        relay_list_urls: String,
    ) -> Arc<Self> {
        let data = PathBuf::from(data_dir);
        let _ = std::fs::create_dir_all(&data);
        Arc::new(Self {
            data,
            app_name,
            device_name,
            lease_rank: if cfg!(any(target_os = "android", target_os = "ios")) { 4 } else { 2 },
            relay_list_urls: relay_list_urls
                .split(',')
                .map(str::trim)
                .filter(|u| u.starts_with("https://"))
                .map(str::to_string)
                .collect(),
            node: Mutex::new(None),
            key: std::sync::Mutex::new(None),
            listener: std::sync::Mutex::new(None),
            waiting: std::sync::Mutex::new(None),
            link_offer: Mutex::new(None),
            nearby: std::sync::Mutex::new(None),
            background: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Where events go. Set it before opening the account.
    pub fn set_listener(&self, listener: Arc<dyn Listener>) {
        *self.listener.lock().unwrap_or_else(|p| p.into_inner()) = Some(listener);
    }

    pub async fn status(&self) -> AppStatus {
        let account = self.db().exists();
        let backed_up = Settings::load(&self.data).backed_up;
        match self.node.lock().await.as_ref() {
            Some(n) => {
                let c = n.core();
                AppStatus {
                    account,
                    open: true,
                    name: c.name().to_string(),
                    fingerprint: c.fingerprint(),
                    backed_up,
                }
            }
            None => {
                AppStatus { account, open: false, name: String::new(), fingerprint: String::new(), backed_up }
            }
        }
    }

    /// Opens the account on this phone with its database key.
    pub async fn open_account(self: Arc<Self>, key: Vec<u8>) -> Res<()> {
        if self.node.lock().await.is_some() {
            return Ok(());
        }
        let core = Core::load(self.store(&key)?).map_err(plain)?;
        *self.key.lock().unwrap_or_else(|p| p.into_inner()) = Some(Zeroizing::new(key));
        self.start(core).await
    }

    /// Creates an account locked with `key`. Returns its 24 words, for the backup screen only.
    pub async fn create_account(self: Arc<Self>, key: Vec<u8>, name: String) -> Res<Vec<String>> {
        let name = check_name(&name)?;
        let core = Core::create(self.new_store(&key)?, &name, now()).map_err(plain)?;
        let words = core.phrase().split(' ').map(str::to_string).collect();
        let mut s = Settings::load(&self.data);
        s.backed_up = false;
        s.save(&self.data)?;
        self.start(core).await?;
        Ok(words)
    }

    /// Restores an account from its 24 words.
    pub async fn restore_account(self: Arc<Self>, key: Vec<u8>, name: String, phrase: String) -> Res<()> {
        let name = check_name(&name)?;
        let phrase =
            Zeroizing::new(phrase.split_whitespace().map(|w| w.to_lowercase()).collect::<Vec<_>>().join(" "));
        if phrase.split(' ').count() != 24 {
            return Err(fail("Type all 24 words, in order."));
        }
        let store = self.new_store(&key)?;
        let core = match Core::restore(store, &phrase, &name, now()) {
            Ok(c) => c,
            Err(e) => {
                self.forget();
                return Err(match e {
                    veasna_core::Error::Protocol(_) => {
                        fail("Those words don't make a valid backup. Check each word and its order.")
                    }
                    other => plain(other),
                });
            }
        };
        let mut s = Settings::load(&self.data);
        s.backed_up = true;
        s.save(&self.data)?;
        self.start(core).await
    }

    /// The 24 words again (Settings → Back up), shown behind a warning.
    pub async fn account_words(&self) -> Res<Vec<String>> {
        Ok(self.node().await?.core().phrase().split(' ').map(str::to_string).collect())
    }

    /// The person checked their words.
    pub async fn confirm_backup(&self) -> Res<()> {
        let mut s = Settings::load(&self.data);
        s.backed_up = true;
        s.save(&self.data)
    }

    /// Stops the network (the app is closing or going away for long).
    pub async fn shutdown(&self) {
        self.stop_waiting();
        if let Some(n) = self.node.lock().await.take() {
            n.shutdown().await;
        }
    }

    /// Wakes the delivery loop (the app came to the front, or the network changed).
    pub async fn wake(&self) {
        if let Ok(n) = self.node().await {
            n.kick();
        }
    }

    // ------------------------------------------------------------------------------------------
    // Contacts

    pub async fn contacts(&self) -> Res<Vec<ContactView>> {
        let node = self.node().await?;
        let c = node.core();
        let mut out = Vec::new();
        for contact in c.contacts().map_err(plain)? {
            let last = if contact.state == ContactState::Approved {
                c.messages(&root_of(&contact.root_hex)?, 1).map_err(plain)?.pop().map(MessageView::from)
            } else {
                None
            };
            out.push(ContactView::of(contact, last));
        }
        Ok(out)
    }

    /// How this phone is connected, for the status line.
    pub async fn connection(&self) -> Option<Connection> {
        self.node.lock().await.as_ref().map(|n| Connection::from(n.status()))
    }

    /// My contact link, to share or show as a QR code.
    pub async fn my_link(&self) -> Res<String> {
        let node = self.node().await?;
        // The home relay and a second one we keep a session on (§3.1 tag 0x03).
        let mut relays = node.my_relays();
        if relays.is_empty() {
            relays.extend(node.addr().addrs.iter().find_map(|a| match a {
                iroh::TransportAddr::Relay(u) => Some(u.to_string()),
                _ => None,
            }));
        }
        node.core().card_link_relays(&relays, &[], now()).map_err(plain)
    }

    /// Adds a contact from their link (pasted or scanned). Returns their id.
    pub async fn add_contact(&self, link: String, note: String) -> Res<String> {
        let node = self.node().await?;
        let link = link.trim();
        if link.is_empty() {
            return Err(fail("Paste the link your contact sent you."));
        }
        let root = node.core().add_contact(link, note.trim(), now()).map_err(plain)?;
        node.kick();
        Ok(hex::encode(root))
    }

    pub async fn accept_contact(&self, root_hex: String) -> Res<()> {
        let node = self.node().await?;
        node.core().accept_contact(&root_of(&root_hex)?, now()).map_err(plain)?;
        node.kick();
        Ok(())
    }

    /// Groups this account is or was in, newest activity first (PROTOCOL §4.8).
    pub async fn groups(&self) -> Res<Vec<GroupView>> {
        let node = self.node().await?;
        let g = node.core().groups().map_err(plain)?;
        Ok(g.into_iter().map(GroupView::from).collect())
    }

    pub async fn group(&self, uid_hex: String) -> Res<GroupView> {
        let node = self.node().await?;
        let g = node.core().group(&root_of(&uid_hex)?).map_err(plain)?;
        g.map(GroupView::from).ok_or_else(|| fail("This group is gone."))
    }

    /// Starts a group with approved contacts (50 people at most, you included).
    pub async fn create_group(&self, title: String, members: Vec<String>) -> Res<GroupView> {
        let node = self.node().await?;
        let roots = members.iter().map(|m| root_of(m)).collect::<Res<Vec<_>>>()?;
        let g = node.core().create_group(&title, &roots, now()).map_err(group_error)?;
        node.kick();
        Ok(g.into())
    }

    /// Renames a group and/or sets who is in it (a new key goes to the new list).
    pub async fn update_group(
        &self,
        uid_hex: String,
        title: Option<String>,
        members: Option<Vec<String>>,
    ) -> Res<GroupView> {
        let node = self.node().await?;
        let roots = members.map(|m| m.iter().map(|r| root_of(r)).collect::<Res<Vec<_>>>()).transpose()?;
        let g = node
            .core()
            .update_group(&root_of(&uid_hex)?, title.as_deref(), roots.as_deref(), now())
            .map_err(group_error)?;
        node.kick();
        Ok(g.into())
    }

    /// Leaves a group. The others stop sending to you; the history stays. The last admin of a
    /// group makes someone else admin first.
    pub async fn leave_group(&self, uid_hex: String) -> Res<()> {
        let node = self.node().await?;
        node.core().leave_group(&root_of(&uid_hex)?, now()).map_err(group_error)?;
        node.kick();
        Ok(())
    }

    /// Becomes the admin of a group that has none (PROTOCOL §4.8.7).
    pub async fn claim_group_admin(&self, uid_hex: String) -> Res<GroupView> {
        let node = self.node().await?;
        let g = node.core().claim_group_admin(&root_of(&uid_hex)?, now()).map_err(group_error)?;
        node.kick();
        Ok(g.into())
    }

    /// The owner takes the admin right from an admin, or an admin who isn't the owner steps down
    /// when it is this account (§4.8.7). They stay members.
    pub async fn remove_group_admin(&self, uid_hex: String, root_hex: String) -> Res<GroupView> {
        let node = self.node().await?;
        let g = node
            .core()
            .remove_group_admin(&root_of(&uid_hex)?, &root_of(&root_hex)?, now())
            .map_err(group_error)?;
        node.kick();
        Ok(g.into())
    }

    /// The owner hands ownership to another member, who becomes an admin too (§4.8.7).
    pub async fn make_group_owner(&self, uid_hex: String, root_hex: String) -> Res<GroupView> {
        let node = self.node().await?;
        let g = node
            .core()
            .make_group_owner(&root_of(&uid_hex)?, &root_of(&root_hex)?, now())
            .map_err(group_error)?;
        node.kick();
        Ok(g.into())
    }

    /// Claims the group back within 6 months after the members replaced this account as its
    /// owner (§4.8.7.1).
    pub async fn claim_group_back(&self, uid_hex: String) -> Res<GroupView> {
        let node = self.node().await?;
        let g = node.core().claim_group_back(&root_of(&uid_hex)?, now()).map_err(group_error)?;
        node.kick();
        Ok(g.into())
    }

    /// Makes members admins too (§4.8.7).
    pub async fn make_group_admins(&self, uid_hex: String, members: Vec<String>) -> Res<GroupView> {
        let node = self.node().await?;
        let roots = members.iter().map(|m| root_of(m)).collect::<Res<Vec<_>>>()?;
        let g = node.core().make_group_admins(&root_of(&uid_hex)?, &roots, now()).map_err(group_error)?;
        node.kick();
        Ok(g.into())
    }

    /// Invites an approved contact; they join when they accept (§4.8.8).
    pub async fn invite_to_group(&self, uid_hex: String, root_hex: String) -> Res<()> {
        let node = self.node().await?;
        node.core().invite_to_group(&root_of(&uid_hex)?, &root_of(&root_hex)?, now()).map_err(group_error)?;
        node.kick();
        Ok(())
    }

    /// Invites into groups waiting for an answer, newest first.
    pub async fn group_invites(&self) -> Res<Vec<GroupInviteView>> {
        let node = self.node().await?;
        Ok(node.core().group_invites(now()).map_err(plain)?.into_iter().map(Into::into).collect())
    }

    /// Accepts or declines an invite into a group.
    pub async fn answer_group_invite(&self, group_hex: String, accept: bool) -> Res<()> {
        let node = self.node().await?;
        node.core().answer_group_invite(&root_of(&group_hex)?, accept, now()).map_err(group_error)?;
        node.kick();
        Ok(())
    }

    pub async fn block_contact(&self, root_hex: String) -> Res<()> {
        let node = self.node().await?;
        node.core().block(&root_of(&root_hex)?, now()).map_err(plain)?;
        node.kick();
        Ok(())
    }

    /// They stop being a contact and may ask again.
    pub async fn unblock_contact(&self, root_hex: String) -> Res<()> {
        let node = self.node().await?;
        node.core().unblock(&root_of(&root_hex)?, now()).map_err(plain)?;
        node.kick();
        Ok(())
    }

    /// Messages with these words, in every chat, newest first.
    pub async fn search(&self, query: String) -> Res<Vec<SearchHitView>> {
        let node = self.node().await?;
        let hits = node.core().search(&query, 50).map_err(plain)?;
        Ok(hits.into_iter().map(SearchHitView::from).collect())
    }

    /// Makes an 8-digit pairing code and waits for the other device in the background (up to 3
    /// minutes). The listener hears `paired` (with the new contact) or `pair_failed` (with why).
    pub async fn pair_show(self: Arc<Self>) -> Res<String> {
        self.stop_waiting();
        let node = self.node().await?;
        let p = node.pair_open().await.map_err(pair_error)?;
        let code = p.code.display();
        let me = Arc::downgrade(&self);
        let task = tokio::spawn(async move {
            let ev = match node.pair_wait(p).await {
                Ok(root) => UiEvent::simple("paired", &hex::encode(root)),
                Err(e) => UiEvent { error: pair_error(e).to_string(), ..UiEvent::simple("pair_failed", "") },
            };
            if let Some(m) = me.upgrade() {
                m.emit(ev);
            }
        });
        *self.waiting.lock().unwrap_or_else(|p| p.into_inner()) = Some(task);
        Ok(code)
    }

    /// Stops waiting on the code this phone showed.
    pub fn pair_cancel(&self) {
        self.stop_waiting();
    }

    /// Pairs with a code the other device shows. Returns the new contact.
    pub async fn pair_join(&self, code: String) -> Res<String> {
        let node = self.node().await?;
        let root = node.pair_join(code.trim()).await.map_err(pair_error)?;
        Ok(hex::encode(root))
    }

    /// Where this account stands with Jassica, the test contact: `add`, `pending`, `contact`,
    /// `blocked` or `own`.
    pub async fn loopback_state(&self) -> Res<String> {
        let s = self.node().await?.core().loopback_state().map_err(plain)?;
        Ok(serde_json::to_value(s).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default())
    }

    /// Asks Jassica to chat. Returns her contact.
    pub async fn add_loopback(&self) -> Res<String> {
        let root = self.node().await?.add_loopback().map_err(plain)?;
        Ok(hex::encode(root))
    }

    // ------------------------------------------------------------------------------------------
    // Own devices and linking (PROTOCOL §4.7, §8)

    pub async fn own_devices(&self) -> Res<Vec<DeviceView>> {
        let node = self.node().await?;
        let names = Settings::load(&self.data).device_names;
        let list = node.core().own_devices(now()).map_err(plain)?;
        Ok(list
            .into_iter()
            .map(|d| DeviceView {
                name: names.get(&d.device_hex).cloned().unwrap_or_default(),
                id: d.device_hex,
                this_device: d.this,
                since_ms: d.issued_ms,
            })
            .collect())
    }

    /// Joins the code (or scanned QR link) a new device shows, and returns who asks. Nothing is
    /// given away until `link_approve`.
    pub async fn link_join(&self, code: String) -> Res<LinkAsk> {
        let node = self.node().await?;
        let offer = node.link_join(code.trim()).await.map_err(pair_error)?;
        let ask = LinkAsk {
            device_name: if offer.device_name.trim().is_empty() {
                "A new device".into()
            } else {
                offer.device_name.clone()
            },
            check: Check::of(offer.check),
        };
        if let Some(old) = self.link_offer.lock().await.replace(offer) {
            node.link_decline(old).await;
        }
        Ok(ask)
    }

    /// The person saw the same 4 pictures on both devices: give the new device the account.
    pub async fn link_approve(&self) -> Res<()> {
        let node = self.node().await?;
        let offer = self
            .link_offer
            .lock()
            .await
            .take()
            .ok_or_else(|| fail("The new device stopped waiting. Start again."))?;
        let name = offer.device_name.clone();
        let before: Vec<String> =
            node.core().own_devices(now()).map_err(plain)?.into_iter().map(|d| d.device_hex).collect();
        node.link_approve(offer).await.map_err(pair_error)?;
        if let Ok(after) = node.core().own_devices(now())
            && let Some(new) = after.into_iter().find(|d| !before.contains(&d.device_hex))
        {
            let mut s = Settings::load(&self.data);
            s.device_names.insert(new.device_hex, name);
            s.save(&self.data)?;
        }
        Ok(())
    }

    pub async fn link_decline(&self) -> Res<()> {
        let node = self.node().await?;
        if let Some(o) = self.link_offer.lock().await.take() {
            node.link_decline(o).await;
        }
        Ok(())
    }

    /// On a phone with no account: shows a code (8 digits, or with `qr` the text of a QR code)
    /// for a device that has one, and waits in the background (up to 3 minutes). `key` will lock
    /// the account here. The listener hears the check, then linked or failed.
    pub async fn link_new_show(
        self: Arc<Self>,
        key: Vec<u8>,
        qr: bool,
        listener: Arc<dyn LinkListener>,
    ) -> Res<String> {
        self.stop_waiting();
        if self.db().exists() {
            return Err(fail("There is already an account on this phone."));
        }
        if self.relay_list_urls.is_empty() {
            return Err(fail(
                "This build doesn't know where to find relays, so it can't link. Restore with your 24 words instead.",
            ));
        }
        let link =
            veasna_core::net::NewDeviceLink::open(&self.relay_list_urls, qr).await.map_err(pair_error)?;
        let code = link.code.display().to_string();
        let me = self.clone();
        let task = tokio::spawn(async move {
            let l = listener.clone();
            let r = link.finish(&me.device_name, &me.app_name, move |sas| l.on_check(Check::of(sas))).await;
            match r {
                Ok(linked) => match me.finish_link(key, linked).await {
                    Ok(()) => listener.on_linked(),
                    Err(e) => listener.on_failed(e.to_string()),
                },
                Err(e) => listener.on_failed(pair_error(e).to_string()),
            }
        });
        *self.waiting.lock().unwrap_or_else(|p| p.into_inner()) = Some(task);
        Ok(code)
    }

    pub fn link_new_cancel(&self) {
        self.stop_waiting();
    }

    // ------------------------------------------------------------------------------------------
    // Messages

    pub async fn messages(&self, root_hex: String, limit: u32) -> Res<Vec<MessageView>> {
        let node = self.node().await?;
        let m = node.core().messages(&root_of(&root_hex)?, limit.clamp(1, 2000) as usize).map_err(plain)?;
        Ok(m.into_iter().map(MessageView::from).collect())
    }

    pub async fn send_text(&self, root_hex: String, text: String, reply_to: Option<i64>) -> Res<MessageView> {
        let node = self.node().await?;
        let m = node.core().send_text(&root_of(&root_hex)?, &text, reply_to, now()).map_err(plain)?;
        node.kick();
        Ok(m.into())
    }

    pub async fn edit_text(&self, root_hex: String, env_id: String, text: String) -> Res<()> {
        if text.trim().is_empty() {
            return Err(fail("Write something first."));
        }
        let node = self.node().await?;
        node.core().edit_text(&root_of(&root_hex)?, &env_id, &text, now()).map_err(plain)?;
        node.kick();
        Ok(())
    }

    pub async fn delete_message(&self, root_hex: String, env_id: String) -> Res<()> {
        let node = self.node().await?;
        node.core().delete_message(&root_of(&root_hex)?, &env_id, now()).map_err(plain)?;
        node.kick();
        Ok(())
    }

    pub async fn react(&self, root_hex: String, env_id: String, emoji: String) -> Res<()> {
        let node = self.node().await?;
        node.core().react(&root_of(&root_hex)?, &env_id, &emoji, now()).map_err(plain)?;
        node.kick();
        Ok(())
    }

    /// Sends a file the person picked. `mime_type` from the system, or empty to guess.
    pub async fn send_file(
        &self,
        root_hex: String,
        bytes: Vec<u8>,
        file_name: String,
        mime_type: String,
    ) -> Res<MessageView> {
        let bytes = Zeroizing::new(bytes);
        let mime = if mime_type.is_empty() { mime_of(&file_name).to_string() } else { mime_type };
        let node = self.node().await?;
        let m =
            node.core().send_file(&root_of(&root_hex)?, &bytes, &file_name, &mime, now()).map_err(plain)?;
        node.kick();
        Ok(m.into())
    }

    /// Sends a voice message. `levels`: loudness measured while recording (any scale, e.g. every
    /// 50 ms); the engine turns them into the waveform. Shorter than 1 s is refused.
    pub async fn send_voice(
        &self,
        root_hex: String,
        bytes: Vec<u8>,
        mime_type: String,
        duration_ms: u64,
        levels: Vec<f32>,
    ) -> Res<MessageView> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() as u64 > MAX_VOICE {
            return Err(fail("That recording is too long to send."));
        }
        if duration_ms < 1_000 {
            return Err(fail("Hold the button a little longer: a voice message needs at least 1 second."));
        }
        let wave = veasna_core::resample_waveform(&levels);
        let node = self.node().await?;
        let m = node
            .core()
            .send_voice(&root_of(&root_hex)?, &bytes, &mime_type, duration_ms, &wave, now())
            .map_err(plain)?;
        node.kick();
        Ok(m.into())
    }

    /// Sends a sticker to a contact or group (PROTOCOL §5.6): its emoji is the message's text.
    pub async fn send_sticker(
        &self,
        root_hex: String,
        sticker: StickerView,
        reply_to: Option<i64>,
    ) -> Res<MessageView> {
        let node = self.node().await?;
        let m =
            node.core().send_sticker(&root_of(&root_hex)?, sticker.into(), reply_to, now()).map_err(plain)?;
        node.kick();
        Ok(m.into())
    }

    /// The sticker's file on this device (`<data>/stickers/<sha256>.webp`), fetched once from the
    /// pack's place and kept only when it is exactly the file the reference names. Built-in
    /// stickers come from the app itself.
    pub async fn sticker_file(&self, sticker: StickerView) -> Res<String> {
        let s: veasna_core::stickers::Sticker = sticker.into();
        if s.check().is_none() {
            return Err(fail("Not a sticker."));
        }
        let dir = self.data.join("stickers");
        let path = dir.join(format!("{}.webp", s.sha256));
        if let Ok(data) = std::fs::read(&path)
            && s.file_matches(&data)
        {
            return Ok(path.to_string_lossy().into_owned());
        }
        let data = veasna_core::stickers::fetch_file(&s).await.map_err(fail)?;
        std::fs::create_dir_all(&dir).map_err(|e| fail(e.to_string()))?;
        let tmp = dir.join(format!(".{}-{}", s.sha256, std::process::id()));
        std::fs::write(&tmp, &data).map_err(|e| fail(e.to_string()))?;
        std::fs::rename(&tmp, &path).map_err(|e| fail(e.to_string()))?;
        Ok(path.to_string_lossy().into_owned())
    }

    /// A pack on a Main Server (`src` = `server:<host>`), as its public JSON text (PROTOCOL §5.6.2),
    /// for the apps' pack sheet and added packs.
    pub async fn sticker_pack(&self, src: String, pack: String) -> Res<String> {
        veasna_core::stickers::fetch_pack(&src, &pack).await.map_err(fail)
    }

    /// A pack as JSON text: from its Main Server, or for a `p2p:` pack from one of `relays` (the
    /// relays its stickers name), its signature checked (PROTOCOL §5.6.3). A P2P pack's JSON also
    /// has `relays`, `p2p: true` and `copied`: sticker ids a relay saw first from someone else.
    pub async fn sticker_pack_via(&self, src: String, pack: String, relays: Vec<String>) -> Res<String> {
        veasna_core::stickers::fetch_pack_via(&src, &pack, &relays).await.map_err(fail)
    }

    /// The first web link in a message text, for its preview card; `None` without one.
    pub fn first_web_link(&self, text: String) -> Option<String> {
        veasna_core::link_preview::first_web_link(&text)
    }

    /// A link's preview card. Call it only after the person pressed **Preview**: nothing is
    /// fetched by itself, so a contact can't learn that a link was opened. Public web addresses
    /// only; YouTube links come from YouTube's oEmbed answer. Nothing is sent to anyone else.
    pub async fn link_preview(&self, url: String) -> Res<LinkPreviewView> {
        let card = veasna_core::link_preview::fetch(&url).await.map_err(fail)?;
        Ok(LinkPreviewView {
            url: card.url,
            site: card.site,
            title: card.title,
            description: card.description,
            picture: card.picture_jpeg,
            video: card.video,
        })
    }

    /// Makes a sticker file from a picture (PNG, JPEG, GIF or WebP): a static WebP, long side
    /// 512, at most 256 KiB (PROTOCOL §5.6.3).
    pub async fn make_sticker(&self, picture: Vec<u8>) -> Res<MadeStickerView> {
        let m = tokio::task::spawn_blocking(move || veasna_core::sticker_maker::make_sticker(&picture))
            .await
            .map_err(|e| fail(e.to_string()))?
            .map_err(fail)?;
        Ok(MadeStickerView { webp: m.webp, w: m.w, h: m.h })
    }

    /// Publishes (or updates) one of your own sticker packs: signed by this device and kept by
    /// up to two of your relays that keep stickers (PROTOCOL §5.6.3). Returns the pack's JSON,
    /// as `sticker_pack_via` gives it.
    pub async fn publish_sticker_pack(
        &self,
        pack: String,
        title: String,
        icon: String,
        stickers: Vec<NewStickerView>,
    ) -> Res<String> {
        let node = self.node().await?;
        let list = stickers
            .into_iter()
            .map(|s| veasna_core::stickers::NewSticker {
                id: s.id,
                webp: s.webp,
                emoji: s.emoji,
                keywords: s.keywords,
            })
            .collect();
        let v = node.publish_sticker_pack(&pack, &title, &icon, list).await.map_err(rep_error)?;
        Ok(v.to_string())
    }

    /// Your own sticker packs published from this device, as JSON text each.
    pub async fn my_sticker_packs(&self) -> Res<Vec<String>> {
        let node = self.node().await?;
        let packs = node.core().own_sticker_packs().map_err(plain)?;
        Ok(packs.iter().filter_map(|p| p.json()).map(|v| v.to_string()).collect())
    }

    /// Hands your packs to your relays again so they keep them (call now and then, e.g. when
    /// the sticker panel opens). Returns how many packs a relay took.
    pub async fn renew_sticker_packs(&self) -> Res<u32> {
        let node = self.node().await?;
        Ok(node.renew_sticker_packs().await as u32)
    }

    /// Takes one of your packs down from your relays and forgets it on this device.
    pub async fn remove_sticker_pack(&self, pack: String) -> Res<()> {
        let node = self.node().await?;
        node.remove_sticker_pack(&pack).await.map_err(rep_error)
    }

    /// Call when a contact's voice message starts playing: the first time, the contact's app
    /// shows it was played and our other devices stop showing it as new (PROTOCOL §5.1).
    pub async fn mark_played(&self, root_hex: String, message_id: i64) -> Res<()> {
        let node = self.node().await?;
        if node.core().mark_played(&root_of(&root_hex)?, message_id, now()).map_err(plain)? {
            node.kick();
        }
        Ok(())
    }

    /// Sends a file of any size that the app reads a piece at a time (`size` bytes in all): it is
    /// sealed and stored one 32 MiB part at a time, so the phone never holds the whole file (§5.3).
    pub async fn send_file_stream(
        &self,
        root_hex: String,
        source: Arc<dyn ByteSource>,
        size: u64,
        file_name: String,
        mime_type: String,
    ) -> Res<MessageView> {
        let root = root_of(&root_hex)?;
        let mime = if mime_type.is_empty() { mime_of(&file_name).to_string() } else { mime_type };
        let node = self.node().await?;
        if !node.core().is_approved(&root).unwrap_or(false) {
            return Err(fail("You can send files once they have accepted you."));
        }
        let n2 = node.clone();
        let sealed = tokio::task::spawn_blocking(move || {
            veasna_core::files::seal_file(
                &mut SourceReader(source),
                size,
                |sha, data| n2.core().store_own_blob(sha, data, now()),
                |_, _| {},
            )
        })
        .await
        .map_err(|_| fail("That file can't be read."))?
        .map_err(|e| match e {
            veasna_core::Error::Invalid(w) if w.contains("read") => {
                fail("That file can't be read to the end.")
            }
            e => plain(e),
        })?;
        let m = node.core().send_sealed_file(&root, sealed, &file_name, &mime, now()).map_err(plain)?;
        node.kick();
        Ok(m.into())
    }

    /// Writes a message's file into `sink` a piece at a time (to save or share a big file without
    /// holding it in memory). Returns its size.
    pub async fn save_file_stream(&self, message_id: i64, sink: Arc<dyn ByteSink>) -> Res<u64> {
        let node = self.node().await?;
        let plan = node.core().file_plan(message_id).map_err(plain)?;
        tokio::task::spawn_blocking(move || {
            veasna_core::files::open_file(&plan, |sha| node.core().blob(sha), &mut SinkWriter(sink))
        })
        .await
        .map_err(|_| fail("That file can't be saved."))?
        .map_err(|e| match e {
            veasna_core::Error::Invalid(w) if w.contains("arrived") => fail("That file hasn't arrived yet."),
            veasna_core::Error::Invalid(w) if w.contains("written") => {
                fail("That file can't be saved there.")
            }
            e => plain(e),
        })
    }

    /// A file of a message, once it is on this phone (to save, share or show). Big files: use
    /// [`Messenger::save_file_stream`].
    pub async fn file_bytes(&self, message_id: i64) -> Res<Vec<u8>> {
        let node = self.node().await?;
        let b = node.core().file_bytes(message_id).map_err(|_| fail("That file hasn't arrived yet."))?;
        Ok(b.to_vec())
    }

    /// Marks a chat read while it is on screen: the contact's app shows ✓✓ (PROTOCOL §4.5).
    pub async fn mark_read(&self, root_hex: String) -> Res<()> {
        let node = self.node().await?;
        if node.core().mark_read(&root_of(&root_hex)?, now()).map_err(plain)? {
            node.kick();
        }
        Ok(())
    }

    /// Sends a message on to other contacts: its text, or its file once it is on this phone.
    pub async fn forward(&self, message_id: i64, to: Vec<String>) -> Res<u32> {
        if to.is_empty() {
            return Err(fail("Pick at least one contact."));
        }
        let node = self.node().await?;
        let mut c = node.core();
        let m = c.message(message_id).map_err(plain)?.ok_or_else(|| fail("That message is gone."))?;
        if m.deleted {
            return Err(fail("That message was deleted."));
        }
        if m.file.as_ref().is_some_and(|f| !f.available) {
            return Err(fail("The file hasn't arrived yet, so it can't be sent on."));
        }
        let mut sent = 0;
        for r in &to {
            let root = root_of(r)?;
            if m.file.is_some() {
                // The same blobs and key: no copy of the file in memory (§5).
                c.forward_file(message_id, &root, now()).map_err(plain)?;
            } else {
                c.send_text(&root, &m.text, None, now()).map_err(plain)?;
            }
            sent += 1;
        }
        drop(c);
        node.kick();
        Ok(sent)
    }

    /// The number of unread messages in chats that aren't muted (for the app icon).
    pub async fn unread(&self) -> u32 {
        let Ok(node) = self.node().await else { return 0 };
        let c = node.core();
        let t = now();
        c.contacts()
            .unwrap_or_default()
            .iter()
            .filter(|c| c.state == ContactState::Approved && c.muted_until_ms <= t)
            .map(|c| c.unread)
            .sum::<u32>()
            + c.groups()
                .unwrap_or_default()
                .iter()
                .filter(|g| !g.left && g.muted_until_ms <= t)
                .map(|g| g.unread)
                .sum::<u32>()
    }

    /// Mutes a chat (a contact's root or a group's id, hex) until `until_ms`, or unmutes it
    /// (`None`). Your other devices follow (PROTOCOL §7.1.2).
    pub async fn set_mute(&self, chat_hex: String, until_ms: Option<i64>) -> Res<()> {
        let node = self.node().await?;
        let chat = root_of(&chat_hex)?;
        node.core().set_mute(&chat, until_ms, now()).map_err(plain)?;
        node.kick();
        Ok(())
    }

    /// What a notification for this message says. `with_text`: the person allowed message text.
    /// `None` when there is nothing to tell (our own message, a deleted one, not a contact, a
    /// muted chat).
    pub async fn alert_for(&self, contact_hex: String, message_id: i64, with_text: bool) -> Option<Alert> {
        let node = self.node().await.ok()?;
        let c = node.core();
        let m = c.message(message_id).ok().flatten().filter(|m| !m.outgoing && !m.deleted)?;
        // A muted chat stays quiet (§7.1.2).
        if c.is_muted(&root_of(&contact_hex).ok()?, now()).unwrap_or(false) {
            return None;
        }
        // In a group: "Dara in Trip".
        if let Some(g) = c.groups().ok()?.into_iter().find(|g| g.uid_hex == contact_hex && !g.left) {
            let who = g
                .members
                .iter()
                .find(|p| p.root_hex == m.sender_hex)
                .map(|p| p.name.clone())
                .filter(|n| !n.is_empty())
                .or_else(|| Some(m.sender_name.clone()).filter(|n| !n.is_empty()))
                .unwrap_or_else(|| "Someone".into());
            let (title, body) = alert_text(&format!("{who} in {}", g.title), &m, with_text);
            return Some(Alert { title, body });
        }
        let contact = c
            .contacts()
            .ok()?
            .into_iter()
            .find(|k| k.root_hex == contact_hex && k.state == ContactState::Approved)?;
        let (title, body) = alert_text(&contact.name, &m, with_text);
        Some(Alert { title, body })
    }

    // ------------------------------------------------------------------------------------------
    // Online, away and last seen (PROTOCOL §9.8)

    /// How these contacts are, for the people on screen: asked from their relays at most once a
    /// minute each. `state` is `online`, `away`, `offline` or `recently` (unknown or hidden).
    pub async fn contact_statuses(&self, roots_hex: Vec<String>) -> Res<Vec<StatusView>> {
        use veasna_proto::mailbox::PersonState;
        let node = self.node().await?;
        let mut roots = Vec::with_capacity(roots_hex.len());
        for r in &roots_hex {
            roots.push(root_of(r)?);
        }
        Ok(node
            .contact_statuses(&roots)
            .await
            .into_iter()
            .map(|(root, s)| StatusView {
                root_hex: hex::encode(root),
                state: match s.state {
                    PersonState::Online => "online",
                    PersonState::Away => "away",
                    PersonState::Offline => "offline",
                    PersonState::Recently => "recently",
                }
                .into(),
                last_seen_ms: i64::try_from(s.last_seen_ms).unwrap_or(0),
            })
            .collect())
    }

    /// Who may see your online status: `everybody`, `contacts` (default) or `nobody`. With
    /// `nobody` you see nobody's either.
    pub async fn status_visibility(&self) -> Res<String> {
        use veasna_core::status::Visibility;
        let node = self.node().await?;
        let v = node.core().status_visibility().map_err(plain)?;
        Ok(match v {
            Visibility::Everybody => "everybody",
            Visibility::Contacts => "contacts",
            Visibility::Nobody => "nobody",
        }
        .into())
    }

    /// Sets who may see your online status; your relays learn it at once.
    pub async fn set_status_visibility(&self, who: String) -> Res<()> {
        let node = self.node().await?;
        node.core().set_status_visibility(veasna_core::status::Visibility::parse(&who)).map_err(plain)?;
        node.forget_statuses();
        node.restart_mailboxes();
        Ok(())
    }

    // ------------------------------------------------------------------------------------------
    // Profiles, badges and reputation (PROTOCOL §4.6, §2.6, §2.7)

    /// A contact's profile view, or your own with an empty `root_hex`.
    pub async fn person(&self, root_hex: String) -> Res<PersonView> {
        let node = self.node().await?;
        let c = node.core();
        let root = if root_hex.is_empty() { c.root() } else { root_of(&root_hex)? };
        Ok(c.person(&root, now()).map_err(plain)?.into())
    }

    /// Asks a relay for the person's latest reputation and badges, then returns the profile view.
    pub async fn refresh_person(&self, root_hex: String) -> Res<PersonView> {
        let node = self.node().await?;
        let root = if root_hex.is_empty() { node.core().root() } else { root_of(&root_hex)? };
        if let Err(e) = node.refresh_reputation(&root).await {
            tracing::debug!("reputation: {e}");
        }
        Ok(node.core().person(&root, now()).map_err(plain)?.into())
    }

    /// A person's picture (yours with an empty `root_hex`), if it is on this phone.
    pub async fn avatar(&self, root_hex: String) -> Res<Option<Picture>> {
        let node = self.node().await?;
        let c = node.core();
        let root = if root_hex.is_empty() { c.root() } else { root_of(&root_hex)? };
        let Some((mime, bytes)) = c.avatar(&root).map_err(plain)? else { return Ok(None) };
        if !["image/jpeg", "image/png", "image/webp"].contains(&mime.as_str()) {
            return Ok(None);
        }
        Ok(Some(Picture { mime_type: mime, bytes: bytes.to_vec() }))
    }

    /// Changes your name and picture. `jpeg`: a square JPEG the app made (no metadata), empty to
    /// keep the current picture; `remove` takes it away.
    pub async fn set_profile(&self, name: String, jpeg: Vec<u8>, remove: bool) -> Res<PersonView> {
        let name = check_name(&name)?;
        let change = if remove {
            veasna_core::AvatarChange::Remove
        } else if jpeg.is_empty() {
            veasna_core::AvatarChange::Keep
        } else {
            veasna_core::AvatarChange::Set { bytes: jpeg, mime_type: "image/jpeg".into() }
        };
        let node = self.node().await?;
        let p = {
            let mut c = node.core();
            c.set_profile(&name, change, now()).map_err(plain)?;
            c.person(&c.root(), now()).map_err(plain)?
        };
        node.kick();
        self.emit(UiEvent::simple("profile", &p.root_hex));
        Ok(p.into())
    }

    /// Whether Endorse can be offered for a contact: `not_contact`, `too_soon` (with the day it
    /// can), `done`, `need_trusted` or `yes`.
    pub async fn endorse_state(&self, root_hex: String) -> Res<EndorseView> {
        let node = self.node().await?;
        let s = node.core().endorse_state(&root_of(&root_hex)?, now()).map_err(plain)?;
        Ok(s.into())
    }

    pub async fn endorse(&self, root_hex: String, reason: String) -> Res<()> {
        let node = self.node().await?;
        node.endorse(&root_of(&root_hex)?, &reason).await.map_err(rep_error)
    }

    pub async fn rep_standing(&self) -> Res<StandingView> {
        let node = self.node().await?;
        Ok(node.rep_standing().await.map_err(rep_error)?.into())
    }

    pub async fn endorsements(&self) -> Res<Vec<EndorsementView>> {
        let node = self.node().await?;
        let c = node.core();
        let names: std::collections::HashMap<String, String> =
            c.contacts().map_err(plain)?.into_iter().map(|k| (k.root_hex, k.name)).collect();
        Ok(c.endorsements_received()
            .map_err(plain)?
            .into_iter()
            .map(|e| EndorsementView {
                name: names.get(&e.endorser_hex).cloned().unwrap_or_default(),
                root_hex: e.endorser_hex,
                reason: e.reason,
                issued_ms: e.issued_ms,
            })
            .collect())
    }

    /// Why a `@@name` can't be asked for at `level`, or "" when it can.
    pub fn name_problem(&self, name: String, level: u8) -> String {
        veasna_proto::rep::name_problem(&name, level).unwrap_or_default().to_string()
    }

    pub async fn pick_name(&self, name: String) -> Res<String> {
        let node = self.node().await?;
        node.pick_name(&name).await.map_err(rep_error)
    }

    /// A person's `@@name` certificate (yours with an empty `root_hex`), if this device holds it.
    pub async fn name_cert(&self, root_hex: String) -> Res<Option<NameCertView>> {
        let node = self.node().await?;
        let c = node.core();
        let root = if root_hex.is_empty() { c.root() } else { root_of(&root_hex)? };
        Ok(c.name_view(&root).map_err(plain)?.map(NameCertView::from))
    }

    /// Searches the member directory: an exact `@@name`, or (Trusted and above) a name prefix or
    /// display name of at least 3 characters. At most 20 people.
    pub async fn dir_search(&self, q: String) -> Res<Vec<DirEntryView>> {
        let node = self.node().await?;
        let found = node.dir_search(&q).await.map_err(rep_error)?;
        let c = node.core();
        Ok(found
            .into_iter()
            .map(|e| {
                let in_contacts = root_of(&e.root).ok().is_some_and(|r| c.is_approved(&r).unwrap_or(false));
                DirEntryView {
                    root_hex: e.root,
                    name: e.name.trim_start_matches("@@").to_string(),
                    level: e.level,
                    display: e.display,
                    thumb_sha: e.thumb,
                    in_contacts,
                }
            })
            .collect())
    }

    /// A directory thumbnail (WebP) by the hash in a search result.
    pub async fn dir_thumb(&self, thumb_sha: String) -> Res<Option<Picture>> {
        if thumb_sha.is_empty() {
            return Ok(None);
        }
        let node = self.node().await?;
        Ok(node
            .dir_thumb(&thumb_sha)
            .await
            .ok()
            .map(|b| Picture { mime_type: "image/webp".into(), bytes: b }))
    }

    pub async fn dir_settings(&self) -> Res<DirSettingsView> {
        let node = self.node().await?;
        let s = node.core().dir_settings().map_err(plain)?;
        Ok(DirSettingsView { by_display: s.by_display, photo: s.photo })
    }

    /// How you appear in the member directory. `webp`: a 128×128 WebP of at most 16 KiB the app
    /// made, empty to keep the current one; `remove_photo` takes it out.
    pub async fn set_dir_profile(
        &self,
        by_display: bool,
        webp: Vec<u8>,
        remove_photo: bool,
    ) -> Res<DirSettingsView> {
        let node = self.node().await?;
        let photo = if remove_photo {
            Some(Vec::new())
        } else if webp.is_empty() {
            None
        } else {
            Some(webp)
        };
        let s = node.core().set_dir_profile(by_display, photo, now()).map_err(plain)?;
        let n = node.clone();
        tokio::spawn(async move {
            if let Err(e) = n.rep_upkeep(false).await {
                tracing::debug!("directory profile: {e}");
            }
        });
        Ok(DirSettingsView { by_display: s.by_display, photo: s.photo })
    }

    /// The task-lease rank of this device (§2.7.5): 3 for a phone on Wi-Fi and charging, 4 for
    /// any other phone, 2 for a desktop, 1 for an always-on desktop.
    pub async fn set_lease_rank(&self, rank: u8) -> Res<()> {
        self.node().await?.set_lease_rank(rank);
        Ok(())
    }

    /// The app went to the background (true) or came back (false). In the background the engine
    /// sends no timed LAN and Quick Drop beacons and checks in every 2 minutes instead of 30 s, to
    /// save the battery; messages pushed to it still arrive. Phones call it from their lifecycle.
    pub async fn set_app_background(&self, background: bool) {
        self.background.store(background, std::sync::atomic::Ordering::Relaxed);
        if let Some(node) = self.node.lock().await.as_ref() {
            node.set_background(background);
        }
    }

    // ------------------------------------------------------------------------------------------
    // Settings

    pub fn get_settings(&self) -> SettingsView {
        Settings::load(&self.data).into()
    }

    /// Saves the network settings and restarts the device with them.
    pub async fn set_network(
        self: Arc<Self>,
        relays: Vec<String>,
        mailboxes: Vec<String>,
        lan: bool,
    ) -> Res<()> {
        let mut s = Settings::load(&self.data);
        s.relays = relays;
        s.mailboxes = mailboxes;
        s.lan = lan;
        s.check()?;
        s.save(&self.data)?;
        self.restart().await
    }

    pub fn set_notify(&self, notify: bool, notify_text: bool) -> Res<()> {
        let mut s = Settings::load(&self.data);
        s.notify = notify;
        s.notify_text = notify_text;
        s.save(&self.data)
    }
}

/// What a notification says. `text`: the person allowed message text in notifications.
fn alert_text(name: &str, m: &veasna_core::Message, text: bool) -> (String, String) {
    let body = match (&m.file, text) {
        (Some(_), _) if m.voice.is_some() => "Voice message".to_string(),
        (Some(f), true) => format!("Sent a file: {}", f.file_name),
        (Some(_), false) => "Sent a file".to_string(),
        (None, true) => m.text.chars().take(200).collect(),
        (None, false) => "New message".to_string(),
    };
    (name.to_string(), body)
}

/// A small, fixed list: the receiver only uses it to pick an icon or a preview.
fn mime_of(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" => "image/heic",
        "pdf" => "application/pdf",
        "txt" | "md" => "text/plain",
        "zip" => "application/zip",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "ogg" | "opus" => "audio/ogg",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_words_and_mime_types() {
        assert!(plain(veasna_core::Error::NotAContact).to_string().contains("accept"));
        assert_eq!(mime_of("Photo.JPG"), "image/jpeg");
        assert_eq!(mime_of("x.exe"), "application/octet-stream");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_send_to_self_link_and_reopen() {
        let dir = tempfile::tempdir().expect("dir");
        let m = Messenger::new(
            dir.path().to_string_lossy().into(),
            "test/0".into(),
            "Test phone".into(),
            String::new(),
        );
        assert!(!m.status().await.account);
        let words = m.clone().create_account(vec![5; 32], "Dara".into()).await.expect("create");
        assert_eq!(words.len(), 24);
        let s = m.status().await;
        assert!(s.open && s.account && !s.backed_up);
        assert_eq!(s.name, "Dara");
        assert!(m.my_link().await.expect("link").starts_with("veasna://"));
        assert!(m.contacts().await.expect("contacts").is_empty());
        assert_eq!(m.loopback_state().await.expect("state"), "add");
        m.confirm_backup().await.expect("backup");
        m.shutdown().await;

        // Open again with the key; a wrong key is refused in plain words.
        let m2 = Messenger::new(
            dir.path().to_string_lossy().into(),
            "test/0".into(),
            "Test phone".into(),
            String::new(),
        );
        let bad = m2.clone().open_account(vec![6; 32]).await;
        assert!(bad.expect_err("wrong key").to_string().contains("24 words"));
        m2.clone().open_account(vec![5; 32]).await.expect("open");
        assert!(m2.status().await.backed_up);
        m2.shutdown().await;
    }
}
