//! `veasna-cli`: a command-line Veasna Messenger Lite client, for tests and scripting.
//!
//! The database key is kept in `<data>/db.key` (or given as `VEASNA_DB_KEY`, 64 hex). Real apps
//! keep it in the OS keychain instead (ARCHITECTURE.md §4).

use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use veasna_core::net::{NetConfig, Node};
use veasna_core::quickdrop::QdEvent;
use veasna_core::{Contact, Core, Event, Store};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "veasna-cli", version, about = "Veasna Messenger Lite on the command line")]
struct Cli {
    /// Folder for this account's database and key.
    #[arg(long, default_value = "veasna-data", global = true)]
    data: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new account.
    Init {
        #[arg(long)]
        name: String,
    },
    /// Restore an account from its 24 words (read from standard input).
    Restore {
        #[arg(long)]
        name: String,
    },
    /// Show the 24 words. Anyone who sees them can be you.
    Phrase,
    /// Make this a new device of an existing account: shows a code to type (or a QR link with
    /// `--qr`) on a device that has the account, which approves it (`link-device` there).
    Link {
        /// Show a `veasna://link/…` QR link instead of 8 digits.
        #[arg(long)]
        qr: bool,
        /// What the other device calls this one.
        #[arg(long, default_value = "Veasna Lite (command line)")]
        device_name: String,
        /// Where to fetch the signed relay list (repeat for more). None: the built-in list.
        #[arg(long = "relay-list")]
        relay_list_urls: Vec<String>,
    },
    /// Go online and chat. Type `help` once it runs.
    Run {
        /// A relay to use besides those in the signed relay list (repeat for more).
        #[arg(long = "relay")]
        relays: Vec<String>,
        /// Use only the relays given here (and a list this device already has): not the built-in
        /// list, and never the public iroh relays. With none: LAN and direct addresses only.
        #[arg(long)]
        own_relays_only: bool,
        /// UDP port for QUIC (0 = any).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Don't send or listen for LAN beacons.
        #[arg(long)]
        no_beacon: bool,
        /// Keep offline mail on this relay: `URL#ENDPOINT_ID` (the relay's endpoint id, from
        /// `GET /imcloud/v1/caps` or `/veasna/v1/caps`). Repeat for a second one.
        #[arg(long = "mailbox")]
        mailboxes: Vec<String>,
        /// Also fetch the signed relay list from this `relays.json` URL (repeat for more). The app
        /// starts with the built-in list and asks the relays in it for a newer one.
        #[arg(long = "relay-list")]
        relay_list_urls: Vec<String>,
        /// Take Quick Drops (files and folders from own devices and contacts on the LAN) into
        /// this folder. Without it Quick Drop is off.
        #[arg(long = "drop-dir")]
        drop_dir: Option<PathBuf>,
    },
    /// Nearby chat with people on this network (no account needed). Type `help` once it runs.
    NearbyChat {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        emoji: String,
    },
}

/// The person whose session key starts with `prefix` (or whose name is `prefix`).
fn nearby_who(nb: &veasna_core::nearby::Nearby, prefix: &str) -> Option<String> {
    nb.state()
        .people
        .into_iter()
        .find(|p| p.key_hex.starts_with(prefix) || p.name.eq_ignore_ascii_case(prefix))
        .map(|p| p.key_hex)
}

async fn nearby_chat(name: &str, emoji: &str) -> Result<(), String> {
    use veasna_core::nearby::Nearby;
    let nb = Nearby::start(name, emoji).await.map_err(|e| e.to_string())?;
    println!("Visible on Nearby as {emoji} {name} (key {}, port {}).", &nb.key_hex()[..8], nb.port());
    let mut ev = nb.subscribe();
    let watcher = nb.clone();
    tokio::spawn(async move {
        let mut last = String::new();
        while ev.recv().await.is_ok() {
            let s = watcher.state();
            let line = s
                .people
                .iter()
                .map(|p| {
                    let wave = if p.wave_text.is_empty() {
                        String::new()
                    } else {
                        format!(" waved \"{}\"", p.wave_text)
                    };
                    format!("{} {} {} [{}]{}", &p.key_hex[..8], p.emoji, p.name, p.status.as_str(), wave)
                })
                .collect::<Vec<_>>()
                .join(" | ");
            if line != last {
                println!("people: {line}");
                last = line;
            }
            for p in &s.people {
                if p.unread > 0 {
                    for m in watcher.messages(&p.key_hex).iter().rev().take(p.unread as usize).rev() {
                        println!("{} {}: {}", p.emoji, p.name, m.text);
                    }
                }
            }
        }
    });
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let mut parts = line.trim().splitn(3, ' ');
        let (cmd, who, text) =
            (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let key = nearby_who(&nb, who);
        let r = match (cmd, key) {
            ("help", _) => {
                println!(
                    "people · send WHO TEXT · accept WHO · ignore WHO · block WHO · contact WHO CARD · scan · quit"
                );
                Ok(())
            }
            ("people", _) => {
                for p in nb.state().people {
                    println!(
                        "{} {} {} [{}] here={}",
                        &p.key_hex[..8],
                        p.emoji,
                        p.name,
                        p.status.as_str(),
                        p.here
                    );
                }
                Ok(())
            }
            ("scan", _) => {
                nb.scan().await;
                Ok(())
            }
            ("quit", _) => break,
            ("send", Some(k)) => nb.send(&k, text).await.map_err(|e| e.0),
            ("accept", Some(k)) => nb.accept(&k).await.map_err(|e| e.0),
            ("ignore", Some(k)) => {
                nb.ignore(&k);
                Ok(())
            }
            ("block", Some(k)) => {
                nb.block(&k);
                Ok(())
            }
            ("contact", Some(k)) => nb
                .add_contact(&k, text)
                .await
                .map(|c| {
                    if let Some(c) = c {
                        println!("both offered: their card {c}");
                    }
                })
                .map_err(|e| e.0),
            (_, None) if !who.is_empty() => Err(format!("nobody called {who} here")),
            _ => Err("type help".into()),
        };
        match r {
            Ok(()) => println!("ok"),
            Err(e) => println!("error: {e}"),
        }
    }
    nb.stop().await;
    println!("Left Nearby.");
    Ok(())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn db_key(data: &Path, create: bool) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut k = Zeroizing::new([0u8; 32]);
    if let Ok(h) = std::env::var("VEASNA_DB_KEY") {
        hex::decode_to_slice(h.trim(), k.as_mut()).map_err(|_| "VEASNA_DB_KEY must be 64 hex characters")?;
        return Ok(k);
    }
    let path = data.join("db.key");
    match std::fs::read(&path) {
        Ok(b) if b.len() == 32 => {
            k.copy_from_slice(&b);
            Ok(k)
        }
        Ok(_) => Err(format!("{} is damaged", path.display())),
        Err(_) if create => {
            use rand_core::{OsRng, RngCore};
            OsRng.fill_bytes(k.as_mut());
            std::fs::create_dir_all(data).map_err(|e| e.to_string())?;
            write_private(&path, k.as_ref()).map_err(|e| e.to_string())?;
            Ok(k)
        }
        Err(_) => Err(format!("no account in {}: run `veasna-cli init` first", data.display())),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(bytes)
}

fn store(data: &Path, create: bool) -> Result<Store, String> {
    let key = db_key(data, create)?;
    let path = data.join("account.db");
    Store::open(&path.to_string_lossy(), &key).map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.cmd {
        Cmd::NearbyChat { name, emoji } => nearby_chat(&name, &emoji).await?,
        Cmd::Init { name } => {
            let core = Core::create(store(&cli.data, true)?, &name, now()).map_err(|e| e.to_string())?;
            println!("Account created for {name}.");
            println!("Fingerprint: {}", core.fingerprint());
            println!("Back up your 24 words now: veasna-cli --data {} phrase", cli.data.display());
        }
        Cmd::Restore { name } => {
            let mut phrase = Zeroizing::new(String::new());
            std::io::stdin().read_line(&mut phrase).map_err(|e| e.to_string())?;
            let core =
                Core::restore(store(&cli.data, true)?, &phrase, &name, now()).map_err(|e| e.to_string())?;
            println!("Restored. Fingerprint: {}", core.fingerprint());
        }
        Cmd::Link { qr, device_name, relay_list_urls } => {
            if store(&cli.data, false).ok().and_then(|s| Core::load(s).ok()).is_some() {
                return Err("this folder already has an account".into());
            }
            let open = veasna_core::net::NewDeviceLink::open(&relay_list_urls, qr)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "On the device that has your account, run `link-device {}` (valid 3 minutes).",
                open.code.display().as_str()
            );
            let app = format!("veasna-cli {}", env!("CARGO_PKG_VERSION"));
            let linked = open
                .finish(&device_name, &app, |check| {
                    let (e, n) = veasna_proto::link::sas_text(check);
                    println!("Check that the other device shows: {e} ({n})");
                })
                .await
                .map_err(|e| e.to_string())?;
            let mut core = Core::from_link(store(&cli.data, true)?, &linked.grant, linked.dev, now())
                .map_err(|e| e.to_string())?;
            let _ = core.offer_relay_list(&linked.relay_list_json, now());
            println!("Linked as {}. Fingerprint: {}", core.name(), core.fingerprint());
            println!("Run `veasna-cli --data {} run` to get your contacts and chats.", cli.data.display());
        }
        Cmd::Phrase => {
            let core = Core::load(store(&cli.data, false)?).map_err(|e| e.to_string())?;
            println!("{}", core.phrase().as_str());
        }
        Cmd::Run { relays, own_relays_only, port, no_beacon, mailboxes, relay_list_urls, drop_dir } => {
            let core = Core::load(store(&cli.data, false)?).map_err(|e| e.to_string())?;
            let relays = relays
                .iter()
                .map(|r| r.parse().map_err(|e| format!("relay {r}: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            let cfg = NetConfig {
                relays,
                own_relays_only,
                bind: Some(([0, 0, 0, 0], port).into()),
                app: format!("veasna-cli {}", env!("CARGO_PKG_VERSION")),
                lease_rank: Some(1),
                beacon: !no_beacon,
                mailboxes: mailboxes
                    .iter()
                    .map(|m| {
                        let (url, id) =
                            m.split_once('#').ok_or(format!("mailbox {m}: use URL#ENDPOINT_ID"))?;
                        Ok(veasna_proto::mailbox::MailboxAddr {
                            relay_url: url.to_string(),
                            endpoint_id_hex: id.to_ascii_lowercase(),
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?,
                device_name: "Veasna Lite (command line)".into(),
                relay_list_urls,
                quick_drop: drop_dir,
            };
            let node = Node::start(core, cfg).await.map_err(|e| e.to_string())?;
            repl(node).await;
        }
    }
    Ok(())
}

const HELP: &str = "\
commands:
  link                    show your contact link
  standing                your score, endorsements left, whether you may pick a @@name
  endorse <n> [reason]    endorse contact n (after 3 days as contacts, from Trusted)
  name <name>             pick your @@name (from Trusted)
  link-device <code>      add a new device to your account (its code or QR link)
  approve-device          give it the account once both show the same 4 emoji
  decline-device          say no
  add <link> [note]       add someone and send a contact request
  contacts                list contacts and requests (numbered)
  accept <n>              accept request number n
  send <n> <text>         send a message
  reply <n> <#> <text>    answer message # (see chat)
  edit <n> <#> <text>     edit your message #
  react <n> <#> [emoji]   react to message # (no emoji takes it back)
  delete <n> <#>          delete your message # for everyone
  file <n> <path>         send a file (any size; over 32 MiB in parts)
  save <#> [folder]       save the file of message # (default: this folder)
  chat <n>                show the last messages with n
  peer <device> <ip:port> tell the app where a device is (when the beacon can't)
  pair                    make an 8-digit pairing code and wait for the other device
  pair-join <code>        pair with a code someone read out
  jassica                 add the loopback test contact, who answers every message
  relays                  show the signed relay list in use
  status                  online or not, home relay, mail relays, messages waiting
  read N                  mark chat N read (the contact's app shows ✓✓)
  profile NAME [PIC|-]    set your name and picture (.jpg/.png; - removes it)
  whois N                 contact N's name, picture, badges and level
  block N / unblock N     block contact N, or unblock (they may ask again)
  search WORDS            messages with these words, in every chat
  devices                 this account's devices
  rep [ROOT]              reputation level and badges (yours, or anyone's by root key), from a relay
  nearby                  devices on this LAN that take Quick Drops (numbered)
  drop <n> <path>...      Quick Drop files or folders to nearby device n
  drops                   Quick Drops sent and taken
  drop-at <ip:port>       where your other devices take drops, when beacons can't reach
  waiting                 messages not yet delivered, per device
  whoami                  your name, fingerprint, root key and device
  quit";

fn pick(node: &Node, which: &str) -> Option<Contact> {
    let list = node.core().contacts().ok()?;
    if let Ok(i) = which.parse::<usize>() {
        return list.into_iter().nth(i.checked_sub(1)?);
    }
    list.into_iter().find(|c| c.root_hex.starts_with(which))
}

fn root_of(c: &Contact) -> Option<[u8; 32]> {
    let mut r = [0u8; 32];
    hex::decode_to_slice(&c.root_hex, &mut r).ok()?;
    Some(r)
}

async fn repl(node: Arc<Node>) {
    if let Some(q) = node.quick_drop() {
        let mut qe = q.subscribe();
        tokio::spawn(async move {
            while let Ok(ev) = qe.recv().await {
                if let QdEvent::Finished(d) = ev {
                    println!(
                        "* Quick Drop {} {}: {}{}",
                        d.id,
                        d.state,
                        d.names.join(", "),
                        if d.reason.is_empty() { String::new() } else { format!(" ({})", d.reason) }
                    )
                }
            }
        });
    }
    let mut events = node.subscribe();
    let n2 = node.clone();
    tokio::spawn(async move {
        while let Ok(ev) = events.recv().await {
            match ev {
                Event::ContactRequest { name, note, .. } => {
                    println!("* contact request from {name}: {note} (see `contacts`)")
                }
                Event::ContactAccepted { root_hex } => println!("* {} accepted your request", &root_hex[..8]),
                Event::MessageAdded { contact_hex, message_id } => {
                    let mut root = [0u8; 32];
                    // Several can arrive in one push: show the one this event is about.
                    if hex::decode_to_slice(&contact_hex, &mut root).is_ok()
                        && let Some(m) = n2
                            .core()
                            .messages(&root, 50)
                            .ok()
                            .and_then(|list| list.into_iter().find(|m| m.id == message_id))
                        && !m.outgoing
                    {
                        let what = m.file.as_ref().map(file_line).unwrap_or(m.text);
                        println!("< [{}] #{} {what}", &contact_hex[..8], m.id);
                    }
                }
                Event::FileReady { contact_hex, message_id } => {
                    println!("< [{}] #{message_id} file arrived (save {message_id})", &contact_hex[..8])
                }
                Event::RelaysChanged => println!("* a newer relay list arrived; restart to use it"),
                Event::MessagesRead { contact_hex, by_me: false } => {
                    println!("* [{}] read your messages", &contact_hex[..8])
                }
                Event::ProfileChanged { root_hex } => println!("* [{}] profile changed", &root_hex[..8]),
                Event::BadgesChanged { root_hex } => {
                    println!("* [{}] badges or level changed", &root_hex[..8])
                }
                Event::HistoryAdded { count } => {
                    println!("* {count} older messages arrived from your other device")
                }
                Event::ContactsChanged => println!("* contacts changed on your other device"),
                Event::DevicesChanged { .. } => println!("* devices changed; see `devices`"),
                _ => {}
            }
        }
    });
    let (name, fp) = {
        let c = node.core();
        (c.name().to_owned(), c.fingerprint())
    };
    println!("online as {name} ({fp}). Type `help`.");
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let offer: Arc<tokio::sync::Mutex<Option<veasna_core::net::LinkOffer>>> = Default::default();
    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim();
        let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
        // Linking a new device (§8): join its code, then approve or decline.
        if cmd == "link-device" || cmd == "approve-device" || cmd == "decline-device" {
            let (n, code, offer, cmd) =
                (node.clone(), rest.trim().to_string(), offer.clone(), cmd.to_string());
            tokio::spawn(async move {
                match cmd.as_str() {
                    "link-device" => match n.link_join(&code).await {
                        Ok(o) => {
                            let (e, names) = veasna_proto::link::sas_text(o.check);
                            println!("* {} ({}) wants to join your account.", o.device_name, o.app);
                            println!(
                                "* It should show: {e} ({names}). Same? `approve-device`, else `decline-device`."
                            );
                            *offer.lock().await = Some(o);
                        }
                        Err(e) => println!("* linking failed: {e}"),
                    },
                    "approve-device" => match offer.lock().await.take() {
                        Some(o) => match n.link_approve(o).await {
                            Ok(()) => println!("* linked: the new device has your account now"),
                            Err(e) => println!("* linking failed: {e}"),
                        },
                        None => println!("* no device is waiting"),
                    },
                    _ => {
                        if let Some(o) = offer.lock().await.take() {
                            n.link_decline(o).await;
                            println!("* declined");
                        }
                    }
                }
            });
            continue;
        }
        // Pairing takes up to 3 minutes: it runs beside the prompt.
        if cmd == "pair" || cmd == "pair-join" {
            let (n, code) = (node.clone(), rest.to_string());
            tokio::spawn(async move {
                let r = if code.is_empty() {
                    match n.pair_open().await {
                        Ok(p) => {
                            println!("* pairing code {} (valid 3 minutes)", p.code.display());
                            n.pair_wait(p).await
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    n.pair_join(&code).await
                };
                match r {
                    Ok(root) => println!("* paired with {}: you are contacts now", &hex::encode(root)[..8]),
                    Err(e) => println!("* pairing failed: {e}"),
                }
            });
            continue;
        }
        // Standing, endorsing and @@names ask a relay: beside the prompt.
        if cmd == "standing" || cmd == "endorse" || cmd == "name" {
            let (n, cmd, rest) = (node.clone(), cmd.to_string(), rest.trim().to_string());
            tokio::spawn(async move {
                match cmd.as_str() {
                    "standing" => match n.rep_standing().await {
                        Ok(s) => println!(
                            "* score {} (level {}), endorsements received {}, left to give {}, may pick a name: {}",
                            s.score,
                            s.level,
                            s.endorsements.len(),
                            s.endorsements_left.map(|l| l.to_string()).unwrap_or_else(|| {
                                if s.can_endorse { "no limit".into() } else { "none".into() }
                            }),
                            if s.may_pick.is_empty() { "no" } else { s.may_pick.as_str() }
                        ),
                        Err(e) => println!("* standing: {e}"),
                    },
                    "endorse" => {
                        let (which, reason) = rest.split_once(' ').unwrap_or((rest.as_str(), ""));
                        let Some(c) = pick(&n, which) else { return println!("* no such contact") };
                        let Some(root) = root_of(&c) else { return println!("* bad id") };
                        match n.endorse(&root, reason).await {
                            Ok(()) => println!("* endorsed {}", c.name),
                            Err(e) => println!("* endorse: {e}"),
                        }
                    }
                    _ => match n.pick_name(&rest).await {
                        Ok(name) => println!("* you are @@{name} now"),
                        Err(e) => println!("* name: {e}"),
                    },
                }
            });
            continue;
        }
        // Reputation asks a relay: it runs beside the prompt too.
        if cmd == "rep" {
            let n = node.clone();
            let arg = rest.trim().to_string();
            tokio::spawn(async move {
                let mut root = n.core().root();
                if !arg.is_empty() && hex::decode_to_slice(&arg, &mut root).is_err() {
                    return println!("* rep takes a 64-hex root key");
                }
                if let Err(e) = n.refresh_reputation(&root).await {
                    println!("* reputation: {e}");
                }
                let c = n.core();
                let badges = c.badges(&root).unwrap_or(0);
                match c.reputation(&root, now()) {
                    Ok(Some(r)) => println!(
                        "* {}: {} (level {}, score {}){} · badges {badges:#07b}",
                        arg.get(..8).unwrap_or("you"),
                        r.level_name,
                        r.level,
                        r.score,
                        if r.username.is_empty() { String::new() } else { format!(" @@{}", r.username) },
                    ),
                    _ => println!("* no score stamp · badges {badges:#07b}"),
                }
            });
            continue;
        }
        let out: Result<(), String> = (|| {
            match cmd {
                "" => {}
                "help" => println!("{HELP}"),
                "jassica" => {
                    let root = node.add_loopback().map_err(|e| e.to_string())?;
                    println!("request sent to the loopback test contact {}", &hex::encode(root)[..8]);
                }
                "status" => {
                    let st = node.status();
                    println!(
                        "{} · home relay {} · {} relay(s) · {} offline-mail relay(s) up · {} waiting · relay list {}",
                        if st.online { "online" } else { "offline" },
                        st.home_relay.as_deref().unwrap_or("-"),
                        st.relays,
                        st.mailboxes,
                        st.waiting,
                        st.relay_list_seq.map(|s| s.to_string()).unwrap_or_else(|| "-".into())
                    );
                }
                "relays" => match node.core().relay_list(now()).map_err(|e| e.to_string())? {
                    Some(l) => {
                        for r in l.relays {
                            println!("{} {} {:?}", r.name, r.url, r.features);
                        }
                    }
                    None => println!("no relay list yet (run with --relay-list URL)"),
                },
                "quit" | "exit" => std::process::exit(0),
                "waiting" => match node.core().due(i64::MAX / 2) {
                    Ok(list) if list.is_empty() => println!("nothing waiting to go out"),
                    Ok(list) => {
                        for o in list {
                            println!(
                                "{} message(s) waiting for device {} of {}",
                                o.envelopes.len(),
                                &hex::encode(o.device_sign_pub)[..8],
                                &hex::encode(o.root)[..8]
                            );
                        }
                    }
                    Err(e) => println!("error: {e}"),
                },
                "whoami" => {
                    let c = node.core();
                    println!(
                        "{} · fingerprint {} · root {} · device {}",
                        c.name(),
                        c.fingerprint(),
                        hex::encode(c.root()),
                        hex::encode(c.cert().device_sign_pub)
                    );
                }
                "link" => {
                    let relay = node.addr().addrs.iter().find_map(|a| match a {
                        iroh::TransportAddr::Relay(u) => Some(u.to_string()),
                        _ => None,
                    });
                    println!(
                        "{}",
                        node.core()
                            .card_link(relay.as_deref().unwrap_or(""), &[], now())
                            .map_err(|e| e.to_string())?
                    );
                }
                "add" => {
                    let (link, note) = rest.split_once(' ').unwrap_or((rest, ""));
                    let root = node.core().add_contact(link, note, now()).map_err(|e| e.to_string())?;
                    node.kick();
                    println!("request sent to {}", &hex::encode(root)[..8]);
                }
                "contacts" => {
                    for (i, c) in node.core().contacts().map_err(|e| e.to_string())?.iter().enumerate() {
                        let note = if c.note.is_empty() { String::new() } else { format!(" \"{}\"", c.note) };
                        println!(
                            "{:>2}. {} [{}] {:?}{note}  safety {}",
                            i + 1,
                            c.name,
                            &c.root_hex[..8],
                            c.state,
                            c.safety_number
                        );
                    }
                }
                "accept" => {
                    let c = pick(&node, rest).ok_or("no such contact")?;
                    node.core()
                        .accept_contact(&root_of(&c).ok_or("bad id")?, now())
                        .map_err(|e| e.to_string())?;
                    node.kick();
                    println!("accepted {}", c.name);
                }
                "send" => {
                    let (who, text) = rest.split_once(' ').ok_or("usage: send <n> <text>")?;
                    let c = pick(&node, who).ok_or("no such contact")?;
                    node.core()
                        .send_text(&root_of(&c).ok_or("bad id")?, text, None, now())
                        .map_err(|e| e.to_string())?;
                    node.kick();
                }
                "reply" | "edit" | "react" | "delete" => {
                    let mut it = rest.splitn(3, ' ');
                    let (who, num, text) =
                        (it.next().unwrap_or(""), it.next().unwrap_or(""), it.next().unwrap_or(""));
                    let c = pick(&node, who).ok_or("usage: reply|edit|react|delete <n> <#> [text]")?;
                    let root = root_of(&c).ok_or("bad id")?;
                    let id: i64 = num.trim_start_matches('#').parse().map_err(|_| "no message #")?;
                    let env_id =
                        node.core().message(id).ok().flatten().map(|m| m.env_id).ok_or("no such message")?;
                    let mut core = node.core();
                    match cmd {
                        "reply" => core.send_text(&root, text, Some(id), now()).map(|_| ()),
                        "edit" => core.edit_text(&root, &env_id, text, now()),
                        "react" => core.react(&root, &env_id, text, now()),
                        _ => core.delete_message(&root, &env_id, now()),
                    }
                    .map_err(|e| e.to_string())?;
                    drop(core);
                    node.kick();
                }
                "file" => {
                    let (who, path) = rest.split_once(' ').ok_or("usage: file <n> <path>")?;
                    let c = pick(&node, who).ok_or("no such contact")?;
                    let path = std::path::Path::new(path.trim());
                    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
                    let size = f.metadata().map_err(|e| e.to_string())?.len();
                    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    // One 32 MiB part in memory at a time (§5.3).
                    let sealed = veasna_core::files::seal_file(
                        &mut f,
                        size,
                        |sha, data| node.core().store_own_blob(sha, data, now()),
                        |done, all| eprint!("\rsealing {} of {}", human_size(done), human_size(all)),
                    )
                    .map_err(|e| e.to_string())?;
                    eprintln!();
                    let m = node
                        .core()
                        .send_sealed_file(&root_of(&c).ok_or("bad id")?, sealed, &name, mime_of(&name), now())
                        .map_err(|e| e.to_string())?;
                    println!("#{} sending {}", m.id, m.file.as_ref().map(file_line).unwrap_or_default());
                    node.kick();
                }
                "save" => {
                    let mut it = rest.split_whitespace();
                    let id: i64 = it
                        .next()
                        .and_then(|s| s.trim_start_matches('#').parse().ok())
                        .ok_or("usage: save <message #> [folder]")?;
                    let dir = std::path::PathBuf::from(it.next().unwrap_or("."));
                    let (plan, name) = {
                        let c = node.core();
                        let plan = c.file_plan(id).map_err(|e| e.to_string())?;
                        let name = c.message(id).ok().flatten().and_then(|m| m.file).map(|f| f.file_name);
                        (plan, name.unwrap_or_else(|| "file".into()))
                    };
                    let path = free_path(&dir, &name);
                    let mut out =
                        std::fs::File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                    if let Err(e) =
                        veasna_core::files::open_file(&plan, |sha| node.core().blob(sha), &mut out)
                    {
                        let _ = std::fs::remove_file(&path);
                        return Err(e.to_string());
                    }
                    println!("saved {}", path.display());
                }
                "chat" => {
                    let c = pick(&node, rest).ok_or("no such contact")?;
                    for m in
                        node.core().messages(&root_of(&c).ok_or("bad id")?, 30).map_err(|e| e.to_string())?
                    {
                        let who = if m.outgoing { "me" } else { c.name.as_str() };
                        let tick = match (m.outgoing, m.delivered, m.read) {
                            (true, _, true) => " ✓✓ read",
                            (true, true, _) => " ✓ delivered",
                            _ => "",
                        };
                        let what = if m.deleted {
                            "(deleted)".to_string()
                        } else if let Some(f) = &m.file {
                            file_line(f)
                        } else {
                            m.text.clone()
                        };
                        let reply = m.reply_to_id.map(|r| format!("↪#{r} ")).unwrap_or_default();
                        let edited = if m.edited { " (edited)" } else { "" };
                        let reactions: String = m.reactions.iter().map(|(e, _)| format!(" [{e}]")).collect();
                        println!("#{} {who}: {reply}{what}{edited}{reactions}{tick}", m.id);
                    }
                }
                "read" => {
                    let c = pick(&node, rest).ok_or("no such contact")?;
                    let sent = node
                        .core()
                        .mark_read(&root_of(&c).ok_or("bad id")?, now())
                        .map_err(|e| e.to_string())?;
                    node.kick();
                    println!(
                        "{}",
                        if sent { "marked read; they get a read note" } else { "nothing new to mark" }
                    );
                }
                "profile" => {
                    // profile NAME [picture.jpg|-]   ("-" removes the picture)
                    let (name, pic) = match rest.rsplit_once(' ') {
                        Some((n, p))
                            if p == "-"
                                || p.ends_with(".jpg")
                                || p.ends_with(".jpeg")
                                || p.ends_with(".png") =>
                        {
                            (n, Some(p))
                        }
                        _ => (rest, None),
                    };
                    let change = match pic {
                        None => veasna_core::AvatarChange::Keep,
                        Some("-") => veasna_core::AvatarChange::Remove,
                        Some(path) => veasna_core::AvatarChange::Set {
                            bytes: std::fs::read(path).map_err(|e| e.to_string())?,
                            mime_type: if path.ends_with(".png") { "image/png" } else { "image/jpeg" }.into(),
                        },
                    };
                    node.core().set_profile(name, change, now()).map_err(|e| e.to_string())?;
                    node.kick();
                    println!("profile saved; approved contacts get it");
                }
                "devices" => {
                    for d in node.core().own_devices(now()).map_err(|e| e.to_string())? {
                        println!("{}{}", &d.device_hex[..16], if d.this { "  (this device)" } else { "" });
                    }
                }
                "block" | "unblock" => {
                    let c = pick(&node, rest).ok_or("no such contact")?;
                    let root = root_of(&c).ok_or("bad id")?;
                    if cmd == "block" {
                        node.core().block(&root, now()).map_err(|e| e.to_string())?;
                    } else {
                        node.core().unblock(&root, now()).map_err(|e| e.to_string())?;
                    }
                    node.kick();
                    println!("* {cmd}ed {}", c.name);
                }
                "nearby" | "drop" | "drops" | "drop-at" => {
                    let q = node.quick_drop().ok_or("Quick Drop is off: run with --drop-dir")?;
                    match cmd {
                        "drop-at" => {
                            let addr: std::net::SocketAddr =
                                rest.trim().parse().map_err(|_| "drop-at <ip:port>".to_owned())?;
                            let (root, me) = {
                                let c = node.core();
                                (c.root(), c.cert().device_sign_pub)
                            };
                            let devices = node.core().devices_of(&root, now()).map_err(|e| e.to_string())?;
                            let n = devices
                                .iter()
                                .filter(|d| d.device_sign_pub != me)
                                .filter(|d| q.add_device(&hex::encode(d.device_sign_pub), addr))
                                .count();
                            println!("{n} of your devices at {addr}");
                        }
                        "nearby" => {
                            for (i, d) in q.nearby().iter().enumerate() {
                                let who = "your device";
                                println!(
                                    "{}. {} · {who}",
                                    i + 1,
                                    if d.device_name.is_empty() { "…" } else { &d.device_name }
                                );
                            }
                        }
                        "drop" => {
                            let mut words = rest.split_whitespace();
                            let n: usize =
                                words.next().and_then(|w| w.parse().ok()).ok_or("drop <n> <path>...")?;
                            let d =
                                q.nearby().into_iter().nth(n.saturating_sub(1)).ok_or("no such device")?;
                            let paths: Vec<PathBuf> = words.map(PathBuf::from).collect();
                            println!("* Quick Drop {} started", q.send(&d.device_hex, paths)?);
                        }
                        "drops" => {
                            for d in q.history() {
                                println!(
                                    "{} {} {} · {} · {} files, {} bytes · {}",
                                    d.id,
                                    if d.incoming { "from" } else { "to" },
                                    d.device_name,
                                    d.names.join(", "),
                                    d.files,
                                    d.total,
                                    d.state
                                );
                            }
                        }
                        _ => {}
                    }
                }
                "search" => {
                    for h in node.core().search(rest, 20).map_err(|e| e.to_string())? {
                        let what = h.message.file.as_ref().map_or(h.message.text.clone(), |f| {
                            format!("[{}] {}", f.file_name, h.message.text)
                        });
                        println!("{}: {}", if h.name.is_empty() { &h.root_hex[..8] } else { &h.name }, what);
                    }
                }
                "whois" => {
                    let c = pick(&node, rest).ok_or("no such contact")?;
                    let root = root_of(&c).ok_or("bad id")?;
                    let core = node.core();
                    let p = core.person(&root, now()).map_err(|e| e.to_string())?;
                    let pic = match core.avatar(&root).map_err(|e| e.to_string())? {
                        Some((mime, b)) => format!("{mime}, {} bytes", b.len()),
                        None if p.avatar.is_some() => "on its way".into(),
                        None => "none".into(),
                    };
                    println!(
                        "{} · picture {pic} · badges {:#07b} · {}",
                        p.name,
                        p.badges,
                        p.reputation
                            .map(|r| format!("{} (level {})", r.level_name, r.level))
                            .unwrap_or("no stamp".into())
                    );
                }
                "peer" => {
                    let (dev, addr) = rest.split_once(' ').ok_or("usage: peer <device hex> <ip:port>")?;
                    let mut d = [0u8; 32];
                    hex::decode_to_slice(dev, &mut d).map_err(|_| "device must be 64 hex")?;
                    let sa: std::net::SocketAddr = addr.parse().map_err(|_| "bad address")?;
                    node.add_addr(&d, iroh::TransportAddr::Ip(sa));
                    node.core().wake(&d).map_err(|e| e.to_string())?;
                    node.kick();
                }
                other => println!("unknown command `{other}`; type `help`"),
            }
            Ok(())
        })();
        if let Err(e) = out {
            println!("! {e}");
        }
    }
}

fn file_line(f: &veasna_core::FileInfo) -> String {
    let state = if f.available {
        String::new()
    } else if f.parts_total > 1 {
        format!(" (on its way: {} of {} parts here)", f.parts_here, f.parts_total)
    } else {
        " (on its way)".into()
    };
    format!("[file {} · {}]{state}", f.file_name, human_size(f.size))
}

fn human_size(n: u64) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} bytes"),
    }
}

/// A rough MIME type from the file name, for the receiver's preview.
fn mime_of(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "txt" | "md" => "text/plain",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

/// `dir/name`, or `dir/name (2)` and so on when that file exists. Never overwrites.
fn free_path(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let name = veasna_core::clean_file_name(name);
    let first = dir.join(&name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.clone(), String::new()),
    };
    (2..).map(|i| dir.join(format!("{stem} ({i}){ext}"))).find(|p| !p.exists()).unwrap_or(first)
}
