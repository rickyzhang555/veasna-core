//! Two devices on this machine talk over iroh QUIC with no relay (PROTOCOL §6.1–§6.2).

use std::time::Duration;
use veasna_core::net::{NetConfig, Node};
use veasna_core::{ContactState, Core, Event, Store};

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64
}

async fn node(name: &str) -> std::sync::Arc<Node> {
    let core = Core::create(Store::open(":memory:", &[3; 32]).expect("store"), name, now()).expect("account");
    let cfg = NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        app: "test".into(),
        own_relays_only: true,
        ..NetConfig::default()
    };
    Node::start(core, cfg).await.expect("node")
}

fn link_up(a: &Node, b: &Node) {
    tell(a, b);
    tell(b, a);
}

/// `from` learns where `to` listens.
fn tell(from: &Node, to: &Node) {
    let dev = to.core().cert().device_sign_pub;
    for s in to.bound_sockets() {
        let s = std::net::SocketAddr::new([127, 0, 0, 1].into(), s.port());
        from.add_addr(&dev, iroh::TransportAddr::Ip(s));
    }
}

/// The next event, past the profile a new contact sends with its accept (§4.6).
async fn next(rx: &mut tokio::sync::broadcast::Receiver<Event>) -> Event {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .expect("event in time")
            .expect("event");
        if !matches!(ev, Event::ProfileChanged { .. } | Event::BadgesChanged { .. }) {
            return ev;
        }
    }
}

/// The next event that is not an ignored note (delivery reports arrive as those).
async fn next_shown(rx: &mut tokio::sync::broadcast::Receiver<Event>) -> Event {
    loop {
        match next(rx).await {
            // A delivered tick (MessageUpdated) is not a new item on screen.
            Event::Ignored | Event::MessageUpdated { .. } => continue,
            ev => return ev,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn request_accept_and_chat_over_quic() {
    let (a, b) = (node("Alice").await, node("Bob").await);
    link_up(&a, &b);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());

    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "hello", now()).expect("add");
    a.kick();
    assert!(matches!(next(&mut b_rx).await, Event::ContactRequest { ref name, .. } if name == "Alice"));

    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    assert!(matches!(next(&mut a_rx).await, Event::ContactAccepted { .. }));
    assert_eq!(a.core().contacts().expect("c")[0].state, ContactState::Approved);

    a.core().send_text(&b_root, "over QUIC", None, now()).expect("send");
    a.kick();
    assert!(matches!(next_shown(&mut b_rx).await, Event::MessageAdded { .. }));
    assert_eq!(b.core().messages(&a_root, 5).expect("m")[0].text, "over QUIC");

    // The sender learns it was delivered once the ack is in.
    for _ in 0..50 {
        if a.core().messages(&b_root, 5).expect("m")[0].delivered {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.core().messages(&b_root, 5).expect("m")[0].delivered);
    assert!(a.core().due(now()).expect("due").is_empty());
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_peer_gets_mail_when_it_returns() {
    let (a, b) = (node("Alice").await, node("Bob").await);
    let link = b.core().card_link("", &[], now()).expect("link");
    a.core().add_contact(&link, "", now()).expect("add");
    // No address for Bob yet: the push fails and waits with back-off.
    a.kick();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.core().contacts().expect("c").len(), 0);
    let mut b_rx = b.subscribe();
    link_up(&a, &b);
    let dev = b.core().cert().device_sign_pub;
    a.core().wake(&dev).expect("wake");
    a.kick();
    assert!(matches!(next(&mut b_rx).await, Event::ContactRequest { .. }));
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dial_back_and_delivery_report() {
    // Only Alice knows where Bob is (PROTOCOL §6.4): Bob answers at the address she came from.
    let (a, b) = (node("Alice").await, node("Bob").await);
    tell(&a, &b);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    assert!(matches!(next(&mut b_rx).await, Event::ContactRequest { .. }));
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    assert!(matches!(next(&mut a_rx).await, Event::ContactAccepted { .. }));

    // Bob's device reports Alice's message back to her as a note (§4.5).
    a.core().send_text(&b_root, "hi", None, now()).expect("send");
    a.kick();
    assert!(matches!(next_shown(&mut b_rx).await, Event::MessageAdded { .. }));
    assert!(matches!(next(&mut a_rx).await, Event::Ignored));
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_crosses_with_need_and_blob_frames() {
    let (a, b) = (node("Alice").await, node("Bob").await);
    link_up(&a, &b);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    assert!(matches!(next(&mut b_rx).await, Event::ContactRequest { .. }));
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    assert!(matches!(next(&mut a_rx).await, Event::ContactAccepted { .. }));

    // 3 MiB: many chunks, one blob, in the same exchange as its message.
    let plain: Vec<u8> = (0..3 * 1024 * 1024u32).map(|i| (i.wrapping_mul(7) % 253) as u8).collect();
    a.core().send_file(&b_root, &plain, "big.bin", "", now()).expect("send");
    a.kick();
    assert!(matches!(next_shown(&mut b_rx).await, Event::MessageAdded { .. }));
    let Event::FileReady { message_id, .. } = next_shown(&mut b_rx).await else { panic!("file") };
    assert_eq!(&b.core().file_bytes(message_id).expect("open")[..], &plain[..]);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_over_32_mib_crosses_in_parts_and_ticks_once_whole() {
    // PROTOCOL §5.3: three parts in one push; the delivered tick comes only with the whole file.
    let (a, b) = (node("Alice").await, node("Bob").await);
    link_up(&a, &b);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    assert!(matches!(next(&mut b_rx).await, Event::ContactRequest { .. }));
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    assert!(matches!(next(&mut a_rx).await, Event::ContactAccepted { .. }));

    let size = 2 * veasna_proto::blob::PART_PLAIN + 12_345;
    let plain: Vec<u8> = (0..size as u32).map(|i| (i.wrapping_mul(13) % 241) as u8).collect();
    let sent = a.core().send_file(&b_root, &plain, "fonts.zip", "application/zip", now()).expect("send");
    a.kick();
    assert!(matches!(next_shown(&mut b_rx).await, Event::MessageAdded { .. }));
    let Event::FileReady { message_id, .. } = next_shown(&mut b_rx).await else { panic!("file") };
    assert_eq!(&b.core().file_bytes(message_id).expect("open")[..], &plain[..]);
    let mut ticked = false;
    for _ in 0..200 {
        if a.core().message(sent.id).expect("m").expect("m").delivered {
            ticked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ticked, "delivered once whole");
    assert!(a.core().due(now() + 36_000_000).expect("due").is_empty(), "settled");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lan_beacon_finds_a_contact() {
    // Two nodes that only know each other's keys: the beacon supplies the address.
    let mk = |name: &'static str| async move {
        let core =
            Core::create(Store::open(":memory:", &[3; 32]).expect("store"), name, now()).expect("account");
        let cfg = NetConfig {
            bind: Some("0.0.0.0:0".parse().expect("addr")),
            beacon: true,
            own_relays_only: true,
            ..NetConfig::default()
        };
        Node::start(core, cfg).await.expect("node")
    };
    let (a, b) = (mk("Alice").await, mk("Bob").await);
    let link = b.core().card_link("", &[], now()).expect("link");
    let mut b_rx = b.subscribe();
    a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    match tokio::time::timeout(Duration::from_secs(30), b_rx.recv()).await {
        Ok(Ok(Event::ContactRequest { .. })) => {}
        // Some CI runners have no multicast route; say so instead of failing.
        other => eprintln!("beacon did not arrive on this machine ({other:?}); skipping"),
    }
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_contact_is_reached_at_its_new_port() {
    // Bob's app restarts (same device key, new port) and dials Alice; she must reach him there,
    // even though her endpoint still remembers his old connection.
    let dir = tempfile::tempdir().expect("dir");
    let db = dir.path().join("bob.db");
    let db = db.to_str().expect("path");
    let a = node("Alice").await;
    let b_core = Core::create(Store::open(db, &[5; 32]).expect("store"), "Bob", now()).expect("account");
    let cfg = || NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        own_relays_only: true,
        ..NetConfig::default()
    };
    let b = Node::start(b_core, cfg()).await.expect("bob");
    link_up(&a, &b);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    assert!(matches!(next(&mut b_rx).await, Event::ContactRequest { .. }));
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    assert!(matches!(next(&mut a_rx).await, Event::ContactAccepted { .. }));
    b.shutdown().await;
    drop(b);

    let b = Node::start(Core::load(Store::open(db, &[5; 32]).expect("store")).expect("load"), cfg())
        .await
        .expect("bob again");
    tell(&b, &a);
    let mut b_rx = b.subscribe();
    b.core().send_text(&a_root, "back", None, now()).expect("send");
    b.kick();
    assert!(matches!(next_shown(&mut a_rx).await, Event::MessageAdded { .. }));
    a.core().send_text(&b_root, "welcome back", None, now()).expect("reply");
    a.kick();
    assert!(matches!(next_shown(&mut b_rx).await, Event::MessageAdded { .. }));
    a.shutdown().await;
    b.shutdown().await;
}

/// A message goes out at once while another own device is still being dialled (it never
/// answers): sending never waits behind a slow or offline device.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_never_waits_for_an_offline_own_device() {
    let (a, b) = (node("Alice").await, node("Bob").await);
    link_up(&a, &b);
    let mut b_rx = b.subscribe();
    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "hello", now()).expect("add");
    a.kick();
    assert!(matches!(next(&mut b_rx).await, Event::ContactRequest { .. }));
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    tokio::time::sleep(Duration::from_secs(2)).await;

    // A second device of Alice's that is never there: its address is a socket that never answers.
    let phrase = a.core().phrase();
    let mut a2 = Core::restore(Store::open(":memory:", &[4; 32]).expect("store"), &phrase, "Alice", now())
        .expect("a2");
    a2.announce_self(now()).expect("announce");
    // What it left in the own relay mailbox: its device certificate.
    for e in a2.own_mail_due().expect("own mail") {
        a.core().receive(&e, now()).expect("receive");
    }
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("silent socket");
    a.add_addr(&a2.cert().device_sign_pub, iroh::TransportAddr::Ip(silent.local_addr().expect("addr")));

    // The first message starts a dial to the silent device that takes the full dial timeout.
    a.core().send_text(&b_root, "first", None, now()).expect("send");
    let a2_dev = a2.cert().device_sign_pub;
    let queued = a.core().due(now()).expect("due").iter().filter(|o| o.device_sign_pub == a2_dev).count();
    assert!(queued > 0, "nothing queued for the second device");
    a.kick();
    assert!(matches!(next_shown(&mut b_rx).await, Event::MessageAdded { .. }));
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The second one must not wait for that dial to give up.
    let t = std::time::Instant::now();
    a.core().send_text(&b_root, "second", None, now()).expect("send");
    a.kick();
    let ev = tokio::time::timeout(Duration::from_secs(5), next_shown(&mut b_rx)).await;
    assert!(matches!(ev, Ok(Event::MessageAdded { .. })), "second message took too long: {ev:?}");
    assert!(t.elapsed() < Duration::from_secs(5));
    drop(silent);
}

#[tokio::test(flavor = "multi_thread")]
async fn in_the_background_messages_still_arrive() {
    // A phone in the background sends no beacons and checks in less often, but a push still lands.
    let (a, b) = (node("Alice").await, node("Bob").await);
    link_up(&a, &b);
    b.set_background(true);
    assert!(b.in_background());
    let link = b.core().card_link("", &[], now()).expect("link");
    let mut b_rx = b.subscribe();
    a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    assert!(matches!(next_shown(&mut b_rx).await, Event::ContactRequest { .. }));
    b.set_background(false);
    assert!(!b.in_background());
    a.shutdown().await;
    b.shutdown().await;
}
