//! Offline mail through a real veasna-relay (PROTOCOL §9). Runs only when one is given:
//!
//! ```text
//! VEASNA_TEST_RELAY=http://127.0.0.1:3399 VEASNA_TEST_RELAY_ID=<endpoint id hex> cargo test --test relay_mailbox
//! ```
//!
//! (`GET /imcloud/v1/caps` on the relay shows its endpoint id.) Add `VEASNA_TEST_PRESENCE=1` when
//! the relay offers `presence` (§9.6), and `VEASNA_TEST_STATUS=1` when it offers `presence_beat` and
//! `presence_status` (§9.8).

use std::time::Duration;
use veasna_core::net::{NetConfig, Node};
use veasna_core::{Core, Event, Store};
use veasna_proto::mailbox::{MailboxAddr, PersonState};

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64
}

fn relay() -> Option<MailboxAddr> {
    Some(MailboxAddr {
        relay_url: std::env::var("VEASNA_TEST_RELAY").ok()?,
        endpoint_id_hex: std::env::var("VEASNA_TEST_RELAY_ID").ok()?,
    })
}

fn cfg(m: &MailboxAddr) -> NetConfig {
    NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        mailboxes: vec![m.clone()],
        device_name: "test".into(),
        own_relays_only: true,
        ..NetConfig::default()
    }
}

async fn shown(rx: &mut tokio::sync::broadcast::Receiver<Event>, secs: u64) -> Event {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let ev = tokio::time::timeout_at(end, rx.recv()).await.expect("event in time").expect("event");
        if !matches!(ev, Event::Ignored) {
            return ev;
        }
    }
}

fn tell(from: &Node, to: &Node) {
    let dev = to.core().cert().device_sign_pub;
    for s in to.bound_sockets() {
        from.add_addr(
            &dev,
            iroh::TransportAddr::Ip(std::net::SocketAddr::new([127, 0, 0, 1].into(), s.port())),
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mail_waits_on_the_relay_while_bob_is_offline() {
    let Some(m) = relay() else {
        eprintln!("skipped: set VEASNA_TEST_RELAY and VEASNA_TEST_RELAY_ID");
        return;
    };
    let dir = tempfile::tempdir().expect("dir");
    let db = dir.path().join("bob.db");
    let db = db.to_str().expect("path");
    let a = Node::start(
        Core::create(Store::open(":memory:", &[1; 32]).expect("s"), "Alice", now()).expect("a"),
        cfg(&m),
    )
    .await
    .expect("alice");
    let b =
        Node::start(Core::create(Store::open(db, &[2; 32]).expect("s"), "Bob", now()).expect("b"), cfg(&m))
            .await
            .expect("bob");
    tell(&a, &b);
    tell(&b, &a);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    assert!(matches!(shown(&mut b_rx, 20).await, Event::ContactRequest { .. }));
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    assert!(matches!(shown(&mut a_rx, 20).await, Event::ContactAccepted { .. }));
    // Both now know each other's mailbox and pass.
    for _ in 0..100 {
        if a.core().contact_mailboxes(&b_root).expect("q").is_some()
            && b.core().contact_mailboxes(&a_root).expect("q").is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.core().contact_mailboxes(&b_root).expect("q").is_some(), "Alice knows Bob's mailbox");
    // Let Bob's mailbox session register Alice's pass.
    tokio::time::sleep(Duration::from_secs(3)).await;

    // §9.6: with Alice's pass registered and Bob announced, Alice can ask where he is online.
    if std::env::var("VEASNA_TEST_PRESENCE").is_ok() {
        assert!(a.locate(&b_root).await >= 1, "presence finds Bob's device");
    }

    // §9.8: Bob's held session shows him online; his goodbye on shutdown shows him offline with
    // a last seen, at once.
    let status = std::env::var("VEASNA_TEST_STATUS").is_ok();
    if status {
        let st = a.contact_statuses(&[b_root]).await;
        assert_eq!(st[0].1.state, PersonState::Online, "Bob online: {st:?}");
        // The relay takes his signed offline beat (shutdown below says goodbye again).
        assert_eq!(b.say_goodbye().await, 1, "the relay took Bob's goodbye");
    }
    b.shutdown().await;
    drop(b);
    if status {
        a.forget_statuses();
        let st = a.contact_statuses(&[b_root]).await;
        assert_eq!(st[0].1.state, PersonState::Offline, "Bob offline after his goodbye: {st:?}");
        assert!(st[0].1.last_seen_ms > 0, "with a last seen");
        // Hiding her own status, Alice sees nobody's.
        a.core().set_status_visibility(veasna_core::status::Visibility::Nobody).expect("set");
        a.forget_statuses();
        assert_eq!(a.contact_statuses(&[b_root]).await[0].1.state, PersonState::Recently);
        a.core().set_status_visibility(veasna_core::status::Visibility::Contacts).expect("set");
    }
    a.core().send_text(&b_root, "while you were away", None, now()).expect("send");
    a.kick();
    // The direct try fails, then the envelope goes to Bob's relay mailbox.
    for _ in 0..200 {
        if a.core().due(now() + 3_600_000).expect("due").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.core().due(now() + 3_600_000).expect("due").is_empty(), "handed to the relay");
    assert!(!a.core().messages(&b_root, 1).expect("m")[0].delivered);

    // Bob comes back on a new port and nobody tells him where Alice is: the relay has his mail.
    let b = Node::start(Core::load(Store::open(db, &[2; 32]).expect("s")).expect("load"), cfg(&m))
        .await
        .expect("bob");
    let mut b_rx = b.subscribe();
    assert!(matches!(shown(&mut b_rx, 40).await, Event::MessageAdded { .. }));
    assert_eq!(b.core().messages(&a_root, 1).expect("m")[0].text, "while you were away");
    // His delivery report reaches Alice through her mailbox: the delivered tick.
    for _ in 0..400 {
        if a.core().messages(&b_root, 1).expect("m")[0].delivered {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.core().messages(&b_root, 1).expect("m")[0].delivered, "delivered tick");
    a.shutdown().await;
    b.shutdown().await;
}

/// §9.6 presence mesh: Alice uses relay A only, Bob relay B only, and the two relays are presence
/// peers. Alice asks her own relay, which asks B. Runs when both are given:
/// `VEASNA_TEST_RELAY` / `_ID` (A) and `VEASNA_TEST_RELAY2` / `VEASNA_TEST_RELAY2_ID` (B).
#[tokio::test(flavor = "multi_thread")]
async fn presence_mesh_finds_a_contact_on_another_relay() {
    let (Some(ma), Ok(url_b), Ok(id_b)) =
        (relay(), std::env::var("VEASNA_TEST_RELAY2"), std::env::var("VEASNA_TEST_RELAY2_ID"))
    else {
        eprintln!("skipped: set VEASNA_TEST_RELAY(_ID) and VEASNA_TEST_RELAY2(_ID)");
        return;
    };
    let mb = MailboxAddr { relay_url: url_b, endpoint_id_hex: id_b };
    let a = Node::start(
        Core::create(Store::open(":memory:", &[3; 32]).expect("s"), "Alice", now()).expect("a"),
        cfg(&ma),
    )
    .await
    .expect("alice");
    let b = Node::start(
        Core::create(Store::open(":memory:", &[4; 32]).expect("s"), "Bob", now()).expect("b"),
        cfg(&mb),
    )
    .await
    .expect("bob");
    tell(&a, &b);
    tell(&b, &a);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    assert!(matches!(shown(&mut b_rx, 20).await, Event::ContactRequest { .. }));
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    assert!(matches!(shown(&mut a_rx, 20).await, Event::ContactAccepted { .. }));
    for _ in 0..100 {
        if a.core().contact_mailboxes(&b_root).expect("q").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.core().contact_mailboxes(&b_root).expect("q").is_some(), "Alice knows Bob's pass");
    // Bob's session on B registers Alice's pass and announces; Alice's session on A is up.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(b.my_relays().len(), 1, "Bob keeps one relay here");
    assert!(a.locate(&b_root).await >= 1, "A asked B for Bob");
    a.shutdown().await;
    b.shutdown().await;
}

/// PROTOCOL §9.4: a file sent while Bob is offline. The envelope waits in his relay mailbox (relays
/// never hold blobs); once he is back, the file itself comes from Alice's device.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_sent_while_bob_is_offline_arrives_when_he_is_back() {
    let Some(m) = relay() else {
        eprintln!("skipped: set VEASNA_TEST_RELAY and VEASNA_TEST_RELAY_ID");
        return;
    };
    let dir = tempfile::tempdir().expect("dir");
    let db = dir.path().join("bob.db");
    let db = db.to_str().expect("path");
    let a = Node::start(
        Core::create(Store::open(":memory:", &[1; 32]).expect("s"), "Alice", now()).expect("a"),
        cfg(&m),
    )
    .await
    .expect("alice");
    let b =
        Node::start(Core::create(Store::open(db, &[2; 32]).expect("s"), "Bob", now()).expect("b"), cfg(&m))
            .await
            .expect("bob");
    tell(&a, &b);
    tell(&b, &a);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    assert!(matches!(shown(&mut b_rx, 20).await, Event::ContactRequest { .. }));
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    assert!(matches!(shown(&mut a_rx, 20).await, Event::ContactAccepted { .. }));
    for _ in 0..100 {
        if a.core().contact_mailboxes(&b_root).expect("q").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.core().contact_mailboxes(&b_root).expect("q").is_some(), "Alice knows Bob's mailbox");
    tokio::time::sleep(Duration::from_secs(3)).await;
    b.shutdown().await;
    drop(b);

    // 30 MB (a user's 29 MB zip), while Bob is away.
    let data: Vec<u8> = (0..30 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let sent = a.core().send_file(&b_root, &data, "big.zip", "application/zip", now()).expect("send");
    a.kick();
    // The first push fails (Bob is away), then the envelope goes to his mailbox; a file's
    // message is never "handed over" completely, so wait for that first round instead.
    let mut mailed = false;
    for _ in 0..1800 {
        if !a.core().due_for_mailbox(now()).expect("mail").is_empty() {
            mailed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for _ in 0..600 {
        if a.core().due_for_mailbox(now() + 3_600_000).expect("mail").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(mailed, "the envelope went to Bob's relay mailbox");
    // Relays never hold files: the message stays queued for Alice's direct pushes (§9.4).
    assert_eq!(a.core().due(now() + 36_000_000).expect("due").len(), 1, "still queued for Bob's devices");

    // Bob stays away a while: any direct try Alice had started gives up.
    tokio::time::sleep(Duration::from_secs(45)).await;
    // Bob comes back; nobody tells him where Alice is.
    let b = Node::start(Core::load(Store::open(db, &[2; 32]).expect("s")).expect("load"), cfg(&m))
        .await
        .expect("bob");
    let mut b_rx = b.subscribe();
    assert!(matches!(shown(&mut b_rx, 40).await, Event::MessageAdded { .. }));
    let got = b.core().messages(&a_root, 1).expect("m").pop().expect("message");
    if !got.file.as_ref().is_some_and(|f| f.available) {
        // The mail came first: no delivered tick yet, because the file isn't here (§4.5).
        assert!(!a.core().message(sent.id).expect("m").expect("m").delivered, "no tick without the file");
    }
    // Bob's app never dials Alice for the file: her queued push does, within her back-off.
    a.kick();
    let mut arrived = false;
    for _ in 0..12_000 {
        if b.core().message(got.id).expect("m").expect("m").file.is_some_and(|f| f.available) {
            arrived = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(arrived, "the file arrives once Bob is back");
    assert_eq!(&b.core().file_bytes(got.id).expect("open")[..], &data[..]);
    // Then the tick, and nothing more goes out: the push was acked (no loop).
    let mut ticked = false;
    for _ in 0..300 {
        if a.core().message(sent.id).expect("m").expect("m").delivered {
            ticked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ticked, "delivered once the file is there");
    assert!(a.core().due(now() + 36_000_000).expect("due").is_empty(), "settled");
    a.shutdown().await;
    b.shutdown().await;
}
