//! Quick Drop on this machine (PROTOCOL §6.5): between two devices of one account, a folder with a
//! file, an empty folder and an empty file arrives whole at once. A contact's devices are not
//! listed, so nothing can be sent to them.

use std::time::Duration;
use veasna_core::net::{NetConfig, Node};
use veasna_core::quickdrop::QdEvent;
use veasna_core::{Core, Event, Store};

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64
}

async fn node(name: &str, drops: &std::path::Path) -> std::sync::Arc<Node> {
    let core = Core::create(Store::open(":memory:", &[3; 32]).expect("store"), name, now()).expect("account");
    start(core, name, drops).await
}

async fn start(core: Core, name: &str, drops: &std::path::Path) -> std::sync::Arc<Node> {
    let cfg = NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        app: "test".into(),
        device_name: format!("{name}'s laptop"),
        quick_drop: Some(drops.to_path_buf()),
        own_relays_only: true,
        ..NetConfig::default()
    };
    Node::start(core, cfg).await.expect("node")
}

/// Delivers by hand what `from` left in the account's own mailbox for its other devices.
fn carry(from: &mut Core, to: &mut Core) {
    let mail = from.own_mail_due().expect("own mail");
    for e in &mail {
        let _ = to.receive(e, now());
    }
    let ids: Vec<String> = mail.iter().map(|e| e.id.clone()).collect();
    from.own_mailed(&ids, now()).expect("mailed");
}

fn tell(from: &Node, to: &Node) {
    let dev = to.core().cert().device_sign_pub;
    for s in to.bound_sockets() {
        let s = std::net::SocketAddr::new([127, 0, 0, 1].into(), s.port());
        from.add_addr(&dev, iroh::TransportAddr::Ip(s));
    }
}

async fn until<T>(rx: &mut tokio::sync::broadcast::Receiver<T>, mut f: impl FnMut(&T) -> bool) -> T
where
    T: Clone,
{
    loop {
        let ev =
            tokio::time::timeout(Duration::from_secs(30), rx.recv()).await.expect("in time").expect("event");
        if f(&ev) {
            return ev;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_goes_to_your_other_device_and_contacts_are_not_listed() {
    let tmp = tempfile::tempdir().expect("dir");
    let (a_dir, a2_dir, b_dir, src) =
        (tmp.path().join("a"), tmp.path().join("a2"), tmp.path().join("b"), tmp.path().join("src"));
    // Alice's second device, from her 24 words; the two learn each other (§7) before starting.
    let mut a1_core =
        Core::create(Store::open(":memory:", &[3; 32]).expect("store"), "Alice", now()).expect("a");
    let mut a2_core =
        Core::restore(Store::open(":memory:", &[4; 32]).expect("store"), &a1_core.phrase(), "Alice", now())
            .expect("restore");
    assert!(a2_core.announce_self(now()).expect("announce"));
    carry(&mut a2_core, &mut a1_core);
    assert!(a1_core.announce_self(now()).expect("announce"));
    carry(&mut a1_core, &mut a2_core);
    let a = start(a1_core, "Alice", &a_dir).await;
    let a2 = start(a2_core, "Alice's phone", &a2_dir).await;
    let b = node("Bob", &b_dir).await;
    for (x, y) in [(&a, &a2), (&a2, &a), (&a, &b), (&b, &a)] {
        tell(x, y);
    }

    // Bob becomes Alice's contact: his devices are still not Quick Drop targets.
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    until(&mut b_rx, |e| matches!(e, Event::ContactRequest { .. })).await;
    b.core().accept_contact(&a.core().root(), now()).expect("accept");
    b.kick();
    until(&mut a_rx, |e| matches!(e, Event::ContactAccepted { .. })).await;
    let (qa, qa2, qb) =
        (a.quick_drop().expect("qa"), a2.quick_drop().expect("qa2"), b.quick_drop().expect("qb"));
    let b_dev = hex::encode(b.core().cert().device_sign_pub);
    assert!(!qa.add_device(&b_dev, ([127, 0, 0, 1], qb.port()).into()), "a contact isn't listed");
    assert!(qa.send(&b_dev, vec![]).is_err());

    // A drop to Alice's other device goes across at once.
    let a2_dev = hex::encode(a2.core().cert().device_sign_pub);
    let a_dev = hex::encode(a.core().cert().device_sign_pub);
    assert!(qa.add_device(&a2_dev, ([127, 0, 0, 1], qa2.port()).into()));
    assert!(qa2.add_device(&a_dev, ([127, 0, 0, 1], qa.port()).into()));

    std::fs::create_dir_all(src.join("Trip/photos")).expect("mk");
    std::fs::create_dir_all(src.join("Trip/empty")).expect("mk");
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(src.join("Trip/photos/one.jpg"), &big).expect("w");
    std::fs::write(src.join("Trip/notes.txt"), b"").expect("w");
    std::fs::write(src.join("hello.txt"), b"hi there").expect("w");
    std::fs::create_dir_all(a2_dir.join("hello.txt")).expect("a name that is taken");

    let mut qa_rx = qa.subscribe();
    let mut qa2_rx = qa2.subscribe();
    qa.send(&a2_dev, vec![src.join("Trip"), src.join("hello.txt")]).expect("send");
    let QdEvent::Finished(done) = until(&mut qa_rx, |e| matches!(e, QdEvent::Finished(_))).await else {
        unreachable!()
    };
    assert_eq!(done.state, "done", "{}", done.reason);
    let QdEvent::Finished(got) = until(&mut qa2_rx, |e| matches!(e, QdEvent::Finished(_))).await else {
        unreachable!()
    };
    assert_eq!(got.state, "done", "{}", got.reason);
    assert!(got.own && got.incoming);
    assert_eq!((got.files, got.total), (3, 200_008));
    assert_eq!(std::fs::read(a2_dir.join("Trip/photos/one.jpg")).expect("r"), big);
    assert_eq!(std::fs::read(a2_dir.join("Trip/notes.txt")).expect("r"), b"");
    assert!(a2_dir.join("Trip/empty").is_dir());
    assert_eq!(std::fs::read(a2_dir.join("hello (2).txt")).expect("r"), b"hi there");
    assert!(qa2.history()[0].saved_to.iter().any(|p| p.ends_with("hello (2).txt")));

    for n in [a, a2, b] {
        n.shutdown().await;
    }
}
