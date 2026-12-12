//! Quick Drop between two contacts on this machine (PROTOCOL §6.5): a folder with a file, an
//! empty folder and an empty file arrives whole after a yes; a no leaves nothing behind.

use std::time::Duration;
use veasna_core::net::{NetConfig, Node};
use veasna_core::quickdrop::QdEvent;
use veasna_core::{Core, Event, Store};

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64
}

async fn node(name: &str, drops: &std::path::Path) -> std::sync::Arc<Node> {
    let core = Core::create(Store::open(":memory:", &[3; 32]).expect("store"), name, now()).expect("account");
    let cfg = NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        app: "test".into(),
        device_name: format!("{name}'s laptop"),
        quick_drop: Some(drops.to_path_buf()),
        ..NetConfig::default()
    };
    Node::start(core, cfg).await.expect("node")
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
async fn a_folder_goes_to_a_contact_after_a_yes() {
    let tmp = tempfile::tempdir().expect("dir");
    let (a_dir, b_dir, src) = (tmp.path().join("a"), tmp.path().join("b"), tmp.path().join("src"));
    let (a, b) = (node("Alice", &a_dir).await, node("Bob", &b_dir).await);
    tell(&a, &b);
    tell(&b, &a);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    until(&mut b_rx, |e| matches!(e, Event::ContactRequest { .. })).await;
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    until(&mut a_rx, |e| matches!(e, Event::ContactAccepted { .. })).await;

    let (qa, qb) = (a.quick_drop().expect("qa"), b.quick_drop().expect("qb"));
    let b_dev = hex::encode(b.core().cert().device_sign_pub);
    let a_dev = hex::encode(a.core().cert().device_sign_pub);
    assert!(qa.add_device(&b_dev, ([127, 0, 0, 1], qb.port()).into()));
    assert!(qb.add_device(&a_dev, ([127, 0, 0, 1], qa.port()).into()));
    assert!(
        !qa.add_device(&hex::encode([9u8; 32]), ([127, 0, 0, 1], qb.port()).into()),
        "strangers aren't listed"
    );

    std::fs::create_dir_all(src.join("Trip/photos")).expect("mk");
    std::fs::create_dir_all(src.join("Trip/empty")).expect("mk");
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(src.join("Trip/photos/one.jpg"), &big).expect("w");
    std::fs::write(src.join("Trip/notes.txt"), b"").expect("w");
    std::fs::write(src.join("hello.txt"), b"hi there").expect("w");
    std::fs::create_dir_all(b_dir.join("hello.txt")).expect("a name that is taken");

    let mut qb_rx = qb.subscribe();
    let mut qa_rx = qa.subscribe();
    let id = qa.send(&b_dev, vec![src.join("Trip"), src.join("hello.txt")]).expect("send");
    let QdEvent::Offer(offer) = until(&mut qb_rx, |e| matches!(e, QdEvent::Offer(_))).await else {
        unreachable!()
    };
    assert_eq!(offer.id, id);
    assert_eq!(offer.device_name, "Alice's laptop");
    assert_eq!(offer.names, vec!["Trip".to_owned(), "hello.txt".to_owned()]);
    assert_eq!((offer.files, offer.total), (3, 200_008));
    assert!(qb.answer(&id, true));
    let QdEvent::Finished(done) = until(&mut qa_rx, |e| matches!(e, QdEvent::Finished(_))).await else {
        unreachable!()
    };
    assert_eq!(done.state, "done", "{}", done.reason);
    let QdEvent::Finished(got) = until(&mut qb_rx, |e| matches!(e, QdEvent::Finished(_))).await else {
        unreachable!()
    };
    assert_eq!(got.state, "done", "{}", got.reason);
    assert_eq!(std::fs::read(b_dir.join("Trip/photos/one.jpg")).expect("r"), big);
    assert_eq!(std::fs::read(b_dir.join("Trip/notes.txt")).expect("r"), b"");
    assert!(b_dir.join("Trip/empty").is_dir());
    assert_eq!(std::fs::read(b_dir.join("hello (2).txt")).expect("r"), b"hi there");
    assert!(qb.history()[0].saved_to.iter().any(|p| p.ends_with("hello (2).txt")));

    // A no: nothing is written.
    std::fs::write(src.join("secret.txt"), b"x").expect("w");
    let id = qa.send(&b_dev, vec![src.join("secret.txt")]).expect("send");
    until(&mut qb_rx, |e| matches!(e, QdEvent::Offer(_))).await;
    assert!(qb.answer(&id, false));
    let QdEvent::Finished(d) = until(&mut qa_rx, |e| matches!(e, QdEvent::Finished(_))).await else {
        unreachable!()
    };
    assert_eq!(d.state, "declined");
    assert!(!b_dir.join("secret.txt").exists());

    a.shutdown().await;
    b.shutdown().await;
}
