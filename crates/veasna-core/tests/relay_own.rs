//! Own-device notes through a real veasna-relay (PROTOCOL §7.1, §9.2). Runs only when one is
//! given, like `relay_mailbox.rs`:
//!
//! ```text
//! VEASNA_TEST_RELAY=http://127.0.0.1:3399 VEASNA_TEST_RELAY_ID=<endpoint id hex> cargo test --test relay_own
//! ```
//!
//! A wallpaper choice (§7.1.1) is what travels here: it is small, and a device that was away
//! must still find it.

use std::time::Duration;
use veasna_core::net::{NetConfig, Node};
use veasna_core::{Core, Store};
use veasna_proto::identity::{DeviceKeys, PublicKey};
use veasna_proto::link::LinkRequest;
use veasna_proto::mailbox::MailboxAddr;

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

fn store(key: u8) -> Store {
    Store::open(":memory:", &[key; 32]).expect("store")
}

/// Waits up to a minute for something the devices do through the relay. `what` names it.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = tokio::time::Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(tokio::time::Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wallpaper_choice_follows_the_other_devices_through_the_relay() {
    let Some(m) = relay() else {
        eprintln!("skipped: set VEASNA_TEST_RELAY and VEASNA_TEST_RELAY_ID");
        return;
    };

    // The first device of an account, online, with the relay as its mailbox.
    let a = Node::start(Core::create(store(1), "Alice", now()).expect("device 1"), cfg(&m))
        .await
        .expect("device 1 online");

    // A second device joins the way the app does it (§8), then stays away for now.
    let dev = DeviceKeys::generate();
    let request = LinkRequest::new(&dev.sign_public(), &dev.enc_public(), "Laptop", "test");
    let grant = a.core().grant_link(&request, now()).expect("grant");
    let b_core = Core::from_link(store(2), &grant, dev, now()).expect("device 2");
    assert_eq!(b_core.root(), a.core().root(), "the same account");

    // A chat to make a choice for.
    let chat: PublicKey = Core::create(store(3), "Sam", now()).expect("chat").root();
    assert_eq!(a.core().wallpaper(&chat).expect("wallpaper"), "default", "nothing chosen yet");

    // §7.1.1: the choice is queued for the account's own mailbox (§9.2) and shown here at once.
    a.core().set_wallpaper(&chat, "ocean", now()).expect("choice on device 1");
    assert_eq!(a.core().wallpaper(&chat).expect("wallpaper"), "ocean");
    a.kick();
    until("device 1 to leave its note in the mailbox", || {
        a.core().own_mail_due().expect("own mail").is_empty()
    })
    .await;

    // The second device comes online for the first time and finds the choice, through the relay.
    let b = Node::start(b_core, cfg(&m)).await.expect("device 2 online");
    b.kick();
    until("device 2 to find the choice", || b.core().wallpaper(&chat).expect("wallpaper") == "ocean").await;
    assert_eq!(b.core().wallpaper(&chat).expect("wallpaper"), "ocean");
    assert!(b.core().own_mail_due().expect("own mail").is_empty(), "it did not answer with anything");

    // A change there follows back to the first device, both while online.
    b.core().set_wallpaper(&chat, "none", now()).expect("change on device 2");
    b.kick();
    until("device 1 to follow the change", || a.core().wallpaper(&chat).expect("wallpaper") == "none").await;

    // "Use default" on the other device ends the chat's own choice everywhere.
    a.core().set_wallpaper(&chat, "default", now()).expect("back to default on device 1");
    a.kick();
    until("device 2 to see the reset", || b.core().wallpaper(&chat).expect("wallpaper") == "default").await;

    // §7.1.1: the last choice wins whichever device made it, and both end the same.
    b.core().set_wallpaper(&chat, "forest", now()).expect("a new choice on device 2");
    b.kick();
    until("device 1 to follow the new choice", || a.core().wallpaper(&chat).expect("wallpaper") == "forest")
        .await;
    assert_eq!(
        (a.core().wallpaper(&chat).expect("wallpaper"), b.core().wallpaper(&chat).expect("wallpaper")),
        ("forest".to_string(), "forest".to_string()),
        "both devices show one choice"
    );
}
