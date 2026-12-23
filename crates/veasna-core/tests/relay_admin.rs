//! Relay admin through a real veasna-relay (PROTOCOL §9.7). Runs only when given a relay and a
//! fresh invite made on its host:
//!
//! ```text
//! VEASNA_TEST_RELAY=http://127.0.0.1:3399 VEASNA_TEST_RELAY_ID=<endpoint id hex> \
//! VEASNA_TEST_ADMIN_LINK="$(veasna-relay -c relay.toml admin invite --no-qr | head -1)" \
//!   cargo test --test relay_admin
//! ```

use veasna_core::net::{NetConfig, Node};
use veasna_core::{Core, Store};
use veasna_proto::mailbox::MailboxAddr;
use veasna_proto::relay_admin::action;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64
}

#[tokio::test(flavor = "multi_thread")]
async fn link_read_act_unlink() {
    let (Ok(url), Ok(id), Ok(link)) = (
        std::env::var("VEASNA_TEST_RELAY"),
        std::env::var("VEASNA_TEST_RELAY_ID"),
        std::env::var("VEASNA_TEST_ADMIN_LINK"),
    ) else {
        eprintln!("skipped: set VEASNA_TEST_RELAY, VEASNA_TEST_RELAY_ID and VEASNA_TEST_ADMIN_LINK");
        return;
    };
    // Bob keeps a mailbox on the relay, so usage has a row.
    let m = MailboxAddr { relay_url: url.clone(), endpoint_id_hex: id };
    let cfg = NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        mailboxes: vec![m],
        device_name: "test".into(),
        own_relays_only: true,
        ..NetConfig::default()
    };
    let bob = Node::start(
        Core::create(Store::open(":memory:", &[2; 32]).expect("s"), "Bob", now()).expect("b"),
        cfg,
    )
    .await
    .expect("bob");
    // An admin with no relays of its own: admin calls reach any relay.
    let admin = Node::start(
        Core::create(Store::open(":memory:", &[3; 32]).expect("s"), "Owner", now()).expect("a"),
        NetConfig {
            bind: Some("127.0.0.1:0".parse().expect("addr")),
            own_relays_only: true,
            ..NetConfig::default()
        },
    )
    .await
    .expect("admin");

    let r = admin.relay_admin_link(&link, "Test laptop").await.expect("link");
    let relay = r.relay_url.clone();
    assert_eq!(admin.relay_admin_relays().len(), 1);
    assert!(admin.relay_admin_link(&link, "again").await.is_err(), "an invite works once");

    let bob_root = hex::encode(bob.core().root());
    let mut row = None;
    for _ in 0..40 {
        let (_, rows) = admin.relay_admin_usage(&relay, "registered", 0, 200).await.expect("usage");
        row = rows.into_iter().find(|u| u.root == bob_root);
        if row.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    let row = row.expect("Bob's mailbox in usage");
    assert!(row.secured && row.max_mail > 0);

    let (stats, history) = admin.relay_admin_stats(&relay, "day").await.expect("stats");
    assert!(!stats.version.is_empty() && stats.mailbox.is_some());
    let _ = history;
    let done =
        admin.relay_admin_action(&relay, action::CLEAR_MAILBOX, &row.mailbox, "").await.expect("clear");
    assert_eq!(done.changed, row.mail);
    let inv = admin.relay_admin_action(&relay, action::INVITE, "", "Phone").await.expect("invite");
    assert!(inv.invite.starts_with("veasna://relay-admin?"));
    let audit = admin.relay_admin_audit(&relay, 20, None).await.expect("audit");
    assert!(audit.iter().any(|e| e.action == "clear_mailbox"));
    let (admins, _) = admin.relay_admin_admins(&relay).await.expect("admins");
    assert!(admins.iter().any(|a| a.you && a.label == "Test laptop"));

    admin.relay_admin_unlink(&relay).await.expect("unlink");
    assert!(admin.relay_admin_relays().is_empty());
    // Linked again from the database by hand would no longer work: the relay revoked us.
    admin.core().link_relay(&r).expect("relink row");
    let e = admin.relay_admin_stats(&relay, "none").await.expect_err("revoked");
    assert!(e.to_string().contains("no longer an admin"), "{e}");
}
