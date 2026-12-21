//! Two devices of one account find each other and share contacts (PROTOCOL §4.7, §7.1), with
//! envelopes carried by hand.

use veasna_core::{ContactState, Core, Event, Store};

const T0: i64 = 1_767_225_600_000;

fn store() -> Store {
    Store::open(":memory:", &[7; 32]).expect("store")
}

/// Delivers what `from` queued for `to`'s device, and what it left in the own relay mailbox.
fn carry(from: &mut Core, to: &mut Core, now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    let take = |to: &mut Core, e: &veasna_proto::envelope::Envelope, events: &mut Vec<Event>| match to
        .receive(e, now)
        .expect("receive")
    {
        Event::Duplicate | Event::Ignored | Event::ProfileChanged { .. } => {}
        ev => events.push(ev),
    };
    for o in from.due(now).expect("due") {
        let mut ids = Vec::new();
        for e in &o.envelopes {
            if o.device_sign_pub == to.cert().device_sign_pub {
                take(to, e, &mut events);
                ids.push(e.id.clone());
            }
        }
        from.delivered(&o.device_sign_pub, &ids).expect("delivered");
    }
    if from.root() == to.root() {
        let mail = from.own_mail_due().expect("own mail");
        for e in &mail {
            take(to, e, &mut events);
        }
        let ids: Vec<String> = mail.iter().map(|e| e.id.clone()).collect();
        from.own_mailed(&ids, now).expect("mailed");
    }
    events
}

fn friends(a: &mut Core, b: &mut Core, now: i64) {
    let link = b.card_link("https://relay.example.org/", &[], now).expect("link");
    a.add_contact(&link, "hi", now).expect("add");
    carry(a, b, now + 1);
    b.accept_contact(&a.root(), now + 2).expect("accept");
    carry(b, a, now + 3);
    carry(a, b, now + 4);
}

#[test]
fn a_restored_device_gets_contacts_and_can_write_to_them() {
    let mut a1 = Core::create(store(), "Alice", T0).expect("a1");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    friends(&mut a1, &mut bob, T0);
    assert_eq!(a1.contacts().expect("c")[0].state, ContactState::Approved);

    // A second device from the 24 words. It knows nobody yet.
    let mut a2 = Core::restore(store(), &a1.phrase(), "Alice", T0 + 100).expect("a2");
    assert_eq!(a2.root(), a1.root());
    assert!(a2.contacts().expect("c").is_empty());
    assert_eq!(a2.own_devices(T0 + 100).expect("d").len(), 1);

    // The new device announces itself in the own mailbox; the first one learns it.
    assert!(a2.announce_self(T0 + 101).expect("announce"));
    assert!(!a2.announce_self(T0 + 102).expect("not again"), "once per 6 hours");
    let ev = carry(&mut a2, &mut a1, T0 + 103);
    assert!(matches!(&ev[..], [Event::DevicesChanged { .. }]), "{ev:?}");
    let devs = a1.own_devices(T0 + 103).expect("d");
    assert_eq!(devs.len(), 2);
    assert!(devs[0].this && !devs[1].this);

    // The first device sends its contacts, sealed to both devices and the account-sync key.
    assert!(a1.sync_contacts(T0 + 104).expect("sync"));
    assert!(!a1.sync_contacts(T0 + 105).expect("nothing new"));
    let ev = carry(&mut a1, &mut a2, T0 + 106);
    assert!(ev.contains(&Event::ContactsChanged), "{ev:?}");
    let c = a2.contacts().expect("c");
    assert_eq!((c.len(), c[0].name.as_str(), c[0].state), (1, "Bob", ContactState::Approved));
    assert_eq!(a2.own_devices(T0 + 106).expect("d").len(), 2, "learned from the signed note");
    // What it just took needs no snapshot from it.
    assert!(!a2.sync_contacts(T0 + 107).expect("no echo"));

    // It can write to Bob at once, and Bob takes it from the new device.
    a2.send_text(&bob.root(), "from my laptop", None, T0 + 108).expect("send");
    let ev = carry(&mut a2, &mut bob, T0 + 109);
    assert!(ev.iter().any(|e| matches!(e, Event::MessageAdded { .. })), "{ev:?}");
    assert_eq!(bob.messages(&a1.root(), 10).expect("m")[0].text, "from my laptop");
    // Its copy for the first device shows there as sent by us.
    carry(&mut a2, &mut a1, T0 + 110);
    let mine = a1.messages(&bob.root(), 10).expect("m");
    assert!(mine.iter().any(|m| m.outgoing && m.text == "from my laptop"));

    // Bob learns the new device from its announcement too, so he can write to it.
    assert!(a2.announce_self(T0 + 111).expect("tell bob"));
    let ev = carry(&mut a2, &mut bob, T0 + 112);
    assert!(ev.is_empty() || matches!(&ev[..], [Event::DevicesChanged { .. }]), "{ev:?}");
    bob.send_text(&a1.root(), "hi both", None, T0 + 113).expect("bob writes");
    let e2 = carry(&mut bob, &mut a2, T0 + 114);
    assert!(e2.iter().any(|e| matches!(e, Event::MessageAdded { .. })), "{e2:?}");

    // Blocking on one device blocks on the other.
    a2.block(&bob.root(), T0 + 200).expect("block");
    assert!(a2.sync_contacts(T0 + 201).expect("sync"));
    let ev = carry(&mut a2, &mut a1, T0 + 202);
    assert!(ev.contains(&Event::ContactsChanged), "{ev:?}");
    assert_eq!(a1.contacts().expect("c")[0].state, ContactState::Blocked);
}

#[test]
fn snapshots_from_strangers_and_the_future_are_ignored() {
    let mut a1 = Core::create(store(), "Alice", T0).expect("a1");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    let mut eve = Core::create(store(), "Eve", T0).expect("eve");
    friends(&mut a1, &mut bob, T0);
    friends(&mut eve, &mut bob, T0);
    // Eve's own snapshot can't reach Alice: it is sealed to Eve's devices only.
    assert!(eve.sync_contacts(T0 + 10).expect("eve sync"));
    let mail = eve.own_mail_due().expect("mail");
    assert!(mail.iter().all(|e| a1.receive(e, T0 + 11).is_err()));

    // A note from Alice's other device dated an hour ahead changes nothing.
    let mut a2 = Core::restore(store(), &a1.phrase(), "Alice", T0).expect("a2");
    a2.announce_self(T0 + 1).expect("announce");
    carry(&mut a2, &mut a1, T0 + 2);
    let link = bob.card_link("https://relay.example.org/", &[], T0).expect("link");
    a2.add_contact(&link, "hi", T0 + 3_600_000).expect("add");
    a2.block(&bob.root(), T0 + 3_600_000).expect("block in the future");
    a2.sync_contacts(T0 + 3_600_000).expect("sync");
    carry(&mut a2, &mut a1, T0 + 20);
    assert_eq!(a1.contacts().expect("c")[0].state, ContactState::Approved);
}

#[test]
fn a_new_device_gets_the_history_and_files() {
    let mut a1 = Core::create(store(), "Alice", T0).expect("a1");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    friends(&mut a1, &mut bob, T0);
    a1.send_text(&bob.root(), "one", None, T0 + 10).expect("send");
    a1.send_file(&bob.root(), b"hello file", "note.txt", "", T0 + 11).expect("file");
    carry(&mut a1, &mut bob, T0 + 12);
    bob.send_text(&a1.root(), "two", None, T0 + 13).expect("reply");
    carry(&mut bob, &mut a1, T0 + 14);
    assert_eq!(a1.messages(&bob.root(), 10).expect("m").len(), 3);

    let mut a2 = Core::restore(store(), &a1.phrase(), "Alice", T0 + 100).expect("a2");
    a2.announce_self(T0 + 101).expect("announce");
    carry(&mut a2, &mut a1, T0 + 102);
    a1.sync_contacts(T0 + 103).expect("sync");
    carry(&mut a1, &mut a2, T0 + 104);
    let a2_cert = a2.cert().clone();
    let a1_cert = a1.cert().clone();

    // §7.2: a2 offers what it has, a1 answers with what a2 lacks, rewrapped for it.
    let offer = a2.sync_offer(0).expect("offer");
    assert_eq!(offer.len(), 1);
    let (give, want) = a1.sync_answer(&offer, 0, &a2_cert).expect("answer");
    assert!(want.is_empty() || want.iter().all(|w| !give.iter().any(|g| &g.id == w)));
    let (n, events) = a2.take_history(&give, T0 + 105);
    assert!(n >= 3, "{n} {events:?}");
    let got = a2.messages(&bob.root(), 10).expect("m");
    let texts: Vec<(&str, bool)> = got.iter().map(|m| (m.text.as_str(), m.outgoing)).collect();
    assert!(texts.contains(&("one", true)) && texts.contains(&("two", false)), "{texts:?}");

    // The file comes by fetch_blobs.
    let missing = a2.missing_blobs().expect("missing");
    assert_eq!(missing.len(), 1);
    let data = a1.blob(&missing[0].sha256_hex).expect("b").expect("held");
    a2.store_blob(&missing[0].sha256_hex, &data, T0 + 106).expect("store");
    assert!(a2.missing_blobs().expect("none").is_empty());

    // Nothing left either way, and a stranger's device gets nothing.
    let (give, want) = a1.sync_answer(&a2.sync_offer(0).expect("o"), 0, &a2_cert).expect("again");
    assert!(give.is_empty() && want.is_empty());
    assert!(bob.sync_answer(&offer, 0, &a1_cert).is_err());
}

#[test]
fn a_linked_device_joins_the_account_and_gets_contacts() {
    use veasna_proto::identity::DeviceKeys;
    use veasna_proto::link::LinkRequest;
    let mut a1 = Core::create(store(), "Alice", T0).expect("a1");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    friends(&mut a1, &mut bob, T0);

    // §8: the new device sends its keys; a1 approves and grants the account.
    let dev = DeviceKeys::generate();
    let req = LinkRequest::new(&dev.sign_public(), &dev.enc_public(), "Laptop", "test");
    let grant = a1.grant_link(&req, T0 + 100).expect("grant");
    assert_eq!(a1.own_devices(T0 + 100).expect("devices").len(), 2, "a1 trusts it at once");

    // A grant for other keys is refused.
    assert!(Core::from_link(store(), &grant, DeviceKeys::generate(), T0 + 101).is_err());
    let mut a2 = Core::from_link(store(), &grant, dev, T0 + 101).expect("linked");
    assert_eq!(a2.root(), a1.root());
    assert_eq!(a2.name(), "Alice");

    // Then §4.7 and §7.1 do the rest.
    a2.announce_self(T0 + 102).expect("announce");
    carry(&mut a2, &mut a1, T0 + 103);
    a1.sync_contacts(T0 + 104).expect("sync");
    carry(&mut a1, &mut a2, T0 + 105);
    let c = a2.contacts().expect("contacts");
    assert!(
        c.iter().any(|c| c.root_hex == hex::encode(bob.root()) && c.state == ContactState::Approved),
        "{c:?}"
    );
}

#[test]
fn endorsements_wait_three_days_and_reach_the_subject_and_own_devices() {
    use veasna_core::EndorseState;
    use veasna_proto::body::EndorsementNote;
    use veasna_proto::identity::{RootKey, phrase_to_seed};
    use veasna_proto::rep::Endorsement;
    let mut alice = Core::create(store(), "Alice", T0).expect("alice");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    assert_eq!(bob.endorse_state(&alice.root(), T0).expect("s"), EndorseState::NotContact);
    friends(&mut alice, &mut bob, T0);
    assert!(matches!(bob.endorse_state(&alice.root(), T0 + 10).expect("s"), EndorseState::TooSoon { .. }));
    let later = T0 + 3 * 86_400_000 + 10;
    assert_eq!(bob.endorse_state(&alice.root(), later).expect("s"), EndorseState::NeedTrusted);
    assert!(bob.prepare_endorsement(&alice.root(), "", later).is_err());

    // Once a relay took it (the relay checks Bob's standing), Alice and Bob's other device get it.
    let mut bob2 = Core::restore(store(), &bob.phrase(), "Bob", later).expect("bob2");
    bob2.announce_self(later).expect("announce");
    carry(&mut bob2, &mut bob, later + 1);
    bob.sync_contacts(later + 1).expect("sync");
    carry(&mut bob, &mut bob2, later + 1);
    friends_known(&mut bob2, &alice);
    let bob_root = RootKey::from_seed(&phrase_to_seed(&bob.phrase()).expect("seed"));
    let e = Endorsement::sign(&bob_root, &alice.root(), later as u64, "met in person").expect("sign");
    let note = EndorsementNote { e: hex::encode(&e.raw), stamp: None, badges: None };
    bob.endorsement_taken(&note, later + 2).expect("taken");
    assert_eq!(bob.endorse_state(&alice.root(), later + 3).expect("s"), EndorseState::Done);
    carry(&mut bob, &mut alice, later + 4);
    let got = alice.endorsements_received().expect("received");
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].endorser_hex.as_str(), got[0].reason.as_str()),
        (hex::encode(bob.root()).as_str(), "met in person")
    );
    carry(&mut bob, &mut bob2, later + 5);
    assert_eq!(bob2.endorse_state(&alice.root(), later + 6).expect("s"), EndorseState::Done);
}

/// Bob's second device learns Alice from the contact snapshot.
fn friends_known(b2: &mut Core, alice: &Core) {
    let c = b2.contacts().expect("contacts");
    assert!(c.iter().any(|c| c.root_hex == hex::encode(alice.root())), "{c:?}");
}

#[test]
fn an_unblock_reaches_the_other_devices_and_a_new_request_can_follow() {
    let mut a1 = Core::create(store(), "Alice", T0).expect("a1");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    friends(&mut a1, &mut bob, T0);
    let mut a2 = Core::restore(store(), &a1.phrase(), "Alice", T0 + 10).expect("a2");
    a2.announce_self(T0 + 10).expect("announce");
    carry(&mut a2, &mut a1, T0 + 11);
    a1.sync_contacts(T0 + 12).expect("sync");
    carry(&mut a1, &mut a2, T0 + 13);

    a1.block(&bob.root(), T0 + 100).expect("block");
    a1.sync_contacts(T0 + 101).expect("sync");
    carry(&mut a1, &mut a2, T0 + 102);
    assert_eq!(a2.contacts().expect("c")[0].state, ContactState::Blocked);

    assert!(a1.unblock(&alice_unknown(), T0 + 150).is_err(), "only blocked people");
    a1.unblock(&bob.root(), T0 + 200).expect("unblock");
    assert!(a1.contacts().expect("c").is_empty());
    assert!(a1.sync_contacts(T0 + 201).expect("sync"));
    carry(&mut a1, &mut a2, T0 + 202);
    assert!(a2.contacts().expect("c").is_empty(), "unblocked on the other device too");

    // Bob may ask again.
    let link = bob.card_link("https://relay.example.org/", &[], T0 + 400).expect("link");
    a1.add_contact(&link, "hi again", T0 + 400).expect("add again");
    assert_eq!(a1.contacts().expect("c")[0].state, ContactState::RequestedOut);
}

fn alice_unknown() -> veasna_proto::identity::PublicKey {
    [9u8; 32]
}

#[test]
fn search_finds_text_and_file_names_across_chats() {
    let mut alice = Core::create(store(), "Alice", T0).expect("alice");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    let mut carol = Core::create(store(), "Carol", T0).expect("carol");
    friends(&mut alice, &mut bob, T0);
    friends(&mut alice, &mut carol, T0 + 10);
    alice.send_text(&bob.root(), "Lunch at the Angkor café?", None, T0 + 100).expect("send");
    alice.send_text(&carol.root(), "angkor photos coming", None, T0 + 200).expect("send");
    alice.send_file(&carol.root(), b"jpeg", "Angkor-sunrise.jpg", "image/jpeg", T0 + 300).expect("file");
    let gone = alice.send_text(&bob.root(), "angkor typo", None, T0 + 400).expect("send");
    alice.delete_message(&bob.root(), &gone.env_id, T0 + 401).expect("delete");
    let hits = alice.search("ANGKOR", 10).expect("search");
    let texts: Vec<(&str, &str)> = hits.iter().map(|h| (h.name.as_str(), h.message.text.as_str())).collect();
    assert_eq!(hits.len(), 3, "{texts:?}");
    assert_eq!(hits[0].message.file.as_ref().map(|f| f.file_name.as_str()), Some("Angkor-sunrise.jpg"));
    assert_eq!(hits[2].message.text, "Lunch at the Angkor café?");
    assert_eq!(hits[2].root_hex, hex::encode(bob.root()));
    assert!(alice.search("a", 10).expect("short").is_empty());
}

#[test]
fn relay_admin_access_reaches_the_other_own_device() {
    use veasna_core::relay_admin::LinkedRelay;
    use veasna_proto::relay_admin::AdminShare;
    let mut a1 = Core::create(store(), "Alice", T0).expect("a1");
    let mut a2 = Core::restore(store(), &a1.phrase(), "Alice", T0 + 100).expect("a2");
    a2.announce_self(T0 + 101).expect("announce");
    carry(&mut a2, &mut a1, T0 + 102);
    a1.announce_self(T0 + 103).expect("announce");
    carry(&mut a1, &mut a2, T0 + 104);

    // Nothing to share before a relay is linked.
    assert!(a1.relay_admin_shares_due(T0 + 105).expect("due").is_empty());
    let url = "https://relay.example.org/relay";
    a1.link_relay(&LinkedRelay {
        relay_url: url.into(),
        relay_id: [9; 32],
        label: "laptop".into(),
        added_ms: T0 + 105,
        version: String::new(),
    })
    .expect("link");
    let due = a1.relay_admin_shares_due(T0 + 106).expect("due");
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].1, a2.cert().device_sign_pub);
    a1.relay_admin_invited(url, &due[0].1, T0 + 106).expect("invited");
    assert!(a1.relay_admin_shares_due(T0 + 107).expect("due").is_empty(), "waits before asking again");
    // Each invite doubles the wait (1 h, 2 h …), so a device that never redeems is rarely asked.
    use veasna_core::relay_admin::{SHARE_RETRY_MS, share_wait};
    assert!(!a1.relay_admin_shares_due(T0 + 106 + SHARE_RETRY_MS).expect("due").is_empty());
    a1.relay_admin_invited(url, &due[0].1, T0 + 106 + SHARE_RETRY_MS).expect("invited");
    assert!(a1.relay_admin_shares_due(T0 + 107 + SHARE_RETRY_MS * 2).expect("due").is_empty());
    assert!(!a1.relay_admin_shares_due(T0 + 106 + SHARE_RETRY_MS * 3).expect("due").is_empty());
    assert_eq!(
        [0, 1, 2, 6, 99].map(share_wait),
        [SHARE_RETRY_MS / 4, SHARE_RETRY_MS, 2 * SHARE_RETRY_MS, 24 * SHARE_RETRY_MS, 24 * SHARE_RETRY_MS]
    );

    // The invite reaches the other device, which queues it for the node to redeem.
    let link = format!(
        "veasna://relay-admin?relay={url}&id={}&code={}",
        hex::encode([9u8; 32]),
        hex::encode([5u8; 32])
    );
    let share = AdminShare { device: hex::encode(a2.cert().device_sign_pub), link: link.clone() };
    a1.send_relay_admin_shares(vec![share], T0 + 108).expect("share");
    let ev = carry(&mut a1, &mut a2, T0 + 109);
    assert!(ev.contains(&Event::RelayAdminInvited), "{ev:?}");
    assert_eq!(a2.relay_admin_inbox(T0 + 110).expect("inbox"), vec![(link.clone(), url.to_string())]);
    // a2 knows a1 is an admin already, so it never invites it back.
    a2.link_relay(&LinkedRelay {
        relay_url: url.into(),
        relay_id: [9; 32],
        label: "phone".into(),
        added_ms: T0 + 111,
        version: String::new(),
    })
    .expect("link");
    a2.relay_admin_inbox_remove(&link).expect("remove");
    assert!(a2.relay_admin_shares_due(T0 + 112).expect("due").is_empty());

    // a2 says it's done: a1 stops inviting it, even after the retry wait.
    a2.send_relay_admin_done(vec![url.into()], T0 + 113).expect("done");
    carry(&mut a2, &mut a1, T0 + 114);
    let later = T0 + 114 + 30 * SHARE_RETRY_MS;
    assert!(a1.relay_admin_shares_due(later).expect("due").is_empty());

    // An invite for another device is not taken; inbox entries expire after an hour.
    let other = AdminShare { device: hex::encode([1u8; 32]), link };
    a1.send_relay_admin_shares(vec![other], T0 + 115).expect("share");
    carry(&mut a1, &mut a2, T0 + 116);
    assert!(a2.relay_admin_inbox(T0 + 117).expect("inbox").is_empty());
}

#[test]
fn the_delivered_tick_reaches_every_own_device() {
    // Alice writes from her laptop; Bob's device reports it delivered. Her phone, which only has
    // the copy, shows the tick too, and nothing bounces back and forth after it.
    let mut a1 = Core::create(store(), "Alice", T0).expect("a1");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    friends(&mut a1, &mut bob, T0);
    let mut a2 = Core::restore(store(), &a1.phrase(), "Alice", T0 + 100).expect("a2");
    a2.announce_self(T0 + 101).expect("announce");
    carry(&mut a2, &mut a1, T0 + 102);
    a1.sync_contacts(T0 + 103).expect("sync");
    carry(&mut a1, &mut a2, T0 + 104);
    a2.announce_self(T0 + 7 * 3_600_000).expect("tell bob");
    carry(&mut a2, &mut bob, T0 + 7 * 3_600_000 + 1);
    let t = T0 + 7 * 3_600_000 + 10;

    a2.send_text(&bob.root(), "from my laptop", None, t).expect("send");
    let to_bob: Vec<_> = a2.due(t + 1).expect("due").into_iter().filter(|o| o.root == bob.root()).collect();
    let env = to_bob[0].envelopes[0].clone();
    assert!(matches!(bob.receive(&env, t + 2).expect("rx"), Event::MessageAdded { .. }));
    carry(&mut a2, &mut a1, t + 3);
    let copy = a1.messages(&bob.root(), 10).expect("m");
    let copy = copy.iter().find(|m| m.text == "from my laptop").expect("copy on the phone");
    assert!(copy.outgoing && !copy.delivered);

    // Clear what is still queued, so the loop check below sees only what the report causes.
    for c in [&mut a1, &mut a2] {
        for o in c.due(t + 3).expect("due") {
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            c.delivered(&o.device_sign_pub, &ids).expect("ack");
        }
        let ids: Vec<String> = c.own_mail_due().expect("own").iter().map(|e| e.id.clone()).collect();
        c.own_mailed(&ids, t + 3).expect("mailed");
    }

    // Bob's device reports it (as it does after a push or a mailbox fetch).
    bob.report_delivered(&a1.root(), &[(env.id.clone(), env.random_id)], "direct P2P", "Bob's phone", t + 4)
        .expect("report");
    let mut to_a1 = Vec::new();
    let mut to_a2 = Vec::new();
    for o in bob.due(t + 5).expect("due") {
        if o.device_sign_pub == a1.cert().device_sign_pub {
            to_a1.extend(o.envelopes);
        } else if o.device_sign_pub == a2.cert().device_sign_pub {
            to_a2.extend(o.envelopes);
        }
    }
    assert!(!to_a1.is_empty(), "the report goes to the phone too");
    assert!(!to_a2.is_empty(), "and to the laptop that wrote it");
    let ev: Vec<_> = to_a1.iter().map(|e| a1.receive(e, t + 6).expect("rx")).collect();
    assert!(ev.iter().any(|e| matches!(e, Event::MessageUpdated { .. })), "{ev:?}");
    for e in &to_a2 {
        a2.receive(e, t + 6).expect("rx");
    }
    let m1 = a1.messages(&bob.root(), 10).expect("m");
    assert!(m1.iter().find(|m| m.text == "from my laptop").expect("m").delivered, "phone shows the tick");
    let m2 = a2.messages(&bob.root(), 10).expect("m");
    assert!(m2.iter().find(|m| m.text == "from my laptop").expect("m").delivered, "laptop shows the tick");

    // Loop check: taking a report sends nothing new to anyone, so nothing comes back.
    for c in [&mut a1, &mut a2] {
        let due = c.due(t + 7).expect("due");
        assert!(
            due.iter().all(|o| o.envelopes.is_empty()),
            "a report starts no traffic: {:?}",
            due.iter().map(|o| (hex::encode(o.root), o.envelopes.len())).collect::<Vec<_>>()
        );
        assert!(c.own_mail_due().expect("own").is_empty());
    }
}

#[test]
fn wallpaper_follows_only_the_owner_and_reset_survives_replay() {
    let mut a = Core::create(store(), "A", T0).expect("wallpaper fixture");
    let mut b = Core::restore(store(), &a.phrase(), "B", T0 + 1).expect("wallpaper fixture");
    let peer = Core::create(store(), "C", T0).expect("wallpaper fixture").root();
    a.set_wallpaper(&peer, "ocean", T0 + 2).expect("wallpaper fixture");
    let old = a.own_mail_due().expect("wallpaper fixture");
    assert!(a.set_wallpaper(&peer, "jpeg:invalid", T0 + 3).is_err());
    carry(&mut a, &mut b, T0 + 4);
    assert_eq!(b.wallpaper(&peer).expect("wallpaper fixture"), "ocean");
    assert!(b.own_mail_due().expect("wallpaper fixture").is_empty());
    b.set_wallpaper(&peer, "default", T0 + 5).expect("wallpaper fixture");
    carry(&mut b, &mut a, T0 + 6);
    assert_eq!(a.wallpaper(&peer).expect("wallpaper fixture"), "default");
    for env in old {
        b.receive(&env, T0 + 7).expect("wallpaper fixture");
    }
    assert_eq!(b.wallpaper(&peer).expect("wallpaper fixture"), "default");
}

/// PROTOCOL §7.1.2: a mute made on one device reaches the other through the contact snapshot,
/// the unmute follows back, and nothing bounces: a taken mute never sends a snapshot of its own.
#[test]
fn a_chat_mute_follows_the_account_and_never_bounces() {
    let mut a1 = Core::create(store(), "Alice", T0).expect("a1");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    friends(&mut a1, &mut bob, T0);
    let mut a2 = Core::restore(store(), &a1.phrase(), "Alice", T0 + 100).expect("a2");
    assert!(a2.announce_self(T0 + 101).expect("announce"));
    carry(&mut a2, &mut a1, T0 + 102);
    assert!(a1.sync_contacts(T0 + 103).expect("sync"));
    carry(&mut a1, &mut a2, T0 + 104);
    assert!(!a2.sync_contacts(T0 + 105).expect("no echo"));

    let chat = bob.root();
    let hour = T0 + 3_600_000;
    a1.set_mute(&chat, Some(hour), T0 + 110).expect("mute");
    assert_eq!(a1.contacts().expect("c")[0].muted_until_ms, hour);
    assert!(a1.sync_contacts(T0 + 111).expect("the mute goes out"));
    assert!(!a1.sync_contacts(T0 + 112).expect("once"));
    let ev = carry(&mut a1, &mut a2, T0 + 113);
    assert!(ev.contains(&Event::ContactsChanged), "{ev:?}");
    assert!(a2.is_muted(&chat, T0 + 114).expect("muted on the laptop"));
    assert!(!a2.sync_contacts(T0 + 115).expect("taking it sends nothing back"));

    a2.set_mute(&chat, None, T0 + 120).expect("unmute");
    assert!(a2.sync_contacts(T0 + 121).expect("the unmute goes out"));
    carry(&mut a2, &mut a1, T0 + 122);
    assert!(!a1.is_muted(&chat, T0 + 123).expect("unmuted on the phone"));
    assert!(!a1.sync_contacts(T0 + 124).expect("and it settles"));
    assert!(carry(&mut a1, &mut a2, T0 + 125).is_empty());
}
