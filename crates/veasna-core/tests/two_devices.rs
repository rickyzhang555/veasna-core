//! Two accounts talk with envelopes carried by hand: the engine without a network.

use veasna_core::{ContactState, Core, Error, Event, Store};

const T0: i64 = 1_767_225_600_000;

fn core(name: &str) -> Core {
    Core::create(Store::open(":memory:", &[7; 32]).expect("store"), name, T0).expect("account")
}

/// Delivers everything due from `from` to `to`; returns the events.
fn carry(from: &mut Core, to: &mut Core, now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    for o in from.due(now).expect("due") {
        let mut ids = Vec::new();
        for e in &o.envelopes {
            if o.device_sign_pub == to.cert().device_sign_pub {
                // The profile a new contact sends with its accept (§4.6) is not what these test.
                match to.receive(e, now).expect("receive") {
                    Event::ProfileChanged { .. } => {}
                    ev => events.push(ev),
                }
                ids.push(e.id.clone());
            }
        }
        from.delivered(&o.device_sign_pub, &ids).expect("delivered");
    }
    events
}

#[test]
fn add_accept_chat_edit_react_delete() {
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let link = b.card_link("https://relay.example.org/", &[], T0).expect("link");
    let b_root = a.add_contact(&link, "Hi, it's Alice", T0).expect("add");
    assert_eq!(b_root, b.root());
    assert_eq!(
        a.send_text(&b_root, "too early", None, T0).err().map(|e| e.to_string()),
        Some(Error::NotAContact.to_string())
    );

    let ev = carry(&mut a, &mut b, T0 + 1);
    assert!(
        matches!(&ev[..], [Event::ContactRequest { name, note, .. }] if name == "Alice" && note == "Hi, it's Alice")
    );
    assert_eq!(b.contacts().expect("c")[0].state, ContactState::RequestedIn);
    b.accept_contact(&a.root(), T0 + 2).expect("accept");
    let ev = carry(&mut b, &mut a, T0 + 3);
    assert!(matches!(&ev[..], [Event::ContactAccepted { .. }]));
    assert_eq!(a.contacts().expect("c")[0].state, ContactState::Approved);
    assert_eq!(a.contacts().expect("c")[0].safety_number, b.contacts().expect("c")[0].safety_number);

    let m = a.send_text(&b_root, "Hello Bob", None, T0 + 4).expect("send");
    assert!(!m.delivered);
    let ev = carry(&mut a, &mut b, T0 + 5);
    assert!(matches!(&ev[..], [Event::MessageAdded { .. }]));
    assert!(a.messages(&b_root, 10).expect("m")[0].delivered);
    let got = b.messages(&a.root(), 10).expect("m");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].text, "Hello Bob");
    assert!(!got[0].outgoing);

    // The apps name the answered message by its local id; the wire carries its random_id
    // (PROTOCOL §4.5), and each side shows the quote by its own local id.
    b.send_text(&a.root(), "Hi Alice", Some(got[0].id), T0 + 6).expect("reply");
    assert_eq!(b.messages(&a.root(), 10).expect("m")[1].reply_to_id, Some(got[0].id));
    b.react(&a.root(), &got[0].env_id, "👍", T0 + 7).expect("react");
    carry(&mut b, &mut a, T0 + 8);
    let mine = a.messages(&b_root, 10).expect("m");
    assert_eq!(mine.len(), 2);
    assert_eq!(mine[0].reactions, vec![("👍".to_string(), hex::encode(b.root()))]);
    assert_eq!(mine[1].reply_to_id, Some(mine[0].id));

    a.edit_text(&b_root, &m.env_id, "Hello, Bob!", T0 + 9).expect("edit");
    carry(&mut a, &mut b, T0 + 10);
    let got = b.messages(&a.root(), 10).expect("m");
    assert_eq!((got[0].text.as_str(), got[0].edited), ("Hello, Bob!", true));
    // Bob cannot edit Alice's message.
    b.edit_text(&a.root(), &m.env_id, "forged", T0 + 11).expect("sent");
    carry(&mut b, &mut a, T0 + 12);
    assert_eq!(a.messages(&b_root, 10).expect("m")[0].text, "Hello, Bob!");

    a.delete_message(&b_root, &m.env_id, T0 + 13).expect("delete");
    carry(&mut a, &mut b, T0 + 14);
    assert!(b.messages(&a.root(), 10).expect("m")[0].deleted);
}

#[test]
fn duplicates_strangers_and_blocking() {
    let (mut a, mut b, mut c) = (core("Alice"), core("Bob"), core("Carol"));
    a.add_contact(&b.card_link("", &[], T0).expect("l"), "", T0).expect("add");
    let due = a.due(T0).expect("due");
    let env = due[0].envelopes[0].clone();
    assert!(matches!(b.receive(&env, T0).expect("r"), Event::ContactRequest { .. }));
    assert_eq!(b.receive(&env, T0).expect("r"), Event::Duplicate);

    // Carol is a stranger to Bob: only a contact request gets through. She blocks nothing yet.
    c.add_contact(&b.card_link("", &[], T0).expect("l"), "", T0).expect("add");
    b.block(&c.root(), T0).expect("block");
    let env = c.due(T0).expect("due")[0].envelopes[0].clone();
    assert!(matches!(b.receive(&env, T0), Err(Error::Blocked)));
}

#[test]
fn crossing_requests_approve_both() {
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    a.add_contact(&b.card_link("", &[], T0).expect("l"), "", T0).expect("add");
    b.add_contact(&a.card_link("", &[], T0).expect("l"), "", T0).expect("add");
    carry(&mut a, &mut b, T0 + 1);
    carry(&mut b, &mut a, T0 + 2);
    assert_eq!(a.contacts().expect("c")[0].state, ContactState::Approved);
    assert_eq!(b.contacts().expect("c")[0].state, ContactState::Approved);
    assert!(a.send_text(&b.root(), "works", None, T0 + 3).is_ok());
}

#[test]
fn persists_and_restores() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("a.db");
    let path = path.to_str().expect("utf8");
    let phrase;
    let root;
    {
        let a = Core::create(Store::open(path, &[9; 32]).expect("s"), "Alice", T0).expect("a");
        phrase = a.phrase().to_string();
        root = a.root();
    }
    assert!(Store::open(path, &[8; 32]).is_err(), "wrong key");
    let a = Core::load(Store::open(path, &[9; 32]).expect("s")).expect("load");
    assert_eq!(a.root(), root);
    let r =
        Core::restore(Store::open(":memory:", &[1; 32]).expect("s"), &phrase, "Alice", T0).expect("restore");
    assert_eq!(r.root(), root);
    assert_ne!(r.cert().device_sign_pub, a.cert().device_sign_pub, "a restored device gets its own keys");
}

#[test]
fn retry_backs_off() {
    let (mut a, b) = (core("Alice"), core("Bob"));
    a.add_contact(&b.card_link("", &[], T0).expect("l"), "", T0).expect("add");
    let o = &a.due(T0).expect("due")[0];
    let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
    let dev = o.device_sign_pub;
    a.retry_later(&dev, &ids, T0).expect("retry");
    assert!(a.due(T0 + 1000).expect("due").is_empty());
    assert_eq!(a.due(T0 + 5000).expect("due").len(), 1);
    a.retry_later(&dev, &ids, T0).expect("retry");
    assert!(a.due(T0 + 9000).expect("due").is_empty());
    a.wake(&dev).expect("wake");
    assert_eq!(a.due(T0).expect("due").len(), 1);
}

/// Drops everything due from `from` (a lost push).
fn lose(from: &mut Core, now: i64) {
    for o in from.due(now).expect("due") {
        let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
        from.delivered(&o.device_sign_pub, &ids).expect("delivered");
    }
}

#[test]
fn a_repeated_request_gets_a_fresh_accept() {
    // PROTOCOL §3.3: Bob approved Alice, but his accept was lost; she asks again.
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let link = b.card_link("", &[], T0).expect("link");
    let b_root = a.add_contact(&link, "hi", T0).expect("add");
    carry(&mut a, &mut b, T0 + 1);
    b.accept_contact(&a.root(), T0 + 2).expect("accept");
    lose(&mut b, T0 + 3);
    assert_eq!(a.contacts().expect("c")[0].state, ContactState::RequestedOut);

    a.add_contact(&link, "hi again", T0 + 4).expect("ask again");
    let ev = carry(&mut a, &mut b, T0 + 5);
    assert!(matches!(&ev[..], [Event::Ignored]), "{ev:?}");
    let ev = carry(&mut b, &mut a, T0 + 6);
    assert!(matches!(&ev[..], [Event::ContactAccepted { .. }]), "{ev:?}");
    assert_eq!(a.contacts().expect("c")[0].state, ContactState::Approved);
    assert!(a.send_text(&b_root, "now it works", None, T0 + 7).is_ok());
}

#[test]
fn delivery_reports_are_notes_for_approved_contacts_only() {
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let link = b.card_link("", &[], T0).expect("link");
    let b_root = a.add_contact(&link, "", T0).expect("add");
    assert!(b.report_delivered(&a.root(), &[("x".into(), 1)], "direct P2P", "Bob's laptop", T0).is_err());
    carry(&mut a, &mut b, T0 + 1);
    b.accept_contact(&a.root(), T0 + 2).expect("accept");
    carry(&mut b, &mut a, T0 + 3);

    a.send_text(&b_root, "Hello", None, T0 + 4).expect("send");
    let due = a.due(T0 + 5).expect("due");
    let env = due[0].envelopes[0].clone();
    carry(&mut a, &mut b, T0 + 5);
    // 250 items go as two notes (at most 200 in each); an older app shows them as nothing.
    let items: Vec<(String, i64)> = (0..250).map(|i| (format!("{i}"), i)).collect();
    b.report_delivered(&a.root(), &items, "direct P2P", "Bob's laptop", T0 + 6).expect("report");
    b.report_delivered(&a.root(), &[(env.id.clone(), env.random_id)], "direct P2P", "Bob's laptop", T0 + 7)
        .expect("report");
    let ev = carry(&mut b, &mut a, T0 + 8);
    assert_eq!(ev.len(), 3);
    assert!(ev.iter().all(|e| matches!(e, Event::Ignored)), "{ev:?}");
    assert_eq!(a.messages(&b_root, 10).expect("m").len(), 1);
}

#[test]
fn the_delivered_tick_is_an_event() {
    // A tick that only changes in the database never reaches the chat on screen.
    let (mut a, mut b) = friends();
    let b_hex = hex::encode(b.root());
    carry(&mut a, &mut b, T0 + 9);
    carry(&mut b, &mut a, T0 + 9);

    // By a delivery report (the route Nokor IM uses), once.
    a.send_text(&b.root(), "Hello", None, T0 + 10).expect("send");
    let o = a.due(T0 + 11).expect("due").remove(0);
    let env = o.envelopes[0].clone();
    assert!(matches!(b.receive(&env, T0 + 12).expect("rx"), Event::MessageAdded { .. }));
    b.report_delivered(&a.root(), &[(env.id.clone(), env.random_id)], "direct P2P", "Bob's laptop", T0 + 13)
        .expect("report");
    let ev = carry(&mut b, &mut a, T0 + 15);
    assert!(
        matches!(&ev[..], [Event::MessageUpdated { contact_hex, env_id }] if *contact_hex == b_hex && *env_id == env.id),
        "{ev:?}"
    );
    assert!(a.messages(&b.root(), 1).expect("m")[0].delivered);
    // The push acknowledgement after it changes nothing more.
    assert!(a.delivered(&o.device_sign_pub, std::slice::from_ref(&env.id)).expect("ack").is_empty());

    // By the push acknowledgement.
    a.send_text(&b.root(), "Again", None, T0 + 20).expect("send");
    let o = a.due(T0 + 21).expect("due").remove(0);
    let id = o.envelopes[0].id.clone();
    let ev = a.delivered(&o.device_sign_pub, std::slice::from_ref(&id)).expect("ack");
    assert!(
        matches!(&ev[..], [Event::MessageUpdated { contact_hex, env_id }] if *contact_hex == b_hex && *env_id == id),
        "{ev:?}"
    );
}

/// Alice and Bob, approved both ways.
fn friends() -> (Core, Core) {
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let link = b.card_link("", &[], T0).expect("link");
    a.add_contact(&link, "", T0).expect("add");
    carry(&mut a, &mut b, T0 + 1);
    b.accept_contact(&a.root(), T0 + 2).expect("accept");
    carry(&mut b, &mut a, T0 + 3);
    (a, b)
}

#[test]
fn a_file_goes_as_a_message_and_a_blob() {
    // PROTOCOL §5 and the `need` step of §6.2, carried by hand.
    let (mut a, mut b) = friends();
    let plain: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let sent = a.send_file(&b.root(), &plain, "../../etc/photo.jpg", "image/jpeg", T0 + 10).expect("file");
    let f = sent.file.clone().expect("file info");
    assert_eq!((f.file_name.as_str(), f.size, f.available), ("photo.jpg", 200_000, true));

    let due = a.due(T0 + 11).expect("due");
    let envs = due[0].envelopes.clone();
    assert_eq!(a.blobs_of(&envs).expect("offer"), vec![f.sha256_hex.clone()]);
    carry(&mut a, &mut b, T0 + 11);
    let got = b.messages(&a.root(), 5).expect("m");
    let m = got.last().expect("message");
    assert!(!m.file.as_ref().expect("file").available);
    assert!(b.file_bytes(m.id).is_err());

    // Bob asks for the blob, refuses a wrong one, keeps the right one.
    let want = b.wanted_blobs(&envs).expect("need");
    assert_eq!(want, vec![f.sha256_hex.clone()]);
    let data = a.blob(&want[0]).expect("blob").expect("held");
    assert!(b.store_blob(&want[0], &data[1..], T0 + 12).is_err());
    let ev = b.store_blob(&want[0].to_uppercase(), &data, T0 + 12).expect("store");
    assert!(matches!(&ev[..], [Event::FileReady { message_id, .. }] if *message_id == m.id));
    assert_eq!(&b.file_bytes(m.id).expect("open")[..], &plain[..]);
    assert!(b.wanted_blobs(&envs).expect("need").is_empty());
    assert!(b.message(m.id).expect("m").expect("m").file.expect("f").available);
}

#[test]
fn blobs_nobody_points_at_are_refused() {
    let (_a, mut b) = friends();
    let data = veasna_proto::blob::encrypt(b"spam", &[1; 32]).expect("blob");
    let sha = hex::encode(veasna_proto::blob::address(&data));
    assert!(b.store_blob(&sha, &data, T0).is_err());
    assert!(b.blob(&sha).expect("lookup").is_none());
}

#[test]
fn an_empty_file_is_one_empty_chunk() {
    let (mut a, mut b) = friends();
    a.send_file(&b.root(), b"", "empty.txt", "", T0 + 10).expect("file");
    let envs = a.due(T0 + 11).expect("due")[0].envelopes.clone();
    carry(&mut a, &mut b, T0 + 11);
    let sha = b.wanted_blobs(&envs).expect("need").remove(0);
    let data = a.blob(&sha).expect("blob").expect("held");
    b.store_blob(&sha, &data, T0 + 12).expect("store");
    let m = b.messages(&a.root(), 1).expect("m").remove(0);
    assert!(b.file_bytes(m.id).expect("open").is_empty());
    assert_eq!(m.file.expect("f").mime_type, "application/octet-stream");
}

#[test]
fn approved_contacts_learn_each_others_mailbox_and_pass() {
    // PROTOCOL §9.1–9.4, carried by hand.
    use veasna_proto::mailbox::{MailboxAddr, pass_public};
    let addr = |n: u8| MailboxAddr {
        relay_url: format!("https://relay{n}.example.org/"),
        endpoint_id_hex: hex::encode([n; 32]),
    };
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    a.set_own_mailboxes(&[addr(1)], T0).expect("a");
    b.set_own_mailboxes(&[addr(2), addr(3), addr(4)], T0).expect("b");
    assert_eq!(b.own_mailboxes().expect("m").len(), 2, "at most 2");
    assert_eq!(a.own_passes().expect("p").len(), 1, "no contacts: only the pass our own devices use");
    a.add_contact(&b.card_link("", &[], T0).expect("l"), "", T0).expect("add");
    carry(&mut a, &mut b, T0 + 1);
    assert!(a.contact_mailboxes(&b.root()).expect("q").is_none(), "nothing before approval");
    b.accept_contact(&a.root(), T0 + 2).expect("accept");
    carry(&mut b, &mut a, T0 + 3);
    carry(&mut a, &mut b, T0 + 4);

    let (list, seed) = a.contact_mailboxes(&b.root()).expect("q").expect("Bob's mailboxes");
    assert_eq!(list, vec![addr(2), addr(3)]);
    let passes = b.own_passes().expect("p");
    assert_eq!(passes.len(), 2);
    assert_eq!(passes[1], hex::encode(pass_public(&seed)), "Bob registers the pass he gave");
    assert!(b.contact_mailboxes(&a.root()).expect("q").is_some());

    // A direct push fails once: the message goes to Bob's mailbox, and stops waiting for his device.
    a.send_text(&b.root(), "offline", None, T0 + 5).expect("send");
    assert!(a.due_for_mailbox(T0 + 6).expect("d").is_empty(), "not before a direct try");
    let o = a.due(T0 + 6).expect("due").remove(0);
    let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
    a.retry_later(&o.device_sign_pub, &ids, T0 + 6).expect("retry");
    let mail = a.due_for_mailbox(T0 + 7).expect("d");
    assert_eq!((mail.len(), mail[0].envelopes.len()), (1, 1));
    // Bob opens it as if fetched, and reports it delivered.
    let env = mail[0].envelopes[0].clone();
    a.mailboxed(&b.root(), &ids).expect("mailboxed");
    assert!(a.due(T0 + 3_600_000).expect("due").is_empty());
    assert!(matches!(b.receive(&env, T0 + 8).expect("rx"), Event::MessageAdded { .. }));
    b.report_delivered(&a.root(), &[(env.id.clone(), env.random_id)], "relay mailbox", "test", T0 + 9)
        .expect("r");
    carry(&mut b, &mut a, T0 + 10);
    assert!(a.messages(&b.root(), 1).expect("m")[0].delivered, "delivered tick from the report");

    // A new list is told again.
    a.set_own_mailboxes(&[addr(5)], T0 + 20).expect("a");
    carry(&mut a, &mut b, T0 + 21);
    assert_eq!(b.contact_mailboxes(&a.root()).expect("q").expect("m").0, vec![addr(5)]);
}

#[test]
fn a_voice_message_and_its_played_note() {
    // PROTOCOL §5.1.
    let (mut a, mut b) = friends();
    let wave: Vec<u8> = (0..100).map(|i| (i % 32) as u8).collect();
    assert!(a.send_voice(&b.root(), b"m4a", "audio/mp4", 900, &wave, T0 + 10).is_err(), "under 1 s");
    assert!(a.send_voice(&b.root(), b"png", "image/png", 5_000, &wave, T0 + 10).is_err(), "not audio");
    let sent = a.send_voice(&b.root(), b"m4a bytes", "audio/mp4", 4_250, &wave, T0 + 10).expect("voice");
    let v = sent.voice.clone().expect("voice info");
    assert_eq!((v.duration_ms, v.waveform.clone()), (4_250, wave.clone()));
    assert_eq!(sent.file.as_ref().expect("file").file_name, "Voice message.m4a");
    assert!(!sent.listened);
    // Our own voice message is never "played" by us.
    assert!(!a.mark_played(&b.root(), sent.id, T0 + 10).expect("own"));

    carry(&mut a, &mut b, T0 + 11);
    let m = b.messages(&a.root(), 5).expect("m").pop().expect("message");
    assert_eq!(m.voice.as_ref().map(|v| v.duration_ms), Some(4_250));
    assert!(!m.listened);
    assert!(b.mark_played(&a.root(), m.id, T0 + 12).expect("play"));
    assert!(!b.mark_played(&a.root(), m.id, T0 + 13).expect("only once"));
    assert!(b.message(m.id).expect("m").expect("m").listened);

    let ev = carry(&mut b, &mut a, T0 + 14);
    assert!(ev.iter().any(|e| matches!(e, Event::MessagesRead { by_me: false, .. })), "{ev:?}");
    assert!(a.message(sent.id).expect("m").expect("m").listened);

    // A voice note with a broken waveform reads as a plain audio file.
    let mut bad = veasna_proto::body::Body::parse(
        r#"{"voice_note":{"duration_ms":4000,"waveform_hex":"00"},
        "blob":{"sha256_hex":"00","mime_type":"audio/mp4","file_key_hex":"00"}}"#,
    );
    assert!(bad.voice_note.is_some());
    bad.voice_note = None;
    assert!(bad.blob.is_some());
}

#[test]
fn a_sticker_travels_as_a_reference() {
    // PROTOCOL §5.6: the emoji is the text, the reference arrives whole, and a broken or P2P one
    // can't be sent.
    use veasna_core::stickers::Sticker;
    let (mut a, mut b) = friends();
    let st = Sticker {
        src: "server:im.example.org".into(),
        pack: "cats".into(),
        id: "wave".into(),
        sha256: "ab".repeat(32),
        size: 4000,
        w: 512,
        h: 384,
        emoji: "👋".into(),
        kind: "webp".into(),
        relays: vec![],
    };
    let bad = Sticker { pack: "Cats!".into(), ..st.clone() };
    assert!(a.send_sticker(&b.root(), bad, None, T0 + 10).is_err(), "not a valid reference");
    let p2p = Sticker { src: format!("p2p:{}", "cd".repeat(32)), ..st.clone() };
    assert!(a.send_sticker(&b.root(), p2p, None, T0 + 10).is_err(), "P2P packs come later");

    let first = a.send_text(&b.root(), "hi", None, T0 + 10).expect("text");
    let sent = a.send_sticker(&b.root(), st.clone(), Some(first.id), T0 + 11).expect("sticker");
    assert_eq!((sent.text.as_str(), sent.sticker.as_ref()), ("👋", Some(&st)));
    assert_eq!(sent.reply_to_id, Some(first.id));
    assert!(sent.file.is_none());

    carry(&mut a, &mut b, T0 + 12);
    let got = b.messages(&a.root(), 5).expect("m").pop().expect("message");
    assert_eq!(got.text, "👋");
    assert_eq!(got.sticker, Some(st));
    assert!(got.reply_to_id.is_some());
}

#[test]
fn key_records_turn_wraps_hybrid() {
    // PROTOCOL §2.4: once a contact's device published its ML-KEM record, our wraps to it are
    // hybrid; before that they stay classic, so an older app can still open them.
    let (mut a, mut b) = friends();
    let wrap_len = |c: &Core, to: &Core| -> usize {
        let o = c.due(T0 + 20).expect("due");
        let e = o.iter().find(|o| o.device_sign_pub == to.cert().device_sign_pub).expect("for them");
        e.envelopes.last().expect("env").recipients.iter().map(|r| r.ephemeral_pub.len()).max().unwrap_or(0)
    };
    a.send_text(&b.root(), "before", None, T0 + 10).expect("text");
    assert_eq!(wrap_len(&a, &b), 64, "classic before any record");
    carry(&mut a, &mut b, T0 + 11);
    assert_eq!(b.person(&a.root(), T0 + 11).expect("p").pq_status, "none");

    assert!(b.announce_pq(T0 + 12).expect("announce"));
    assert!(!b.announce_pq(T0 + 13).expect("once"), "sent only when something changed");
    carry(&mut b, &mut a, T0 + 14);
    let p = a.person(&b.root(), T0 + 14).expect("p");
    assert_eq!((p.pq_status.as_str(), p.pq_devices), ("safe", 1));

    a.send_text(&b.root(), "after", None, T0 + 15).expect("text");
    assert_eq!(wrap_len(&a, &b), 2 * 1120, "hybrid once they have a record");
    carry(&mut a, &mut b, T0 + 16);
    let m = b.messages(&a.root(), 5).expect("m");
    assert_eq!(m.last().map(|m| m.text.as_str()), Some("after"));
}

#[test]
fn signature_records_pin_and_every_envelope_is_signed() {
    // PROTOCOL §2.4.1: a contact's attestation pins its device's ML-DSA key; from then on its
    // envelopes must carry a valid sender_pq_sig, which ours always do.
    let (mut a, mut b) = friends();
    assert_eq!(a.pq_signing_devices(&b.root(), T0 + 10).expect("n"), 0);
    assert!(b.announce_pq_sig(T0 + 10).expect("announce"));
    assert!(!b.announce_pq_sig(T0 + 11).expect("once"), "sent only when something changed");
    carry(&mut b, &mut a, T0 + 12);
    assert_eq!(a.pq_signing_devices(&b.root(), T0 + 12).expect("n"), 1);

    b.send_text(&a.root(), "signed", None, T0 + 13).expect("text");
    let ev = carry(&mut b, &mut a, T0 + 14);
    assert!(ev.iter().any(|e| matches!(e, Event::MessageAdded { .. })), "{ev:?}");
    let m = a.messages(&b.root(), 5).expect("m");
    assert_eq!(m.last().map(|m| m.text.as_str()), Some("signed"));
}

#[test]
fn a_request_sent_offline_goes_again_once_we_can_be_reached_and_settles() {
    // PROTOCOL §3.3: Alice asked while she had no relay, so Bob's accept had no way back to her.
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let link = b.card_link("", &[], T0).expect("link");
    let b_root = a.add_contact(&link, "hi", T0).expect("add");
    carry(&mut a, &mut b, T0 + 1);
    b.accept_contact(&a.root(), T0 + 2).expect("accept");
    lose(&mut b, T0 + 3);
    // Still offline: nothing goes again before the hour.
    assert_eq!(a.resend_requests(T0 + 60_000).expect("resend"), 0);

    // A relay comes up: the request goes again at once, and only once.
    a.set_own_relays(&["https://relay.example.org/".into()]).expect("relays");
    assert_eq!(a.resend_requests(T0 + 61_000).expect("resend"), 1);
    assert_eq!(a.resend_requests(T0 + 62_000).expect("resend"), 0, "it is still waiting to leave");
    let ev = carry(&mut a, &mut b, T0 + 63_000);
    assert!(matches!(&ev[..], [Event::Ignored]), "{ev:?}");
    assert_eq!(a.resend_requests(T0 + 64_000).expect("resend"), 0, "same relays, not an hour yet");

    // Bob answers it again; Alice is in. Then the two settle: a few rounds and nothing moves.
    let ev = carry(&mut b, &mut a, T0 + 65_000);
    assert!(matches!(&ev[..], [Event::ContactAccepted { .. }]), "{ev:?}");
    assert_eq!(a.contacts().expect("c")[0].state, ContactState::Approved);
    let mut t = T0 + 66_000;
    let mut quiet = false;
    for _ in 0..6 {
        let n = a.resend_requests(t).expect("resend") + b.resend_requests(t).expect("resend");
        let moved = carry(&mut a, &mut b, t + 1).len() + carry(&mut b, &mut a, t + 2).len();
        if n == 0
            && moved == 0
            && a.due(t + 3).expect("due").is_empty()
            && b.due(t + 3).expect("due").is_empty()
        {
            quiet = true;
            break;
        }
        t += 10;
    }
    assert!(quiet, "the two sides settle");
    // Days later nothing goes again: the request was answered.
    assert_eq!(a.resend_requests(T0 + 5 * 86_400_000).expect("resend"), 0);
    assert!(a.send_text(&b_root, "now it works", None, t + 100).is_ok());
}

#[test]
fn an_unanswered_request_goes_again_less_and_less_often_then_stops() {
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let link = b.card_link("", &[], T0).expect("link");
    a.add_contact(&link, "hi", T0).expect("add");
    let ev = carry(&mut a, &mut b, T0 + 1);
    assert!(matches!(&ev[..], [Event::ContactRequest { .. }]), "{ev:?}");
    const H: i64 = 3_600_000;
    let mut sent = Vec::new();
    for hour in 0..(31 * 24) {
        let now = T0 + hour * H + 5;
        if a.resend_requests(now).expect("resend") > 0 {
            sent.push(hour);
            // Bob still hasn't answered: the same request asks him nothing new.
            let ev = carry(&mut a, &mut b, now + 1);
            assert!(matches!(&ev[..], [Event::ContactsChanged]), "{ev:?}");
            assert!(b.due(now + 2).expect("due").is_empty(), "Bob sends nothing back");
        }
    }
    // After 1, 2, 4, 8, 16 hours, then once a day, and not after 30 days.
    assert_eq!(&sent[..6], &[1, 3, 7, 15, 31, 55], "{sent:?}");
    assert!(sent.windows(2).all(|w| w[1] - w[0] <= 24), "{sent:?}");
    assert!(*sent.last().expect("some") <= 30 * 24, "{sent:?}");
    assert!(sent.len() < 40, "{}", sent.len());
}

/// Runs both apps until nothing moves; returns how many envelopes that took. Fails when it never
/// goes quiet.
fn settle(a: &mut Core, b: &mut Core, mut t: i64) -> usize {
    let mut moved = 0;
    for _ in 0..8 {
        a.resend_requests(t).expect("resend");
        b.resend_requests(t).expect("resend");
        let n: usize = [a.due(t).expect("due"), b.due(t).expect("due")]
            .iter()
            .flatten()
            .map(|o| o.envelopes.len())
            .sum();
        if n == 0 {
            return moved;
        }
        moved += n;
        carry(a, b, t + 1);
        carry(b, a, t + 2);
        t += 10;
    }
    panic!("the two sides never settle ({moved} envelopes)");
}

fn state_of(c: &Core, other: &Core) -> ContactState {
    let root = hex::encode(other.root());
    c.contacts().expect("c").into_iter().find(|c| c.root_hex == root).expect("a contact").state
}

#[test]
fn a_pairing_code_connects_both_at_once_and_settles() {
    // PROTOCOL §3.2: nothing has travelled yet and both can already write.
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let (la, lb) = (a.card_link("", &[], T0).expect("link"), b.card_link("", &[], T0).expect("link"));
    let b_root = a.add_paired(&lb, T0).expect("add");
    let a_root = b.add_paired(&la, T0).expect("add");
    assert_eq!(state_of(&a, &b), ContactState::Approved);
    assert_eq!(state_of(&b, &a), ContactState::Approved);
    a.send_text(&b_root, "hello", None, T0 + 1).expect("write at once");
    let n = settle(&mut a, &mut b, T0 + 2);
    assert!(n <= 16, "{n} envelopes for one pairing");
    assert_eq!(b.messages(&a_root, 5).expect("m")[0].text, "hello");
    // A day later there is nothing to ask again.
    assert_eq!(settle(&mut a, &mut b, T0 + 86_400_000), 0);
}

#[test]
fn a_pairing_code_unlocks_a_side_that_still_waits() {
    // The two start out disagreeing: Bob's app is older and only asks after the code.
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let (la, lb) = (a.card_link("", &[], T0).expect("link"), b.card_link("", &[], T0).expect("link"));
    a.add_paired(&lb, T0).expect("add");
    b.add_contact(&la, "", T0).expect("add");
    assert_eq!(state_of(&b, &a), ContactState::RequestedOut);
    settle(&mut a, &mut b, T0 + 1);
    assert_eq!((state_of(&a, &b), state_of(&b, &a)), (ContactState::Approved, ContactState::Approved));

    // Alice approved Carol long ago and Carol never heard of it: a new code repairs that.
    let mut c = core("Carol");
    let lc = c.card_link("", &[], T0).expect("link");
    c.add_contact(&la, "", T0).expect("add");
    carry(&mut c, &mut a, T0 + 20);
    a.accept_contact(&c.root(), T0 + 21).expect("accept");
    lose(&mut a, T0 + 22);
    assert_eq!((state_of(&a, &c), state_of(&c, &a)), (ContactState::Approved, ContactState::RequestedOut));
    a.add_paired(&lc, T0 + 30).expect("again");
    settle(&mut a, &mut c, T0 + 31);
    assert_eq!(state_of(&c, &a), ContactState::Approved);
}

#[test]
fn a_pairing_code_answers_a_waiting_request_and_never_unblocks() {
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let (la, lb) = (a.card_link("", &[], T0).expect("link"), b.card_link("", &[], T0).expect("link"));
    b.add_contact(&la, "hi", T0).expect("add");
    carry(&mut b, &mut a, T0 + 1);
    assert_eq!(state_of(&a, &b), ContactState::RequestedIn);
    a.add_paired(&lb, T0 + 2).expect("add");
    settle(&mut a, &mut b, T0 + 3);
    assert_eq!((state_of(&a, &b), state_of(&b, &a)), (ContactState::Approved, ContactState::Approved));

    a.block(&b.root(), T0 + 100).expect("block");
    assert!(matches!(a.add_paired(&lb, T0 + 101), Err(Error::Blocked)));
    assert_eq!(state_of(&a, &b), ContactState::Blocked);
}

/// Carries the files of `envs` from `a` to `b` the way a push's `need` does (§6.2).
fn carry_blobs(a: &Core, b: &mut Core, envs: &[veasna_proto::envelope::Envelope], now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    let offered = a.blobs_of(envs).expect("offer");
    for sha in b.wanted_blobs(envs).expect("need") {
        assert!(offered.contains(&sha), "asked only for what was offered");
        let data = a.blob(&sha).expect("blob").expect("held");
        events.extend(b.store_blob(&sha, &data, now).expect("store"));
    }
    events
}

#[test]
fn a_big_file_goes_in_parts_and_opens_only_whole() {
    // PROTOCOL §5.3: over 32 MiB, parts of 32 MiB, each under its own key.
    let (mut a, mut b) = friends();
    let part = veasna_proto::blob::PART_PLAIN;
    let plain: Vec<u8> = (0..(2 * part + 1000) as u32).map(|i| (i % 249) as u8).collect();
    let sent = a.send_file(&b.root(), &plain, "big.zip", "application/zip", T0 + 10).expect("file");
    let f = sent.file.clone().expect("file info");
    assert!(f.available && f.multi_part);
    assert_eq!((f.parts_here, f.parts_total, f.size), (3, 3, plain.len() as u64));
    assert_eq!(&a.file_bytes(sent.id).expect("sender opens")[..], &plain[..]);

    let envs = a.due(T0 + 11).expect("due")[0].envelopes.clone();
    assert_eq!(a.blobs_of(&envs).expect("offer").len(), 3);
    carry(&mut a, &mut b, T0 + 11);
    let m = b.messages(&a.root(), 5).expect("m").pop().expect("message");
    let want = b.wanted_blobs(&envs).expect("need");
    assert_eq!(want.len(), 3);

    // Parts arrive one by one (a connection breaks after the first): no file yet, and the next
    // `need` asks only for the parts still missing.
    let first = a.blob(&want[0]).expect("blob").expect("held");
    assert!(b.store_blob(&want[0], &first, T0 + 12).expect("part").is_empty());
    let fi = b.message(m.id).expect("m").expect("m").file.expect("f");
    assert_eq!((fi.available, fi.parts_here, fi.parts_total), (false, 1, 3));
    assert!(b.file_bytes(m.id).is_err());
    assert!(b.file_missing(&m.env_id));
    assert_eq!(b.wanted_blobs(&envs).expect("need"), want[1..].to_vec());
    let ev = carry_blobs(&a, &mut b, &envs, T0 + 13);
    assert!(matches!(&ev[..], [Event::FileReady { message_id, .. }] if *message_id == m.id));
    assert_eq!(&b.file_bytes(m.id).expect("open")[..], &plain[..]);
    assert!(!b.file_missing(&m.env_id));
    // Its delivery report is due now, for Alice.
    assert_eq!(b.ready_file_reports(&ev), vec![(a.root(), (m.env_id.clone(), m.random_id))]);
}

#[test]
fn a_file_in_a_mailbox_stays_queued_until_a_push_brings_it_and_then_settles() {
    // §9.4: the envelope went to Bob's relay mailbox (relays never hold files). Alice keeps the
    // message queued for direct pushes, but never mails it again; text goes no further.
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let mbox = veasna_proto::mailbox::MailboxAddr {
        relay_url: "https://relay.example.org/".into(),
        endpoint_id_hex: hex::encode([2u8; 32]),
    };
    b.set_own_mailboxes(&[mbox], T0).expect("b");
    a.add_contact(&b.card_link("", &[], T0).expect("l"), "", T0).expect("add");
    carry(&mut a, &mut b, T0 + 1);
    b.accept_contact(&a.root(), T0 + 2).expect("accept");
    carry(&mut b, &mut a, T0 + 3);
    carry(&mut a, &mut b, T0 + 4);
    assert!(a.contact_mailboxes(&b.root()).expect("q").is_some());
    a.send_text(&b.root(), "hi", None, T0 + 10).expect("text");
    let sent = a.send_file(&b.root(), b"zip bytes", "fonts.zip", "", T0 + 11).expect("file");
    let out = a.due(T0 + 12).expect("due");
    let dev = out[0].device_sign_pub;
    let envs = out[0].envelopes.clone();
    let ids: Vec<String> = envs.iter().map(|e| e.id.clone()).collect();
    a.retry_later(&dev, &ids, T0 + 12).expect("push failed");
    let mail = a.due_for_mailbox(T0 + 12).expect("mail");
    assert_eq!(mail[0].envelopes.len(), 2);
    a.mailboxed(&b.root(), &ids).expect("in the mailbox");
    assert!(a.due_for_mailbox(T0 + 100_000).expect("mail").is_empty(), "never mailed twice");
    let later = a.due(T0 + 3_600_000).expect("due");
    assert_eq!(later.len(), 1);
    assert_eq!(
        later[0].envelopes.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
        vec![sent.env_id.clone()]
    );

    // Bob gets both from the mailbox: the text is reported, the file message waits for its file.
    for e in &envs {
        b.receive(e, T0 + 20).expect("mail");
    }
    let m = b.messages(&a.root(), 5).expect("m").pop().expect("file message");
    assert!(b.file_missing(&m.env_id));

    // Bob reads the chat: the text shows read, the file message not while its file is away.
    b.mark_read(&a.root(), T0 + 25).expect("read");
    carry(&mut b, &mut a, T0 + 26);
    let mine = a.messages(&b.root(), 10).expect("m");
    assert!(mine.iter().any(|m| m.file.is_none() && m.read), "text read");
    let f = mine.iter().find(|m| m.file.is_some()).expect("file message");
    assert!(!f.read && !f.delivered, "no tick for an absent file: {f:?}");
    // Alice's next push repeats the envelope (a duplicate for Bob), whose `need` asks the file.
    let push = a.due(T0 + 3_600_000).expect("due")[0].envelopes.clone();
    assert!(matches!(b.receive(&push[0], T0 + 30).expect("again"), Event::Duplicate));
    let ev = carry_blobs(&a, &mut b, &push, T0 + 31);
    assert!(matches!(&ev[..], [Event::FileReady { .. }]));
    assert_eq!(&b.file_bytes(m.id).expect("open")[..], b"zip bytes");
    // The ack ends it: nothing more is due, now or ever (no loop).
    a.delivered(&dev, std::slice::from_ref(&sent.env_id)).expect("ack");
    assert!(a.due(i64::MAX / 4).expect("due").is_empty());
    assert!(a.due_for_mailbox(i64::MAX / 4).expect("mail").is_empty());
    assert!(b.wanted_blobs(&push).expect("need").is_empty(), "a repeat would ask nothing");
}

#[test]
fn the_same_file_sent_three_times_settles() {
    // A user resent a 29 MB file three times: three messages, three transfers, then quiet.
    let (mut a, mut b) = friends();
    let plain = vec![7u8; 100_000];
    for i in 0..3 {
        a.send_file(&b.root(), &plain, "same.zip", "", T0 + 10 + i).expect("file");
    }
    let envs: Vec<_> = a.due(T0 + 20).expect("due").into_iter().flat_map(|o| o.envelopes).collect();
    carry(&mut a, &mut b, T0 + 20);
    let ev = carry_blobs(&a, &mut b, &envs, T0 + 21);
    assert_eq!(ev.iter().filter(|e| matches!(e, Event::FileReady { .. })).count(), 3);
    assert!(b.wanted_blobs(&envs).expect("need").is_empty());
    assert!(a.due(i64::MAX / 4).expect("due").is_empty());
}

#[test]
fn a_big_file_streams_in_and_out_one_part_at_a_time() {
    // An app seals a picked file part by part and saves a received one part by part (§5.3), so
    // neither holds the whole file; forwarding reuses its blobs.
    use veasna_core::files::{open_file, seal_file};
    let (mut a, mut b) = friends();
    let part = veasna_proto::blob::PART_PLAIN;
    let plain: Vec<u8> = (0..(part + 777) as u32).map(|i| (i % 239) as u8).collect();
    let mut seen = Vec::new();
    let sealed = seal_file(
        &mut std::io::Cursor::new(&plain),
        plain.len() as u64,
        |sha, data| a.store_own_blob(sha, data, T0 + 5),
        |done, total| seen.push((done, total)),
    )
    .expect("seal");
    assert_eq!(seen, vec![(part as u64, plain.len() as u64), (plain.len() as u64, plain.len() as u64)]);
    // A reader that ends early is refused, and nothing is sent.
    assert!(seal_file(&mut std::io::Cursor::new(&plain[..10]), 11, |_, _| Ok(()), |_, _| {}).is_err());
    let sent = a.send_sealed_file(&b.root(), sealed, "video.mp4", "video/mp4", T0 + 10).expect("send");
    assert_eq!(sent.file.as_ref().expect("f").parts_total, 2);

    let envs = a.due(T0 + 11).expect("due")[0].envelopes.clone();
    carry(&mut a, &mut b, T0 + 11);
    carry_blobs(&a, &mut b, &envs, T0 + 12);
    let m = b.messages(&a.root(), 5).expect("m").pop().expect("message");
    let plan = b.file_plan(m.id).expect("plan");
    let mut out = Vec::new();
    assert_eq!(open_file(&plan, |sha| b.blob(sha), &mut out).expect("open"), plain.len() as u64);
    assert_eq!(out, plain);

    // A player reads it by ranges (§5.5): within a chunk, across chunks, across the two parts,
    // and at the end.
    for (at, n) in [(0u64, 10usize), (65_530, 20), (part as u64 - 5, 300), (plain.len() as u64 - 3, 10)] {
        let got = b.read_range(m.id, at, n).expect("range").expect("here");
        let end = (at as usize + n).min(plain.len());
        // A read stops at the end of a part: the rest comes with the next one.
        let end = if (at as usize) < part { end.min(part) } else { end };
        assert_eq!(&got[..], &plain[at as usize..end], "at {at}");
    }
    assert!(b.read_range(m.id, plain.len() as u64, 10).expect("past the end").expect("end").is_empty());
    let big = b.read_range(m.id, 0, usize::MAX).expect("capped").expect("here");
    assert_eq!(big.len(), veasna_core::media::MAX_RANGE);

    // Bob forwards it back to Alice: same blobs, no new encryption.
    let fwd = b.forward_file(m.id, &a.root(), T0 + 20).expect("forward");
    let f = fwd.file.expect("file");
    assert_eq!(
        (f.sha256_hex, f.size, f.available),
        (sent.file.expect("f").sha256_hex, plain.len() as u64, true)
    );
}

#[test]
fn a_video_carries_its_preview_and_a_forward_keeps_it() {
    // PROTOCOL §5.4: size, length and a tiny picture go in `blob`, so the chat can show the
    // video's frame at its size before the file is here.
    use veasna_core::media::{FileMeta, Preview};
    let (mut a, mut b) = friends();
    let thumb = [&[0xFF, 0xD8, 0xFF, 0xE0][..], &[3u8; 600][..]].concat();
    let preview = Preview {
        width: Some(1280),
        height: Some(720),
        duration_ms: Some(12_345),
        thumb: Some(thumb.clone()),
    };
    let meta = FileMeta { caption: Some("look"), preview, ..FileMeta::named("video.mp4", "video/mp4") };
    let sent = a.send_media(&b.root(), b"mp4 bytes", meta, T0 + 10).expect("send");
    let p = sent.file.as_ref().and_then(|f| f.preview.clone()).expect("own preview");
    assert_eq!((p.width, p.height, p.duration_ms), (Some(1280), Some(720), Some(12_345)));
    assert_eq!(sent.text, "look");

    let envs = a.due(T0 + 11).expect("due")[0].envelopes.clone();
    carry(&mut a, &mut b, T0 + 11);
    let m = b.messages(&a.root(), 5).expect("m").pop().expect("message");
    let f = m.file.as_ref().expect("file");
    assert!(!f.available, "the preview shows before the file is here");
    assert!(b.read_range(m.id, 0, 10).expect("read").is_none(), "nothing to play yet");
    let p = f.preview.clone().expect("preview");
    assert_eq!((p.width, p.height, p.duration_ms), (Some(1280), Some(720), Some(12_345)));
    let as_sent = veasna_proto::body::BlobRef { thumb_b64: p.thumb_b64, ..Default::default() };
    assert_eq!(Preview::of(&as_sent).thumb, Some(thumb));

    // A plain file shows no preview, even when a sender put one on it.
    let meta = FileMeta {
        preview: Preview { width: Some(10), height: Some(10), ..Default::default() },
        ..FileMeta::named("notes.pdf", "application/pdf")
    };
    let pdf = a.send_media(&b.root(), b"%PDF", meta, T0 + 12).expect("pdf");
    assert!(pdf.file.expect("f").preview.is_none());

    // Forwarding keeps the whole `blob`, preview and all.
    carry_blobs(&a, &mut b, &envs, T0 + 14);
    assert_eq!(&b.read_range(m.id, 4, 100).expect("read").expect("here now")[..], b"bytes");
    let fwd = b.forward_file(m.id, &a.root(), T0 + 20).expect("forward");
    assert_eq!(fwd.file.and_then(|f| f.preview).and_then(|p| p.width), Some(1280));
}

#[test]
fn a_video_plays_from_the_chunks_that_arrived() {
    // PROTOCOL §5.5: each chunk opens on its own, before the whole blob is here.
    use std::sync::Arc;
    use veasna_core::net::partial::Partials;
    let (mut a, mut b) = friends();
    let plain: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let sent = a.send_file(&b.root(), &plain, "video.mp4", "video/mp4", T0 + 10).expect("send");
    let sha = sent.file.expect("f").sha256_hex;
    carry(&mut a, &mut b, T0 + 11);
    let m = b.messages(&a.root(), 5).expect("m").pop().expect("message");
    let blob = a.blob(&sha).expect("blob").expect("a has it");

    let arriving = Arc::new(Partials::default());
    let incoming = arriving.start(&sha, blob.len());
    let get = |s: &str| arriving.get(s);
    assert!(b.read_range_from(m.id, 0, 10, &get).expect("read").is_none(), "nothing yet");
    // The header and two whole chunks (12 + 2 × 65 552 bytes) and a bit of the third.
    incoming.push(&blob[..12 + 2 * 65_552 + 100]);
    let got = b.read_range_from(m.id, 65_000, 200_000, &get).expect("read").expect("some");
    assert_eq!(&got[..], &plain[65_000..131_072], "up to where whole chunks end");
    assert!(b.read_range_from(m.id, 131_072, 10, &get).expect("read").is_none(), "chunk 2 isn't whole");
    // A chunk with a changed byte doesn't open: nothing unchecked reaches the player.
    drop(incoming);
    let bent = Arc::new(Partials::default());
    let mut bad = blob[..12 + 65_552].to_vec();
    bad[40] ^= 1;
    let held = bent.start(&sha, blob.len());
    held.push(&bad);
    assert!(b.read_range_from(m.id, 0, 10, &|s| bent.get(s)).is_err());
}
