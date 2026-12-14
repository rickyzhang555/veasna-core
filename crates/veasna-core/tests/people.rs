//! Read marks and profiles between two accounts, carried by hand (PROTOCOL §4.5, §4.6).

use veasna_core::{AvatarChange, Core, Event, Store};

const T0: i64 = 1_767_225_600_000;

fn core(name: &str) -> Core {
    Core::create(Store::open(":memory:", &[7; 32]).expect("store"), name, T0).expect("account")
}

fn carry(from: &mut Core, to: &mut Core, now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    for o in from.due(now).expect("due") {
        let mut ids = Vec::new();
        for e in &o.envelopes {
            if o.device_sign_pub == to.cert().device_sign_pub {
                events.push(to.receive(e, now).expect("receive"));
                ids.push(e.id.clone());
            }
        }
        from.delivered(&o.device_sign_pub, &ids).expect("delivered");
    }
    events
}

fn friends() -> (Core, Core) {
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    let link = b.card_link("", &[], T0).expect("link");
    a.add_contact(&link, "", T0).expect("add");
    carry(&mut a, &mut b, T0 + 1);
    b.accept_contact(&a.root(), T0 + 2).expect("accept");
    carry(&mut b, &mut a, T0 + 3);
    carry(&mut a, &mut b, T0 + 4);
    (a, b)
}

#[test]
fn read_marks_turn_ticks_blue_and_clear_unread() {
    let (mut a, mut b) = friends();
    let m1 = a.send_text(&b.root(), "one", None, T0 + 10).expect("send");
    let m2 = a.send_text(&b.root(), "two", None, T0 + 11).expect("send");
    carry(&mut a, &mut b, T0 + 12);
    let bob_view = b.contacts().expect("contacts");
    assert_eq!(bob_view[0].unread, 2);
    assert!(!a.message(m1.id).expect("m").expect("m").read);

    assert!(b.mark_read(&a.root(), T0 + 20).expect("mark"));
    assert!(!b.mark_read(&a.root(), T0 + 21).expect("nothing new"), "no second note");
    assert_eq!(b.contacts().expect("contacts")[0].unread, 0);
    let ev = carry(&mut b, &mut a, T0 + 22);
    assert!(ev.iter().any(|e| matches!(e, Event::MessagesRead { by_me: false, .. })));
    for m in [m1, m2] {
        let m = a.message(m.id).expect("m").expect("m");
        assert!(m.read && m.delivered);
    }
    // A message sent after the mark stays unread.
    let m3 = a.send_text(&b.root(), "three", None, T0 + 30).expect("send");
    assert!(!a.message(m3.id).expect("m").expect("m").read);
}

#[test]
fn profiles_carry_name_and_picture_to_approved_contacts() {
    let (mut a, mut b) = friends();
    // The welcome notes already carried Alice's first profile (just her name).
    assert_eq!(b.person(&a.root(), T0).expect("person").name, "Alice");
    let jpeg = vec![0xFFu8, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4];
    let p = a
        .set_profile(
            "Alice Sok",
            AvatarChange::Set { bytes: jpeg.clone(), mime_type: "image/jpeg".into() },
            T0 + 50,
        )
        .expect("profile");
    assert_eq!(a.name(), "Alice Sok");
    let sha = p.avatar.as_ref().expect("avatar").sha256_hex.clone();
    assert_eq!(&a.avatar(&a.root()).expect("own").expect("own").1[..], &jpeg[..]);

    let due = a.due(T0 + 51).expect("due");
    let envs: Vec<_> = due.iter().flat_map(|o| o.envelopes.clone()).collect();
    assert_eq!(a.blobs_of(&envs).expect("offer"), vec![sha.clone()]);
    let ev = carry(&mut a, &mut b, T0 + 51);
    assert!(ev.iter().any(|e| matches!(e, Event::ProfileChanged { .. })));
    let alice = b.person(&a.root(), T0 + 52).expect("person");
    assert_eq!(
        (alice.name.as_str(), alice.avatar.as_deref(), alice.avatar_ready),
        ("Alice Sok", Some(&sha[..]), false)
    );
    assert_eq!(b.contacts().expect("c")[0].name, "Alice Sok");

    // Bob asks for the picture (`need`) and keeps it.
    assert_eq!(b.wanted_blobs(&envs).expect("need"), vec![sha.clone()]);
    let data = a.blob(&sha).expect("blob").expect("held");
    let ev = b.store_blob(&sha, &data, T0 + 53).expect("store");
    assert!(matches!(&ev[..], [Event::ProfileChanged { root_hex }] if *root_hex == hex::encode(a.root())));
    let (mime, bytes) = b.avatar(&a.root()).expect("avatar").expect("arrived");
    assert_eq!((mime.as_str(), &bytes[..]), ("image/jpeg", &jpeg[..]));

    // Removing the picture; an older profile never wins.
    a.set_profile("Alice Sok", AvatarChange::Remove, T0 + 60).expect("remove");
    carry(&mut a, &mut b, T0 + 61);
    assert!(b.person(&a.root(), T0 + 62).expect("p").avatar.is_none());
    assert!(a.set_profile("", AvatarChange::Keep, T0 + 70).is_err());
    assert!(
        a.set_profile(
            "A",
            AvatarChange::Set { bytes: vec![0; 600_000], mime_type: "image/jpeg".into() },
            T0 + 70
        )
        .is_err()
    );
    assert!(
        a.set_profile("A", AvatarChange::Set { bytes: vec![1], mime_type: "image/gif".into() }, T0 + 70)
            .is_err()
    );
}

#[test]
fn a_long_text_goes_as_several_messages_in_order() {
    let (mut a, mut b) = friends();
    let line = "a line of a pasted log\n";
    let long = line.repeat(400); // 9,200 characters
    let first = a.send_text(&b.root(), &long, None, T0 + 10).expect("send");
    carry(&mut a, &mut b, T0 + 12);
    let got = b.messages(&a.root(), 50).expect("messages");
    let texts: Vec<&str> =
        got.iter().filter(|m| m.text.contains("pasted log")).map(|m| m.text.as_str()).collect();
    assert_eq!(texts.len(), 3, "4,096 characters at most each");
    assert!(texts.iter().all(|t| t.chars().count() <= 4096 && t.trim_end().ends_with("log")));
    assert_eq!(texts.join("\n"), long, "in order, cut at line breaks");
    assert_eq!(first.text, texts[0]);
}
