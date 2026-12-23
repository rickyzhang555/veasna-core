//! P2P groups (PROTOCOL §4.8) between three accounts, envelopes carried by hand.

use veasna_core::{Core, Event, Store};

const T0: i64 = 1_767_225_600_000;

fn core(name: &str) -> Core {
    Core::create(Store::open(":memory:", &[7; 32]).expect("store"), name, T0).expect("account")
}

/// Delivers everything due from `from` to `to`'s device; returns the events.
fn carry(from: &mut Core, to: &mut Core, now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    for o in from.due(now).expect("due") {
        if o.device_sign_pub != to.cert().device_sign_pub {
            continue;
        }
        let mut ids = Vec::new();
        for e in &o.envelopes {
            if let Ok(ev) = to.receive(e, now) {
                events.push(ev);
            }
            ids.push(e.id.clone());
        }
        from.delivered(&o.device_sign_pub, &ids).expect("delivered");
    }
    events
}

fn befriend(a: &mut Core, b: &mut Core, t: i64) {
    let link = b.card_link("", &[], t).expect("link");
    a.add_contact(&link, "", t).expect("add");
    carry(a, b, t + 1);
    b.accept_contact(&a.root(), t + 2).expect("accept");
    carry(b, a, t + 3);
    carry(a, b, t + 4);
}

#[test]
fn a_group_of_three_where_two_are_strangers() {
    let (mut a, mut b, mut c) = (core("Alice"), core("Bob"), core("Chan"));
    befriend(&mut a, &mut b, T0);
    befriend(&mut a, &mut c, T0 + 10);
    // Bob and Chan don't know each other.
    assert!(a.create_group("Trip", &[], T0 + 20).is_err(), "needs someone");
    let stranger = core("Dara");
    assert!(a.create_group("Trip", &[stranger.root()], T0 + 20).is_err(), "contacts only");

    let g = a.create_group("Trip", &[b.root(), c.root()], T0 + 20).expect("group");
    assert_eq!((g.title.as_str(), g.epoch, g.members.len()), ("Trip", 1, 3));
    let uid: [u8; 32] = hex::decode(&g.uid_hex).expect("hex").try_into().expect("32");

    let ev = carry(&mut a, &mut b, T0 + 21);
    assert!(ev.iter().any(|e| matches!(e, Event::GroupChanged { .. })), "{ev:?}");
    assert!(b.is_group(&uid).expect("b"));
    let bg = b.group(&uid).expect("g").expect("g");
    assert_eq!(bg.title, "Trip");
    let chan = bg.members.iter().find(|m| m.root_hex == hex::encode(c.root())).expect("chan listed");
    assert!(!chan.contact);

    // Bob writes before Chan has the key: Chan keeps it until the key comes.
    let sent = b.send_text(&uid, "Hi all", None, T0 + 22).expect("send");
    assert_eq!(sent.sender_hex, hex::encode(b.root()));
    assert_eq!(b.messages(&uid, 5).expect("own").len(), 1, "our own message shows in the group");
    carry(&mut b, &mut a, T0 + 23);
    let am = a.messages(&uid, 5).expect("m");
    assert_eq!(am.last().map(|m| (m.text.as_str(), m.sender_name.as_str())), Some(("Hi all", "Bob")));
    // Bob learned Chan's device from the group_devices note, so he reaches him directly.
    let ev = carry(&mut b, &mut c, T0 + 24);
    assert!(ev.iter().all(|e| matches!(e, Event::Ignored)), "no key yet: {ev:?}");
    assert!(c.messages(&uid, 5).expect("m").is_empty());
    carry(&mut a, &mut c, T0 + 25);
    let cm = c.messages(&uid, 5).expect("m");
    assert_eq!(cm.last().map(|m| m.text.as_str()), Some("Hi all"), "opened once the key came");
    let cg = c.group(&uid).expect("g").expect("g");
    assert_eq!(
        cg.members.iter().find(|m| m.root_hex == hex::encode(b.root())).map(|m| m.name.as_str()),
        Some("Bob")
    );
    assert_eq!(cg.unread, 1);
    assert!(c.mark_read(&uid, T0 + 26).expect("read"));
    assert_eq!(c.group(&uid).expect("g").expect("g").unread, 0);

    // Chan reacts; Bob sees it although they aren't contacts.
    c.react(&uid, &sent.env_id, "👍", T0 + 27).expect("react");
    carry(&mut c, &mut b, T0 + 28);
    let m = b.message(sent.id).expect("m").expect("m");
    assert_eq!(m.reactions, vec![("👍".to_string(), hex::encode(c.root()))]);

    // Alice takes Chan out: a new key that Chan never gets.
    let g2 = a.update_group(&uid, None, Some(&[b.root()]), T0 + 30).expect("rotate");
    assert_eq!((g2.epoch, g2.members.len()), (2, 2));
    carry(&mut a, &mut b, T0 + 31);
    assert_eq!(b.group(&uid).expect("g").expect("g").epoch, 2);
    // Chan gets only the note that he was taken out (§4.8.9), never the key.
    carry(&mut a, &mut c, T0 + 31);
    let cg = c.group(&uid).expect("g").expect("g");
    assert!(cg.removed && cg.left, "{cg:?}");
    assert_eq!(cg.epoch, 1, "no key of epoch 2");
    assert!(!c.is_group(&uid).expect("c"));
    b.send_text(&uid, "Just us", None, T0 + 32).expect("send");
    assert!(
        b.due(T0 + 32).expect("due").iter().all(|o| o.device_sign_pub != c.cert().device_sign_pub
            || o.envelopes.iter().all(|e| e.group_epoch != Some(2))),
        "Chan gets nothing of epoch 2"
    );
    carry(&mut b, &mut a, T0 + 33);
    assert_eq!(a.messages(&uid, 5).expect("m").last().map(|m| m.text.as_str()), Some("Just us"));

    // Bob leaves: Alice gets a key without him.
    b.leave_group(&uid, T0 + 40).expect("leave");
    assert!(!b.is_group(&uid).expect("b"));
    assert!(b.send_text(&uid, "still here?", None, T0 + 41).is_err());
    carry(&mut b, &mut a, T0 + 42);
    let ag = a.group(&uid).expect("g").expect("g");
    assert_eq!((ag.epoch, ag.members.len()), (3, 1));
}

#[test]
fn a_stranger_cannot_hand_out_keys() {
    let (mut a, mut b) = (core("Alice"), core("Bob"));
    befriend(&mut a, &mut b, T0);
    let g = a.create_group("Two", &[b.root()], T0 + 5).expect("group");
    let uid: [u8; 32] = hex::decode(&g.uid_hex).expect("hex").try_into().expect("32");
    carry(&mut a, &mut b, T0 + 6);
    // Bob blocks Alice: her next key is refused.
    b.block(&a.root(), T0 + 7).expect("block");
    a.update_group(&uid, Some("Renamed"), None, T0 + 8).expect("rotate");
    carry(&mut a, &mut b, T0 + 9);
    assert_eq!(b.group(&uid).expect("g").expect("g").title, "Two");
}
