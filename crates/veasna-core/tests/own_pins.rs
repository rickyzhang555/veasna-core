//! Pins follow the account's devices (PROTOCOL §7.4): three devices of one account pin and
//! unpin, trade notes until nothing moves, and end with the same pins, without an echo loop.

use veasna_core::{Core, Store};
use veasna_proto::envelope::Envelope;

const T0: i64 = 1_767_225_600_000;
const HOUR: i64 = 3_600_000;

fn store() -> Store {
    Store::open(":memory:", &[7; 32]).expect("store")
}

/// What one delivery round moved (duplicates by a second route included).
#[derive(Default, Debug, Clone, Copy)]
struct Moved {
    envelopes: usize,
}

/// One delivery round: every device's queued envelopes go to the device they are for, and
/// what it left in the own relay mailbox goes to every other device of its account. `drop_for` loses
/// everything for that device (it is away).
fn round(devs: &mut [&mut Core], now: i64, drop_for: Option<usize>) -> Moved {
    let mut moved = Moved::default();
    let keys: Vec<_> = devs.iter().map(|d| d.cert().device_sign_pub).collect();
    let roots: Vec<_> = devs.iter().map(|d| d.root()).collect();
    for i in 0..devs.len() {
        let mut deliveries: Vec<(usize, Envelope)> = Vec::new();
        for o in devs[i].due(now).expect("due") {
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            if let Some(j) = keys.iter().position(|k| *k == o.device_sign_pub) {
                deliveries.extend(o.envelopes.into_iter().map(|e| (j, e)));
            }
            devs[i].delivered(&o.device_sign_pub, &ids).expect("delivered");
        }
        let mail = devs[i].own_mail_due().expect("own mail");
        let ids: Vec<String> = mail.iter().map(|e| e.id.clone()).collect();
        devs[i].own_mailed(&ids, now).expect("mailed");
        for e in mail {
            for j in (0..devs.len()).filter(|j| *j != i && roots[*j] == roots[i]) {
                deliveries.push((j, e.clone()));
            }
        }
        for (j, e) in deliveries {
            if Some(j) == drop_for {
                continue;
            }
            moved.envelopes += 1;
            devs[j].receive(&e, now).expect("receive");
        }
    }
    moved
}

/// What each device shows: pinned messages of the chat with `peer`, by `random_id` (local ids
/// differ between devices).
fn shown(d: &Core, peer: &veasna_proto::identity::PublicKey) -> Vec<i64> {
    d.pinned_messages(peer).expect("pins").iter().map(|m| m.random_id).collect()
}

/// Three devices of Alice, all known to each other, all with Bob as a contact, and four messages
/// in the chat with Bob on every device.
fn setup() -> (Core, Core, Core, Core, Vec<i64>) {
    let mut a1 = Core::create(store(), "Alice", T0).expect("a1");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    let link = bob.card_link("https://relay.example.org/", &[], T0).expect("link");
    a1.add_contact(&link, "hi", T0).expect("add");
    round(&mut [&mut a1, &mut bob], T0 + 1, None);
    bob.accept_contact(&a1.root(), T0 + 2).expect("accept");
    round(&mut [&mut a1, &mut bob], T0 + 3, None);
    round(&mut [&mut a1, &mut bob], T0 + 4, None);

    let mut a2 = Core::restore(store(), &a1.phrase(), "Alice", T0 + 10).expect("a2");
    let mut a3 = Core::restore(store(), &a1.phrase(), "Alice", T0 + 10).expect("a3");
    for d in [&mut a1, &mut a2, &mut a3] {
        d.announce_self(T0 + 11).expect("announce");
    }
    round(&mut [&mut a1, &mut a2, &mut a3], T0 + 12, None);
    a1.sync_contacts(T0 + 13).expect("contacts");
    round(&mut [&mut a1, &mut a2, &mut a3], T0 + 14, None);
    for d in [&a1, &a2, &a3] {
        assert_eq!(d.own_devices(T0 + 14).expect("devices").len(), 3);
        assert_eq!(d.contacts().expect("contacts").len(), 1);
    }
    let mut ids = Vec::new();
    for (i, t) in ["one", "two", "three", "four"].iter().enumerate() {
        ids.push(a1.send_text(&bob.root(), t, None, T0 + 20 + i as i64).expect("send").random_id);
    }
    round(&mut [&mut a1, &mut a2, &mut a3, &mut bob], T0 + 30, None);
    for d in [&a2, &a3] {
        assert_eq!(d.messages(&bob.root(), 10).expect("messages").len(), 4, "own copies arrived");
    }
    (a1, a2, a3, bob, ids)
}

/// The local id of the message with `random_id` on device `d`.
fn local(d: &Core, peer: &veasna_proto::identity::PublicKey, random_id: i64) -> i64 {
    d.messages(peer, 10).expect("messages").iter().find(|m| m.random_id == random_id).expect("message").id
}

/// Runs rounds (each device sends its marked pins, then delivery) until nothing moves. Returns
/// the notes the devices queued and the rounds it took.
fn settle(devs: &mut [&mut Core], now: &mut i64) -> (usize, usize) {
    let mut notes = 0;
    for rounds in 1..=10 {
        *now += 3_000;
        for d in devs.iter_mut() {
            notes += d.send_own_pins(*now).expect("send pins");
        }
        if round(devs, *now, None).envelopes == 0 {
            return (notes, rounds);
        }
    }
    panic!("pins never settled");
}

#[test]
fn pins_settle_on_three_devices_without_a_loop() {
    let (mut a1, mut a2, mut a3, bob, ids) = setup();
    let peer = bob.root();
    let mut now = T0 + HOUR;

    // Each device pins and unpins on its own, crossing: a1 pins m0 and m1, a2 pins m2, a3 pins
    // m1 later and then unpins it, and a2 and a3 pin m3 at the same clock (higher dev wins).
    a1.pin_message(&peer, local(&a1, &peer, ids[0]), now).expect("pin");
    a1.pin_message(&peer, local(&a1, &peer, ids[1]), now + 1).expect("pin");
    a2.pin_message(&peer, local(&a2, &peer, ids[2]), now + 2).expect("pin");
    a3.pin_message(&peer, local(&a3, &peer, ids[1]), now + 3).expect("pin");
    a3.unpin_message_at(&peer, local(&a3, &peer, ids[1]), now + 4).expect("unpin");
    a2.pin_message(&peer, local(&a2, &peer, ids[3]), now + 5).expect("pin");
    a3.pin_message(&peer, local(&a3, &peer, ids[3]), now + 5).expect("pin");
    a2.unpin_message_at(&peer, local(&a2, &peer, ids[3]), now + 6).expect("unpin");

    let (notes, rounds) = settle(&mut [&mut a1, &mut a2, &mut a3], &mut now);
    // One note per device per conversation: the pins went out once and were never sent back.
    assert_eq!(notes, 3, "notes sent");
    assert_eq!(rounds, 2, "one round carries them, the next is quiet");
    let want = shown(&a1, &peer);
    assert_eq!(want, vec![ids[2], ids[0]], "m1 unpinned later on a3; m3 unpinned on a2 last");
    assert_eq!(shown(&a2, &peer), want);
    assert_eq!(shown(&a3, &peer), want);

    // Quiet stays quiet: nothing is marked by what was received.
    let (more, _) = settle(&mut [&mut a1, &mut a2, &mut a3], &mut now);
    assert_eq!(more, 0, "no echo");
}

#[test]
fn equal_clocks_go_to_the_higher_device_key() {
    let (mut a1, mut a2, mut a3, bob, ids) = setup();
    let peer = bob.root();
    let mut now = T0 + HOUR;
    // a1 pins m0 at `now`; a2 pins it then unpins it so its unpin also lands on `now + 1`, and
    // a1 re-pins at `now + 1` too: one clock, two devices, two states.
    a1.pin_message(&peer, local(&a1, &peer, ids[0]), now).expect("pin");
    a2.pin_message(&peer, local(&a2, &peer, ids[0]), now - 10).expect("pin");
    a2.unpin_message_at(&peer, local(&a2, &peer, ids[0]), now + 1).expect("unpin");
    a1.pin_message(&peer, local(&a1, &peer, ids[0]), now + 1).expect("re-pin");
    settle(&mut [&mut a1, &mut a2, &mut a3], &mut now);
    let a1_wins = a1.cert().device_sign_pub > a2.cert().device_sign_pub;
    let want = if a1_wins { vec![ids[0]] } else { vec![] };
    for d in [&a1, &a2, &a3] {
        assert_eq!(shown(d, &peer), want);
    }
}

#[test]
fn a_device_that_was_away_asks_and_catches_up() {
    let (mut a1, mut a2, mut a3, bob, ids) = setup();
    let peer = bob.root();
    let mut now = T0 + HOUR;
    // Asks once at start; the others answer, even holding nothing, and nobody answers those.
    for d in [&mut a1, &mut a2, &mut a3] {
        assert!(d.ask_own_pins(now).expect("ask"));
        assert!(!d.ask_own_pins(now + 1).expect("ask"), "once a day");
    }
    let first = round(&mut [&mut a1, &mut a2, &mut a3], now, None);
    let answers = round(&mut [&mut a1, &mut a2, &mut a3], now + 1, None);
    let after = round(&mut [&mut a1, &mut a2, &mut a3], now + 2, None);
    assert!(first.envelopes > 0 && answers.envelopes > 0);
    assert_eq!(after.envelopes, 0, "a snapshot is never answered");

    // a3 is away while a1 pins and a2 unpins; the own mailbox gave those notes to a2 only.
    now += HOUR;
    a1.pin_message(&peer, local(&a1, &peer, ids[0]), now).expect("pin");
    a1.pin_message(&peer, local(&a1, &peer, ids[1]), now).expect("pin");
    a1.send_own_pins(now).expect("send");
    round(&mut [&mut a1, &mut a2, &mut a3], now, Some(2));
    a2.unpin_message_at(&peer, local(&a2, &peer, ids[1]), now + 1).expect("unpin");
    a2.send_own_pins(now + 1).expect("send");
    round(&mut [&mut a1, &mut a2, &mut a3], now + 1, Some(2));
    assert!(shown(&a3, &peer).is_empty(), "a3 missed them");

    // Within the day a3 does not ask again; after it, its ask brings both changes.
    assert!(!a3.ask_own_pins(now + 2).expect("ask"));
    now += 24 * HOUR;
    assert!(a3.ask_own_pins(now).expect("ask"));
    let (notes, _) = settle(&mut [&mut a1, &mut a2, &mut a3], &mut now);
    assert_eq!(notes, 0, "only answers moved, no deltas");
    for d in [&a1, &a2, &a3] {
        assert_eq!(shown(d, &peer), vec![ids[0]]);
    }

    // A second ask within 30 minutes gets no new answer from the same devices.
    let before = round(&mut [&mut a1, &mut a2, &mut a3], now, None).envelopes;
    assert_eq!(before, 0);
    a3.set_store_meta_i64("own_pins_asked_ms", 0).expect("forget the ask");
    assert!(a3.ask_own_pins(now + 1).expect("ask"));
    let asked = round(&mut [&mut a1, &mut a2, &mut a3], now + 2, None).envelopes;
    let answered = round(&mut [&mut a1, &mut a2, &mut a3], now + 3, None).envelopes;
    assert!(asked > 0, "the ask reached a1 and a2");
    assert_eq!(answered, 0, "answered at most once per 30 minutes");
}
