//! Checks veasna-proto against test-vectors/vectors.json (see test-vectors/README.md).

use serde_json::Value;
use veasna_proto::envelope::{self, Envelope, Kind, Randomness, Seal};
use veasna_proto::identity::*;
use veasna_proto::{Error, beacon, blob, honour, relay_list::SignedRelayList};

const VECTORS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/vectors.json"));

fn v() -> Value {
    serde_json::from_str(VECTORS).expect("vectors.json parses")
}

fn h32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().expect("hex string")).expect("hex").try_into().expect("32 bytes")
}

fn h12(v: &Value) -> [u8; 12] {
    hex::decode(v.as_str().expect("hex string")).expect("hex").try_into().expect("12 bytes")
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

struct Party {
    root: RootKey,
    dev: DeviceKeys,
}

fn party(v: &Value, who: &str) -> Party {
    let k = &v["keys"][who];
    let p = Party {
        root: RootKey::from_seed(&h32(&k["root_seed"])),
        dev: DeviceKeys::from_secrets(&h32(&k["device_sign_seed"]), &h32(&k["device_enc_sk"])),
    };
    assert_eq!(p.root.public(), h32(&k["root_pub"]), "{who} root_pub");
    assert_eq!(p.dev.sign_public(), h32(&k["device_sign_pub"]), "{who} device_sign_pub");
    assert_eq!(p.dev.enc_public(), h32(&k["device_enc_pub"]), "{who} device_enc_pub");
    p
}

const T0: i64 = 1_767_225_600_000;

fn certs(v: &Value) -> (Party, Party, DeviceCert, DeviceCert) {
    let a = party(v, "alice");
    let b = party(v, "bob");
    let exp = T0 + 365 * DAY_MS;
    let ac = DeviceCert::issue(&a.root, a.dev.sign_public(), a.dev.enc_public(), 1, T0, exp);
    let bc = DeviceCert::issue(&b.root, b.dev.sign_public(), b.dev.enc_public(), 1, T0, exp);
    (a, b, ac, bc)
}

#[test]
fn device_certificate_and_revocation() {
    let v = v();
    let (a, _, ac, bc) = certs(&v);
    assert_eq!(ac.to_bytes().to_vec(), bytes(&v["device_certificate"]["hex"]));
    assert_eq!(bc.to_bytes().to_vec(), bytes(&v["bob_device_certificate"]["hex"]));
    assert_eq!(DeviceCert::verify(&ac.to_bytes(), T0, &[]).expect("valid"), ac);

    let rev = Revocation::issue(&a.root, a.dev.sign_public(), 1, T0 + 1000);
    assert_eq!(rev.to_bytes().to_vec(), bytes(&v["device_revocation"]["hex"]));
    let rev = Revocation::verify(&rev.to_bytes()).expect("valid revocation");
    assert_eq!(DeviceCert::verify(&ac.to_bytes(), T0, &[rev]), Err(Error::Revoked));

    // Expiry, tampering and the order of checks.
    assert_eq!(DeviceCert::verify(&ac.to_bytes(), T0 + 366 * DAY_MS, &[]), Err(Error::Expired));
    let mut bad = ac.to_bytes();
    bad[120] ^= 1;
    assert_eq!(DeviceCert::parse(&bad), Err(Error::BadSignature));
    bad[0] ^= 1;
    assert_eq!(DeviceCert::parse(&bad), Err(Error::WrongMagic));
    assert_eq!(DeviceCert::parse(&bad[..199]), Err(Error::WrongLength));
}

#[test]
fn derived_ids() {
    let v = v();
    let d = &v["derived_ids"];
    let (a, b, _, _) = certs(&v);
    let (ar, br) = (a.root.public(), b.root.public());
    let conv = dm_conv_uid(&ar, &br);
    assert_eq!(conv, h32(&d["dm_conv_uid"]));
    assert_eq!(dm_conv_uid(&br, &ar), conv, "order does not matter");
    assert_eq!(mailbox_tag(&br), h32(&d["mailbox_tag_bob"]));
    assert_eq!(identity_fingerprint(&ar), d["identity_fingerprint_alice"]);
    assert_eq!(safety_number(&ar, &br), d["safety_number"]);
    assert_eq!(safety_number(&br, &ar), d["safety_number"]);
    assert_eq!(local_dm_chat_id(&conv), d["local_dm_chat_id"].as_u64().expect("u64"));
    assert_eq!(hex::encode(device_enc_id(&b.dev.enc_public())), d["device_enc_id_bob"]);
}

#[test]
fn phrase_round_trip() {
    // BIP-39 reference vector: all-zero 256-bit entropy.
    let zero = [0u8; 32];
    let words = seed_to_phrase(&zero);
    assert_eq!(words.as_str(), format!("{} art", ["abandon"; 23].join(" ")));
    assert_eq!(*phrase_to_seed(&format!("  {}  ", words.to_uppercase())).expect("parses"), zero);
    let root = RootKey::generate();
    assert_eq!(*phrase_to_seed(&root.phrase()).expect("parses"), *root.seed());
    assert!(phrase_to_seed("abandon abandon abandon").is_err());
    assert!(phrase_to_seed(&format!("{} abandon", ["abandon"; 23].join(" "))).is_err(), "checksum");
}

fn vector_seal(v: &Value) -> (Party, Party, DeviceCert, DeviceCert, Envelope) {
    let (a, b, ac, bc) = certs(v);
    let e = &v["envelope"];
    let input = &e["input"];
    let body = input["body_json"].as_str().expect("body");
    let hlc = T0 + 123;
    let seal = Seal {
        kind: Kind::Message,
        conv_uid: dm_conv_uid(&a.root.public(), &b.root.public()),
        mailbox_tag: mailbox_tag(&b.root.public()),
        hlc_ms: hlc,
        random_id: 42,
        expires_at_ms: hlc + envelope::DEFAULT_TTL_MS,
        body_json: body,
        sender: &a.dev,
        sender_cert: &ac,
        recipients: &[b.dev.enc_public(), a.dev.enc_public(), b.dev.enc_public()],
        pq_keys: &[],
        pq_signer: None,
    };
    let rnd = Randomness {
        cek: h32(&input["cek"]),
        payload_nonce: h12(&input["payload_nonce"]),
        wraps: input["wraps"]
            .as_array()
            .expect("wraps")
            .iter()
            .map(|w| (h32(&w["ephemeral_sk"]), h12(&w["nonce"])))
            .collect(),
        kem: vec![],
    };
    let sig_input =
        envelope::signature_input(Kind::Message, &seal.conv_uid, &seal.mailbox_tag, hlc, 42, body.as_bytes());
    assert_eq!(sig_input, bytes(&e["signature_input_hex"]));
    let env = envelope::seal_with(&seal, &rnd).expect("seals");
    (a, b, ac, bc, env)
}

#[test]
fn envelope_seal_matches_vector() {
    let v = v();
    let (_, _, _, _, env) = vector_seal(&v);
    let expected: Envelope = serde_json::from_value(v["envelope"]["envelope"].clone()).expect("envelope");
    assert_eq!(env, expected);
}

#[test]
fn envelope_open_by_both_devices() {
    let v = v();
    let (a, b, ac, _, env) = vector_seal(&v);
    let wire = env.to_json();
    let env = Envelope::from_json(&wire).expect("parses");
    for who in [&b.dev, &a.dev] {
        let o = env.open(who, T0 + 1000, &[]).expect("opens");
        assert_eq!(o.body_json, v["envelope"]["input"]["body_json"]);
        assert_eq!(o.sender_cert, ac);
        assert_eq!(o.kind, Kind::Message);
        assert_eq!(o.random_id, 42);
    }
    // A third device cannot open it until it is rewrapped (§7.2).
    let c = DeviceKeys::generate();
    assert_eq!(env.open(&c, T0, &[]).err(), Some(Error::NotForThisDevice));
    let mut synced = env.clone();
    synced.rewrap(&a.dev, &c.enc_public(), None).expect("rewraps");
    assert_eq!(synced.id, env.id);
    assert_eq!(
        synced.open(&c, T0, &[]).expect("opens after rewrap").body_json,
        v["envelope"]["input"]["body_json"]
    );
}

#[test]
fn envelope_refuses_tampering() {
    let v = v();
    let (a, b, _, _, env) = vector_seal(&v);
    let mut e = env.clone();
    e.hlc_ms += 1;
    assert!(e.open(&b.dev, T0, &[]).is_err(), "id no longer matches");
    let mut e = env.clone();
    e.hlc_ms += 1;
    e.id = e.compute_id().expect("id");
    assert_eq!(e.open(&b.dev, T0, &[]).err(), Some(Error::DecryptFailed), "aad covers hlc");
    let rev = Revocation::issue(&a.root, a.dev.sign_public(), 1, T0);
    assert_eq!(env.open(&b.dev, T0, &[rev]).err(), Some(Error::Revoked));
    assert_eq!(env.open(&b.dev, T0 + 400 * DAY_MS, &[]).err(), Some(Error::Expired));
    let big = "x".repeat(envelope::MAX_ENVELOPE + 1);
    assert_eq!(Envelope::from_json(&big).err(), Some(Error::TooLarge));
}

#[test]
fn envelope_keeps_unknown_fields_and_body_bytes() {
    let v = v();
    let (a, b, ac, _, _) = vector_seal(&v);
    // Unusual spacing and an unknown field must survive byte for byte (§4.4 step 3).
    let body = r#"{ "text" : "hi",  "future_field": [1, 2.50, {"x":null}], "p2p_only":true }"#;
    let env = envelope::seal(&Seal {
        kind: Kind::Edit,
        conv_uid: [7; 32],
        mailbox_tag: [8; 32],
        hlc_ms: T0,
        random_id: -5,
        expires_at_ms: 0,
        body_json: body,
        sender: &a.dev,
        sender_cert: &ac,
        recipients: &[b.dev.enc_public()],
        pq_keys: &[],
        pq_signer: None,
    })
    .expect("seals");
    let mut json: Value = serde_json::from_str(&env.to_json()).expect("json");
    json["sender_pq_sig"] = Value::String("abcd".into());
    let env2 = Envelope::from_json(&json.to_string()).expect("parses");
    assert_eq!(env2.extra.get("sender_pq_sig"), Some(&Value::String("abcd".into())));
    assert!(env2.to_json().contains("sender_pq_sig"));
    assert_eq!(env2.open(&b.dev, T0, &[]).expect("opens").body_json, body);
}

#[test]
fn blob_part_key_vectors() {
    let v = v();
    let p = &v["blob_part_key"];
    let key = [0x44u8; 32];
    for i in [0u32, 1, 4095] {
        assert_eq!(hex::encode(*blob::part_key(&key, i)), p["parts"][i.to_string()], "part {i}");
    }
    assert_eq!(blob::part_count(0), 1);
    assert_eq!(blob::part_count(blob::PART_PLAIN as u64), 1);
    assert_eq!(blob::part_count(blob::PART_PLAIN as u64 + 1), 2);
}

#[test]
fn blob_vectors() {
    let v = v();
    let b = &v["blob"];
    let plain: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    let key = [0x44u8; 32];
    let bl = blob::encrypt(&plain, &key).expect("encrypts");
    assert_eq!(bl.len() as u64, b["length"].as_u64().expect("len"));
    assert_eq!(hex::encode(blob::address(&bl)), b["sha256"]);
    assert_eq!(hex::encode(&bl[..64]), b["first_64_hex"]);
    assert_eq!(*blob::decrypt(&bl, &key).expect("decrypts"), plain);
    let empty = blob::encrypt(&[], &key).expect("encrypts");
    assert_eq!(hex::encode(&empty), b["empty_file_hex"]);
    assert!(blob::decrypt(&empty, &key).expect("decrypts").is_empty());
    // Truncation and tampering are caught.
    assert!(blob::decrypt(&bl[..bl.len() - 1], &key).is_err());
    let mut t = bl.clone();
    t[100] ^= 1;
    assert_eq!(blob::decrypt(&t, &key).err(), Some(Error::DecryptFailed));
    // Dropping the final chunk and fixing the length still fails: the final flag is in the aad.
    let mut cut = bl[..12 + 2 * (65_536 + 16)].to_vec();
    cut[4..12].copy_from_slice(&(2u64 * 65_536).to_be_bytes());
    assert!(blob::decrypt(&cut, &key).is_err());
}

#[test]
fn beacon_vector() {
    let v = v();
    let b = &v["beacon"];
    let pk = h32(&b["device_sign_pub"]);
    let now = b["now_ms"].as_i64().expect("now");
    assert_eq!(beacon::utc_day(now), b["utc_day"].as_i64().expect("day"));
    assert_eq!(hex::encode(beacon::tag(&pk, beacon::utc_day(now))), b["tag"]);
    let p = beacon::packet(&pk, now, 4242);
    let (tag, port) = beacon::parse(&p).expect("parses");
    assert_eq!(port, 4242);
    assert!(beacon::matches(&tag, &pk, now + DAY_MS));
    assert!(!beacon::matches(&tag, &pk, now + 3 * DAY_MS));
}

#[test]
fn relay_list_vector() {
    let v = v();
    let r = &v["relay_list"];
    let doc: SignedRelayList = serde_json::from_value(r["document"].clone()).expect("doc");
    let resigned = SignedRelayList::sign(&h32(&r["signing_seed"]), doc.list.clone());
    assert_eq!(resigned, doc);
    let key = h32(&r["document"]["key"]);
    let list = doc.verify(&[key], None, T0).expect("valid");
    assert_eq!(list.seq, 1);
    assert_eq!(list.relays[0].url, "https://relay.example.org/relay");
    assert_eq!(doc.verify(&[[0; 32]], None, T0).err(), Some(Error::UntrustedSigner));
    assert_eq!(doc.verify(&[key], Some(1), T0).err(), Some(Error::NotNewer));
    assert_eq!(doc.verify(&[key], None, T0 - 2 * DAY_MS).err(), Some(Error::FromTheFuture));
    let mut bad = doc.clone();
    bad.list = bad.list.replace("Example", "Evil");
    assert_eq!(bad.verify(&[key], None, T0).err(), Some(Error::BadSignature));
}

#[test]
fn honour_vectors() {
    let v = v();
    let issuer = h32(&v["honour_badge"]["issuer_pub"]);
    let c = honour::HonourCert::verify(&bytes(&v["honour_badge"]["hex"]), &[issuer]).expect("valid");
    assert_eq!(c.known_badges(), honour::bits::TESTER | honour::bits::CONTRIBUTOR);
    assert_eq!(c.subject, [0x22; 32]);
    assert_eq!(c.serial, 0x0102030405060708);
    let o = honour::HonourCert::verify(&bytes(&v["honour_badge_official"]["hex"]), &[issuer]).expect("valid");
    assert_eq!(honour::check(o.known_badges()), honour::Check::Official);
    // Bit 5 Early Bird: known, display only (not RANKED).
    let e =
        honour::HonourCert::verify(&bytes(&v["honour_badge_early_bird"]["hex"]), &[issuer]).expect("valid");
    assert_eq!(e.known_badges(), honour::bits::TESTER | honour::bits::EARLY_BIRD);
    assert_eq!(e.known_badges() & honour::bits::RANKED, honour::bits::TESTER);
    assert_eq!(honour::check(e.known_badges()), honour::Check::None);
    assert_eq!(
        honour::HonourCert::verify(&c.raw, &honour::TRUSTED_ISSUERS).err(),
        Some(Error::UntrustedSigner),
        "the test issuer is not the owner"
    );
    // Same date and serial: the greater bytes decide, the same way everywhere.
    let pick = honour::deciding([&c, &o], &[0x22; 32]).expect("one");
    assert_eq!(pick.raw, std::cmp::max(c.raw.clone(), o.raw.clone()));
    assert_eq!(identity_fingerprint(&honour::OWNER_ISSUER), "732F-F2E7-A306-A894-62E6-5916");
    assert_eq!(identity_fingerprint(&honour::OWNER_BACKUP_ISSUER), "7664-AF40-917B-55F8-3212-CC7B");
}

#[test]
fn frames_vector() {
    use veasna_proto::frames::{self, Frame, Message};
    let v = v();
    let f = &v["frames"];
    assert_eq!(hex::encode(frames::encode_json(&Message::BlobsDone).expect("enc")), f["blobs_done"]);
    assert_eq!(hex::encode(frames::encode_json(&Message::Ack { accepted: 1 }).expect("enc")), f["ack_1"]);
    let empty = bytes(&v["blob"]["empty_file_hex"]);
    let need = Message::Need { blobs: vec![hex::encode(blob::address(&empty))] };
    assert_eq!(hex::encode(frames::encode_json(&need).expect("enc")), f["need"]);
    let bf = frames::encode_blob(&empty).expect("enc");
    assert_eq!(hex::encode(&bf), f["blob_empty_file"]);

    // Decoding: a stream of frames, split at every byte.
    let mut stream = bytes(&f["blobs_done"]);
    stream.extend_from_slice(&bf);
    for cut in 0..stream.len() {
        assert!(frames::decode(&stream[..cut.min(4)]).expect("ok").is_none());
    }
    let (first, n) = frames::decode(&stream).expect("ok").expect("frame");
    assert_eq!(first, Frame::Json(Message::BlobsDone));
    let (second, m) = frames::decode(&stream[n..]).expect("ok").expect("frame");
    assert_eq!(n + m, stream.len());
    assert!(matches!(second, Frame::Blob { ref bytes, .. } if *bytes == empty));
    // Upper-case hex is accepted; a wrong hash, an unknown type and an oversized length are not.
    let mut upper = bf.clone();
    upper[5..69].make_ascii_uppercase();
    assert!(frames::decode(&upper).expect("ok").is_some());
    let mut wrong = bf.clone();
    wrong[70] ^= 1;
    assert!(frames::decode(&wrong).is_err());
    assert_eq!(frames::decode(&[9, 0, 0, 0, 0]).err(), Some(Error::Unsupported("frame type")));
    assert_eq!(frames::decode(&[1, 1, 0, 0, 1]).err(), Some(Error::TooLarge));
    // Unknown messages and unknown fields are tolerated.
    let j = br#"{"t":"hello","v":1,"cert_hex":"ab","announcements":"x","future":3}"#;
    let mut fr = vec![1, 0, 0, 0, j.len() as u8];
    fr.extend_from_slice(j);
    let (hello, _) = frames::decode(&fr).expect("ok").expect("frame");
    assert!(
        matches!(hello, Frame::Json(Message::Hello { v: 1, ref relay_list, .. }) if relay_list.is_empty())
    );
    let j = br#"{"t":"from_the_future","x":1}"#;
    let mut fr = vec![1, 0, 0, 0, j.len() as u8];
    fr.extend_from_slice(j);
    assert_eq!(frames::decode(&fr).expect("ok").expect("frame").0, Frame::Json(Message::Unknown));
}

#[test]
fn card_vectors() {
    use std::net::SocketAddr;
    use veasna_proto::card;
    let v = v();
    let (a, b, ac, _) = certs(&v);
    let relay = "https://relay.example.org/";
    let addr: SocketAddr = "203.0.113.7:4242".parse().expect("addr");
    let private = SocketAddr::from(([192, 168, 1, 9], 4242));
    let hint = card::DeviceHint {
        device_sign_pub: a.dev.sign_public(),
        relay: relay.into(),
        addrs: vec![addr, private],
        relays: Vec::new(),
    };

    let v1 = card::build_v1("Alice", std::slice::from_ref(&ac), std::slice::from_ref(&hint), &a.dev, T0)
        .expect("builds");
    assert_eq!(hex::encode(&v1), v["cards"]["v1_hex"], "the private address is left out");
    let v2 = card::build_v2("Alice", &ac, &a.dev, relay, &[addr, private], T0 / 1000).expect("builds");
    assert_eq!(hex::encode(&v2), v["cards"]["v2_hex"]);

    for (raw, version) in [(&v1, 1), (&v2, 2)] {
        for link in [card::to_link(raw), card::to_link(raw).replace("veasna://", "imcloud://")] {
            let c = card::parse_link(&link, T0).expect("valid");
            assert_eq!(c.version, version);
            assert_eq!(c.root_pub, a.root.public());
            assert_eq!(c.name, "Alice");
            assert_eq!(c.certs, vec![ac.clone()]);
            assert_eq!(c.issued_at_ms, T0);
            assert_eq!(c.hints, vec![card::DeviceHint { addrs: vec![addr], ..hint.clone() }]);
        }
        // Dated ahead, tampered, truncated.
        assert_eq!(card::parse(raw, T0 - 11 * 60 * 1000).err(), Some(Error::FromTheFuture));
        let mut t = raw.clone();
        let at = t.len() - 70;
        t[at] ^= 1;
        assert!(card::parse(&t, T0).is_err());
        assert!(card::parse(&raw[..raw.len() - 1], T0).is_err());
    }
    // Expired certificates leave a v1 card without a signer, and make a v2 card invalid.
    assert!(card::parse(&v1, T0 + 400 * DAY_MS).is_err());
    assert_eq!(card::parse(&v2, T0 + 400 * DAY_MS).err(), Some(Error::Expired));
    // A signer outside the card is refused when building.
    assert!(card::build_v1("Alice", std::slice::from_ref(&ac), &[], &b.dev, T0).is_err());
    // A never-expiring certificate round-trips through v2 (E = 0).
    let forever = DeviceCert::issue(&a.root, a.dev.sign_public(), a.dev.enc_public(), 3, T0, 0);
    let c =
        card::parse(&card::build_v2("", &forever, &a.dev, "", &[], T0 / 1000).expect("b"), T0).expect("p");
    assert_eq!(c.certs, vec![forever]);
    assert!(c.hints.is_empty());
}

#[test]
fn mailbox_passes_and_registration() {
    use veasna_proto::mailbox;
    let v = v();
    let (a, b) = (party(&v, "alice"), party(&v, "bob"));
    let m = &v["mailbox"];
    let seed = mailbox::pass_seed(&a.root, &b.root.public());
    assert_eq!(*seed, h32(&m["pass_seed"]));
    assert_eq!(mailbox::pass_public(&seed), h32(&m["pass_pub"]));
    let sig = mailbox::pass_sign(&seed, &[0x5a; 32]);
    assert_eq!(sig.to_vec(), bytes(&m["pass_sig"]));
    assert!(mailbox::pass_verify(&h32(&m["pass_pub"]), &[0x5a; 32], &sig));
    assert_eq!(mailbox::register_sig(&a.dev, &[0x7e; 32], &[0xc3; 32]).to_vec(), bytes(&m["register_sig"]));
    let hello = mailbox::encode_frame(&mailbox::Frame::Hello { v: 2 }).expect("frame");
    assert_eq!(hello, bytes(&m["hello_v2_frame"]));
}

#[test]
fn presence_beat() {
    use veasna_proto::mailbox::{self, BeatState};
    let v = v();
    let a = party(&v, "alice");
    let p = &v["presence_beat"];
    let tag = h32(&p["mailbox"]);
    assert_eq!(tag, veasna_proto::identity::mailbox_tag(&a.root.public()));
    assert_eq!(hex::encode(a.dev.sign_public()), p["device"]);
    let (seq, at) = (p["seq"].as_u64().expect("seq"), p["at_ms"].as_u64().expect("at_ms"));
    assert_eq!(mailbox::beat_sig(&a.dev, &tag, BeatState::Active, seq, at).to_vec(), bytes(&p["sig_active"]));
    assert_eq!(
        mailbox::beat_sig(&a.dev, &tag, BeatState::Offline, seq, at).to_vec(),
        bytes(&p["sig_offline"])
    );
    let f = mailbox::Frame::Beat { beat: mailbox::beat(&a.dev, &tag, BeatState::Active, seq, at) };
    assert_eq!(mailbox::encode_frame(&f).expect("encodes"), bytes(&p["beat_frame"]));
}

#[test]
fn presence_lookup_and_card_relays() {
    use veasna_proto::{card, mailbox};
    let v = v();
    let (a, b) = (party(&v, "alice"), party(&v, "bob"));
    let p = &v["presence_lookup"];
    // Bob signs with the pass Alice gave him.
    let seed = mailbox::pass_seed(&a.root, &b.root.public());
    let tag = h32(&p["mailbox"]);
    assert_eq!(tag, veasna_proto::identity::mailbox_tag(&a.root.public()));
    let at = p["at_ms"].as_u64().expect("at_ms");
    assert_eq!(mailbox::presence_lookup_sig(&seed, &tag, at).to_vec(), bytes(&p["sig"]));

    // A v2 card naming two relays (tag 0x03) beside the one in tag 0x02.
    let (_, _, ac, _) = certs(&v);
    let two = vec!["https://relay.example.org/".to_string(), "https://relay2.example.org/".to_string()];
    let raw = card::build_v2_relays("Alice", &ac, &a.dev, &two[0], &[], &two, T0 / 1000).expect("builds");
    assert_eq!(hex::encode(&raw), p["card_v2_relays_hex"]);
    let c = card::parse(&raw, T0).expect("valid");
    assert_eq!(c.hints.len(), 1);
    assert_eq!(c.hints[0].relay, two[0]);
    assert_eq!(c.hints[0].relay_urls(), two);
    // A v1 card carries them too, and readers without tag 0x03 still see tag 0x02's relay.
    let hint = card::DeviceHint {
        device_sign_pub: a.dev.sign_public(),
        relay: two[0].clone(),
        addrs: Vec::new(),
        relays: two.clone(),
    };
    let v1 = card::build_v1("Alice", std::slice::from_ref(&ac), std::slice::from_ref(&hint), &a.dev, T0)
        .expect("builds");
    assert_eq!(card::parse(&v1, T0).expect("valid").hints, vec![hint]);
}

#[test]
fn score_stamp() {
    let v = v();
    let r = &v["reputation"];
    let relay = h32(&r["relay_pub"]);
    let raw = bytes(&r["score_stamp"]);
    let s = veasna_proto::rep::ScoreStamp::verify(&raw, &[relay], None).expect("valid stamp");
    assert_eq!(s.subject, h32(&r["alice_pub"]));
    assert_eq!((s.score, s.level, s.name.as_str()), (105, 1, "sok77"));
    assert!(
        veasna_proto::rep::ScoreStamp::verify(&raw, &[h32(&r["bob_pub"])], None).is_err(),
        "unlisted relay"
    );
    let mut bad = raw.clone();
    bad[20] ^= 1;
    assert!(veasna_proto::rep::ScoreStamp::verify(&bad, &[relay], None).is_err(), "bad signature");
}

#[test]
fn certificate_announcement_and_account_sync_key() {
    let v = v();
    let (a, _, ac, _) = certs(&v);
    let root = a.root.public();
    let t = &v["cert_announcement"];
    let env =
        Envelope::announce(Kind::Cert, &ac.to_bytes(), &root, &mailbox_tag(&root), T0).expect("announce");
    assert_eq!(env.id, t["id"].as_str().expect("id"));
    assert_eq!(env.to_json(), t["json"].as_str().expect("json"));
    let back = Envelope::from_json(&env.to_json()).expect("parses");
    assert_eq!(back.announced().expect("announced"), (Kind::Cert, ac.to_bytes().to_vec()));
    let mut forged = back.clone();
    forged.ciphertext.replace_range(0..2, "00");
    assert!(forged.announced().is_err(), "the id covers the record");
    assert!(Envelope::announce(Kind::Message, &[], &root, &root, T0).is_err());

    let sync = a.root.account_sync_keys();
    assert_eq!(
        hex::encode(sync.enc_public()),
        v["keys"]["alice"]["account_sync_x25519_pub"].as_str().expect("hex")
    );
}

#[test]
fn link_vectors() {
    use veasna_proto::link::{EMOJI, LinkCode, sas, sas_text};
    let v = v();
    let t = &v["link"];
    let got = sas(&[0x5a; 32]);
    let want: Vec<u8> = t["sas_indexes"]
        .as_array()
        .expect("idx")
        .iter()
        .filter_map(|i| i.as_u64())
        .map(|i| i as u8)
        .collect();
    assert_eq!(got.to_vec(), want);
    assert_eq!(sas_text(got).0, t["sas_emoji"].as_str().expect("emoji"));
    let qr = LinkCode::Qr { slot: 482, secret: [0x11; 32], relay_endpoint: [0x22; 32] };
    assert_eq!(qr.display().as_str(), t["qr_link"].as_str().expect("link"));
    assert_eq!(qr.password().as_str(), t["qr_password"].as_str().expect("pw"));
    assert!(LinkCode::parse(t["qr_link"].as_str().expect("link")).expect("parse") == qr);
    assert_eq!(LinkCode::parse("482 51973").expect("digits").password().as_str(), "51973");
    let table = t["emoji"].as_array().expect("table");
    assert_eq!(table.len(), 64);
    for (i, row) in table.iter().enumerate() {
        assert_eq!(row[0].as_str(), Some(EMOJI[i].0));
        assert_eq!(row[1].as_str(), Some(EMOJI[i].1));
    }
}

#[test]
fn endorsement_and_name_records() {
    use veasna_proto::rep::{Endorsement, NameCert, fold, name_request_sig};
    let v = v();
    let r = &v["reputation"];
    let t = 1_765_000_000_000u64;
    let alice = RootKey::from_seed(&[0x22; 32]);
    let bob = RootKey::from_seed(&[0x44; 32]);
    let e = Endorsement::sign(&bob, &alice.public(), t, "met in person").expect("sign");
    assert_eq!(e.raw, bytes(&r["endorsement_bob_to_alice"]));
    let req = name_request_sig(&alice, "sok77", 1, 1).expect("req");
    assert_eq!(hex::encode(req), r["name_request_sig"].as_str().expect("sig"));
    let nc = NameCert::verify(&bytes(&r["name_cert_sok77"])).expect("cert");
    assert_eq!((nc.holder, nc.name.as_str(), nc.seq, nc.kind), (alice.public(), "sok77", 1, 1));
    assert_eq!(nc.registrar, h32(&r["relay_pub"]));
    let auto = NameCert::verify(&bytes(&r["name_cert_auto"])).expect("auto");
    assert_eq!(auto.name, r["auto_name_from_bytes_07_01_to_09"].as_str().expect("auto name"));
    assert_eq!(fold("s0k_77"), r["fold_s0k_77"].as_str().expect("fold"));
    let mut bad = bytes(&r["name_cert_sok77"]);
    bad[16] ^= 1;
    assert!(NameCert::verify(&bad).is_err());
    // A name witness by bob (a Verified member, say) and alice's directory profile.
    use veasna_proto::rep::{DirProfile, NameWitness, armor_name_cert};
    let w = NameWitness::sign(&bob, &nc.raw, t);
    assert_eq!(w.raw, bytes(&r["witness_bob"]));
    assert_eq!(hex::encode(w.cert_sha), r["name_cert_sha256"].as_str().expect("sha"));
    let back = NameWitness::verify(&w.raw).expect("witness");
    assert!(back.is_for(&nc.raw) && back.witness == bob.public());
    let mut bad = w.raw.clone();
    bad[30] ^= 1;
    assert!(NameWitness::verify(&bad).is_err());
    let d = DirProfile::sign(&alice, 1, "Sokha", [9; 32], t).expect("profile");
    assert_eq!(d.raw, bytes(&r["dir_profile"]));
    assert_eq!(DirProfile::verify(&d.raw).expect("dir").display, "Sokha");
    let file = armor_name_cert(&nc.raw, &[w.raw]);
    assert!(file.starts_with("-----BEGIN VEASNA NAME CERTIFICATE-----\n"));
    assert!(file.contains("-----END VEASNA NAME WITNESS-----\n"));
}

#[test]
fn waveform() {
    let v = v();
    let samples: Vec<u8> = (0..100).map(|i| (i % 32) as u8).collect();
    let packed = veasna_proto::body::pack_waveform(&samples);
    assert_eq!(packed.to_vec(), bytes(&v["waveform"]["packed_hex"]));
    assert_eq!(veasna_proto::body::unpack_waveform(&packed), samples);
}

#[test]
fn pq_wrap() {
    use veasna_proto::envelope::{Recipient, unwrap_entry};
    use veasna_proto::identity::DeviceKeys;
    let v = v();
    let p = &v["pq_wrap"];
    let i = &p["input"];
    let sk = h32(&i["recipient_x25519_sk"]);
    let keys = DeviceKeys::from_secrets(&[7; 32], &sk);
    let ek = veasna_proto::pq::ek_of(&keys);
    assert_eq!(veasna_proto::sha256(&[&ek]).to_vec(), bytes(&p["mlkem_ek_sha256"]));
    let r: Recipient = serde_json::from_value(p["recipient"].clone()).expect("recipient");
    let (conv, mbox) = (h32(&i["conv_uid"]), h32(&i["mailbox_tag"]));
    assert_eq!(unwrap_entry(&r, &keys, &conv, &mbox).expect("hybrid unwrap").to_vec(), bytes(&i["cek"]));
    // A changed ciphertext gives another ML-KEM secret, so the wrap no longer opens.
    let mut bad = r.clone();
    bad.ephemeral_pub.replace_range(100..102, if &bad.ephemeral_pub[100..102] == "00" { "01" } else { "00" });
    assert!(unwrap_entry(&bad, &keys, &conv, &mbox).is_err());
}

#[test]
fn groups() {
    use veasna_proto::envelope::{Randomness, seal_with};
    use veasna_proto::group::{self, GroupEvent, GroupSeal};
    let v = v();
    let g = &v["groups"];
    let (a, b, ac, _) = certs(&v);
    let (uid, gkey) = ([0x61u8; 32], [0x62u8; 32]);
    assert_eq!(group::group_mailbox_tag(&uid).to_vec(), bytes(&g["group_mailbox_tag"]));

    // The init event to Bob: an ordinary sealed envelope, kind 7, to his mailbox.
    let body = g["init_event"]["body_json"].as_str().expect("body");
    let ev = seal_with(
        &Seal {
            kind: Kind::GroupEvent,
            conv_uid: uid,
            mailbox_tag: mailbox_tag(&b.root.public()),
            hlc_ms: T0 + 200,
            random_id: 0,
            expires_at_ms: 0,
            body_json: body,
            sender: &a.dev,
            sender_cert: &ac,
            recipients: &[b.dev.enc_public()],
            pq_keys: &[],
            pq_signer: None,
        },
        &Randomness {
            cek: [0x64; 32],
            payload_nonce: [0x65; 12],
            wraps: vec![([0x66; 32], [0x67; 12])],
            kem: vec![],
        },
    )
    .expect("seals");
    assert_eq!(serde_json::to_value(&ev).expect("json"), g["init_event"]["envelope"]);
    let opened = ev.open(&b.dev, T0 + 201, &[]).expect("bob opens");
    #[derive(serde::Deserialize)]
    struct B {
        group_event: GroupEvent,
    }
    let e: B = serde_json::from_str(&opened.body_json).expect("body");
    let k = e.group_event.check().expect("checks");
    assert_eq!((k.epoch, k.key, k.title.as_str(), k.members.len()), (1, gkey, "Spec group", 2));
    let made = GroupEvent::new("init", &uid, "Spec group", 1, &gkey, &[b.root.public(), a.root.public()]);
    assert_eq!(made, e.group_event, "the same fields, members sorted");

    // A message sealed once with the epoch key.
    let m = &g["message"];
    let hlc = T0 + 300;
    let s = GroupSeal {
        kind: Kind::Message,
        group_uid: uid,
        epoch: 1,
        epoch_key: &gkey,
        hlc_ms: hlc,
        random_id: 77,
        expires_at_ms: hlc + 30 * DAY_MS,
        body_json: m["body_json"].as_str().expect("body"),
        sender: &a.dev,
        sender_cert: &ac,
        pq_signer: None,
    };
    assert_eq!(group::msg_key(&gkey, &uid, 1, &[0x63; 12]).to_vec(), bytes(&m["msg_key"]));
    assert_eq!(group::group_aad(Kind::Message, &uid, hlc, 77, hlc + 30 * DAY_MS, 1), bytes(&m["aad_hex"]));
    let env = group::seal_group_with(&s, &[0x63; 12]).expect("seals");
    assert_eq!(serde_json::to_value(&env).expect("json"), m["envelope"]);
    let back = Envelope::from_json(&m["envelope"].to_string()).expect("parses");
    assert_eq!(back.group_of().expect("structure"), Some((uid, 1)));
    let o = back.open_group(&gkey, hlc, &[]).expect("opens");
    assert_eq!(
        (o.sender_cert.user_root_pub, o.body_json.as_str()),
        (a.root.public(), m["body_json"].as_str().expect("b"))
    );
    assert!(back.open_group(&[0x60; 32], hlc, &[]).is_err(), "another key");
    assert!(back.open(&b.dev, hlc, &[]).is_err(), "not a 1:1 envelope");
    let mut wrong = back.clone();
    wrong.group_epoch = Some(2);
    assert!(wrong.group_of().is_err(), "the epoch is in the id");
}

const MLDSA_RECORDS: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/mldsa_records.json"));

fn ed_verify(public: &[u8; 32], msg: &[u8], sig: &[u8]) {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let sig = Signature::from_slice(sig).expect("64-byte signature");
    VerifyingKey::from_bytes(public).expect("key").verify(msg, &sig).expect("signature verifies");
}

#[test]
fn quick_drop() {
    use base64::Engine as _;
    let v = v();
    let q = &v["quick_drop"];
    let alice = party(&v, "alice");
    // §6.5.1 beacon
    let day = q["beacon"]["utc_day"].as_i64().expect("day");
    let tag =
        veasna_proto::sha256(&[b"ImCloud-QuickDrop-v1\0", &alice.dev.sign_public(), &day.to_be_bytes()]);
    let mut dgram = b"IQD1".to_vec();
    dgram.extend_from_slice(&tag[..16]);
    dgram.extend_from_slice(&50000u16.to_be_bytes());
    assert_eq!(dgram, bytes(&q["beacon"]["datagram"]));
    // §6.5.3 hello: the certificate and the signature over the handshake hash
    let hello: Value =
        serde_json::from_str(q["classic"]["hello_alice_json"].as_str().expect("json")).expect("hello");
    assert_eq!(hello["t"], "hello");
    let b64 = base64::engine::general_purpose::STANDARD;
    assert_eq!(
        b64.decode(hello["cert"].as_str().expect("cert")).expect("b64"),
        bytes(&v["device_certificate"]["hex"])
    );
    let mut msg = b"ImCloud Quick Drop v1 hello\0I".to_vec();
    msg.extend_from_slice(&bytes(&q["classic"]["handshake_hash"]));
    ed_verify(&alice.dev.sign_public(), &msg, &b64.decode(hello["sig"].as_str().expect("sig")).expect("b64"));
    // §6.5.2 framing: every Noise message is len(u16 BE) ‖ message; a control message starts with a
    // 4-byte length (one 20-byte transport message)
    for f in q["classic"]["drop"].as_array().expect("drop") {
        let w = bytes(&f["wire"]);
        let first = u16::from_be_bytes([w[0], w[1]]) as usize;
        assert!(2 + first <= w.len());
        if f["what"] != "file bytes" {
            assert_eq!(first, 4 + 16, "{}", f["what"]);
        }
    }
    assert_eq!(q["hybrid"]["msg1_len"], 32 + 16 + 8 + 1184);
}

#[test]
fn mldsa_records() {
    let v = v();
    let m = &v["mldsa"];
    let recs: Value = serde_json::from_str(MLDSA_RECORDS).expect("records");
    let alice = party(&v, "alice");
    let cert = bytes(&v["device_certificate"]["hex"]);
    let sha = |b: &[u8]| hex::encode(veasna_proto::sha256(&[b]));
    // §2.4.1 pq_cert v1 and v2: layout and the root's Ed25519 binding of its ML-DSA key
    for (name, magic, v2) in
        [("pq_cert_v1", b"imcloud-pqcert-1", false), ("pq_cert_v2", b"imcloud-pqcert-2", true)]
    {
        let r = bytes(&recs[name]);
        assert_eq!(r.len(), if v2 { 7501 } else { 5549 });
        assert_eq!(&r[..16], magic);
        assert_eq!(&r[16..216], &cert[..]);
        let root_pk = &r[216..2168];
        assert_eq!(sha(root_pk), m["root_mldsa_pub_sha256"].as_str().expect("sha"));
        let mut at = 2168;
        if v2 {
            assert_eq!(sha(&r[at..at + 1952]), m["device_mldsa_pub_sha256"].as_str().expect("sha"));
            at += 1952;
        }
        let issued = i64::from_be_bytes(r[at..at + 8].try_into().expect("8 bytes"));
        assert_eq!(issued, v["device_certificate"]["issued_at_ms"].as_i64().expect("t0") + 5000);
        let bind = &r[at + 8..at + 72];
        assert_eq!(hex::encode(bind), m["root_bind_sig"].as_str().expect("bind"));
        let mut msg = b"imcloud-pqroot-v1\0".to_vec();
        msg.extend_from_slice(&alice.root.public());
        msg.extend_from_slice(root_pk);
        ed_verify(&alice.root.public(), &msg, bind);
        assert_eq!(sha(&r[..at + 72]), m[name]["signed_sha256"].as_str().expect("sha"));
        assert_eq!(sha(&r), m[name]["sha256"].as_str().expect("sha"));
    }
    // §2.4.1 device claim
    let c = bytes(&recs["pq_device_claim"]);
    assert_eq!(c.len(), 5309);
    assert_eq!(&c[..16], b"imcloud-pqdev-1\0");
    assert_eq!(&c[16..48], &alice.dev.sign_public());
    assert_eq!(sha(&c[48..2000]), m["device_mldsa_pub_sha256"].as_str().expect("sha"));
}

#[test]
fn mldsa_vectors() {
    use base64::Engine as _;
    use veasna_proto::mldsa::{self, DeviceClaim, MlDsaKey, PqCert};
    let v = v();
    let m = &v["mldsa"];
    let recs: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/mldsa_records.json"
    )))
    .expect("records parse");
    let sha = |b: &[u8]| hex::encode(veasna_proto::sha256(&[b]));
    let (a, _, ac, _) = certs(&v);
    let at = T0 + 5000;
    let root_key = MlDsaKey::root(&a.root);
    let dev_key = MlDsaKey::device(&a.dev);
    assert_eq!(sha(root_key.public()), m["root_mldsa_pub_sha256"].as_str().expect("s"));
    assert_eq!(sha(dev_key.public()), m["device_mldsa_pub_sha256"].as_str().expect("s"));

    // Ours, made the same way, are the very same bytes as ImCloud's.
    let claim = DeviceClaim::make(&a.dev).expect("claim");
    let v1 = PqCert::make(&a.root, &ac, None, at).expect("v1");
    let v2 = PqCert::make(&a.root, &ac, Some(dev_key.public()), at).expect("v2");
    for (name, ours) in [("pq_cert_v1", &v1.raw), ("pq_cert_v2", &v2.raw), ("pq_device_claim", &claim.raw)] {
        let theirs = bytes(&recs[name]);
        assert_eq!(theirs.len() as u64, m[name]["length"].as_u64().expect("len"), "{name} length");
        assert_eq!(sha(&theirs), m[name]["sha256"].as_str().expect("s"), "{name} sha256");
        let signed = m[name]["signed_length"].as_u64().expect("signed") as usize;
        assert_eq!(
            sha(&theirs[..signed]),
            m[name]["signed_sha256"].as_str().expect("s"),
            "{name} signed part"
        );
        assert_eq!(ours, &theirs, "{name} bytes");
    }
    assert_eq!(
        hex::encode(&v1.raw[16 + 200 + 1952 + 8..16 + 200 + 1952 + 8 + 64]),
        m["root_bind_sig"].as_str().expect("s")
    );

    // Theirs verify here.
    let p1 = PqCert::verify(&bytes(&recs["pq_cert_v1"]), at).expect("v1 verifies");
    assert_eq!((p1.cert, p1.device_mldsa_pub, p1.issued_at_ms), (ac, None, at));
    let p2 = PqCert::verify(&bytes(&recs["pq_cert_v2"]), at).expect("v2 verifies");
    assert_eq!(p2.device_mldsa_pub.as_deref(), Some(dev_key.public()));
    let c = DeviceClaim::verify(&bytes(&recs["pq_device_claim"])).expect("claim verifies");
    assert_eq!(c.device_sign_pub, a.dev.sign_public());

    // The envelope signature, over the envelope vector's signature input.
    let input = bytes(&v["envelope"]["signature_input_hex"]);
    let ours = mldsa::sign_envelope(&dev_key, &input).expect("sign");
    let theirs = recs["sender_pq_sig"].as_str().expect("b64");
    assert_eq!(ours, theirs);
    let raw = base64::engine::general_purpose::STANDARD.decode(theirs).expect("b64");
    assert_eq!(sha(&raw), m["sender_pq_sig_sha256"].as_str().expect("s"));
    mldsa::verify_envelope(dev_key.public(), &input, theirs).expect("verifies");

    // The relay list, signed by its operator.
    let doc = &v["relay_list"]["document"];
    let list = doc["list"].as_str().expect("list");
    let seed = h32(&v["relay_list"]["signing_seed"]);
    let op = MlDsaKey::operator(&seed, &h32(&doc["key"]));
    assert_eq!(sha(op.public()), m["operator_mldsa_pub_sha256"].as_str().expect("s"));
    assert_eq!(hex::encode(op.public()), recs["relay_list_pq_key"].as_str().expect("key"));
    let pq_sig = recs["relay_list_pq_sig"].as_str().expect("sig");
    assert_eq!(mldsa::sign_relay_list(&op, list).expect("sign"), pq_sig);
    let raw = base64::engine::general_purpose::STANDARD.decode(pq_sig).expect("b64");
    assert_eq!(sha(&raw), m["relay_list_pq_sig_sha256"].as_str().expect("s"));
    mldsa::verify_relay_list(recs["relay_list_pq_key"].as_str().expect("k"), pq_sig, list).expect("verifies");
    let signed: SignedRelayList = serde_json::from_value(doc.clone()).expect("doc");
    let with_pq = signed.clone().sign_pq(&seed).expect("pq");
    assert_eq!(with_pq.pq_sig.as_deref(), Some(pq_sig));
    let key = with_pq.verify_pq(None).expect("valid").expect("key");
    assert_eq!(with_pq.verify_pq(Some(&key)).expect("pinned"), Some(key.clone()));
    assert!(signed.verify_pq(Some(&key)).is_err(), "pinned: the ML-DSA part is required");
    assert_eq!(signed.verify_pq(None).expect("optional"), None);
    let mut other = with_pq.clone();
    other.list = other.list.replace("Example", "Evil");
    assert!(other.verify_pq(None).is_err());
    assert!(mldsa::verify_relay_list(recs["relay_list_pq_key"].as_str().expect("k"), pq_sig, "{}").is_err());
}

#[test]
fn envelopes_carry_and_check_sender_pq_sig() {
    use veasna_proto::mldsa::MlDsaKey;
    let v = v();
    let (a, b, ac, _) = certs(&v);
    let key = MlDsaKey::device(&a.dev);
    let seal = |signer: Option<&MlDsaKey>| {
        envelope::seal(&Seal {
            kind: Kind::Message,
            conv_uid: dm_conv_uid(&a.root.public(), &b.root.public()),
            mailbox_tag: mailbox_tag(&b.root.public()),
            hlc_ms: T0,
            random_id: 7,
            expires_at_ms: T0 + envelope::DEFAULT_TTL_MS,
            body_json: r#"{"text":"hi"}"#,
            sender: &a.dev,
            sender_cert: &ac,
            recipients: &[b.dev.enc_public()],
            pq_keys: &[],
            pq_signer: signer,
        })
        .expect("seals")
    };
    let signed = seal(Some(&key)).open(&b.dev, T0, &[]).expect("opens");
    signed.verify_pq(key.public()).expect("valid");
    assert!(signed.verify_pq(MlDsaKey::root(&a.root).public()).is_err(), "another key");
    let plain = seal(None).open(&b.dev, T0, &[]).expect("opens");
    assert!(plain.sender_pq_sig.is_none());
    assert!(plain.verify_pq(key.public()).is_err(), "missing");
}

#[test]
fn quick_drop_vectors() {
    use veasna_proto::quickdrop::{self as qd, Control, Initiator, Responder, Role};
    let v = v();
    let q = &v["quick_drop"];
    let (a, b, ac, _) = certs(&v);
    let enc_sk = |who: &str| h32(&v["keys"][who]["device_enc_sk"]);
    let (ask, bsk) = (enc_sk("alice"), enc_sk("bob"));
    let (ea, eb) = ([0x61u8; 32], [0x62u8; 32]);

    // Beacon.
    let bq = &q["beacon"];
    let dev = h32(&bq["device_sign_pub"]);
    let port = bq["tcp_port"].as_u64().expect("port") as u16;
    assert_eq!(qd::utc_day(T0), bq["utc_day"].as_i64().expect("day"));
    assert_eq!(hex::encode(qd::beacon_tag(&dev, T0)), bq["tag"].as_str().expect("tag"));
    let datagram = qd::beacon(&dev, port, T0);
    assert_eq!(hex::encode(datagram), bq["datagram"].as_str().expect("d"));
    let (tag, p) = qd::parse_beacon(&datagram).expect("parses");
    assert_eq!(p, port);
    assert!(qd::tag_matches(&tag, &dev, T0 + DAY_MS) && qd::tag_matches(&tag, &dev, T0 - DAY_MS));
    assert!(!qd::tag_matches(&tag, &dev, T0 + 2 * DAY_MS));
    assert!(qd::parse_beacon(&datagram[..21]).is_none());

    // Classic handshake, both sides.
    let c = &q["classic"];
    let (mut i, m1) = Initiator::start(&ask, false, &[0; 32], Some(&ea)).expect("start");
    assert_eq!(hex::encode(&m1), c["msg1"].as_str().expect("m1"));
    let mut r = Responder::read_msg1(&bsk, &m1, Some(&eb)).expect("read m1");
    assert!(!r.is_hybrid());
    let theirs_m2 = bytes(&c["msg2"]);
    let capable = theirs_m2.len() > 32 + 48 + 16;
    let m2 = r.write_msg2(capable, &[0; 32]).expect("m2");
    assert_eq!(m2, theirs_m2);
    assert_eq!(i.read_msg2(&m2).expect("read m2"), capable);
    let (m3, mut ci) = i.finish().expect("m3");
    assert_eq!(hex::encode(&m3), c["msg3"].as_str().expect("m3"));
    let mut cr = r.finish(&m3).expect("finish");
    assert_eq!(hex::encode(ci.handshake_hash), c["handshake_hash"].as_str().expect("hh"));
    assert_eq!(cr.handshake_hash, ci.handshake_hash);
    assert_eq!(cr.remote_static, a.dev.enc_public());
    assert_eq!(ci.remote_static, b.dev.enc_public());

    // Alice's hello, byte for byte, and the rest of the drop as Bob and Alice read it.
    let hello = qd::hello(&a.dev, &ac, "Alice's Mac", Role::Dialler, &ci.handshake_hash);
    let json = c["hello_alice_json"].as_str().expect("json");
    assert_eq!(serde_json::to_string(&hello).expect("json"), json);
    let read = |ch: &mut veasna_proto::quickdrop::Channel, wire: &[u8]| -> Vec<Vec<u8>> {
        let mut out = vec![];
        let mut at = 0;
        while at < wire.len() {
            let n = u16::from_be_bytes([wire[at], wire[at + 1]]) as usize;
            out.push(ch.open(&wire[at + 2..at + 2 + n]).expect("opens").to_vec());
            at += 2 + n;
        }
        out
    };
    let mut seen = vec![];
    for step in c["drop"].as_array().expect("drop") {
        let wire = bytes(&step["wire"]);
        let what = step["what"].as_str().expect("what");
        let from_alice = step["from"] == "alice";
        if from_alice && what == "hello" {
            assert_eq!(ci.seal_control(&hello).expect("seal"), wire);
        }
        let (ch, role) = if from_alice { (&mut cr, Role::Dialler) } else { (&mut ci, Role::Responder) };
        let msgs = read(ch, &wire);
        if what == "file bytes" {
            seen.push(format!("bytes {}", msgs.iter().map(|m| m.len()).sum::<usize>()));
            continue;
        }
        let parts = msgs;
        let n = qd::control_len(&parts[0]).expect("len");
        let body: Vec<u8> = parts[1..].concat();
        assert_eq!(body.len(), n, "{what}");
        let ctl = Control::parse(&body).expect("parses");
        if let Control::Hello { .. } = ctl {
            let (cert, name) = qd::check_hello(&ctl, role, &cr.handshake_hash, T0).expect("valid hello");
            assert_eq!(
                cert.device_sign_pub,
                if from_alice { a.dev.sign_public() } else { b.dev.sign_public() }
            );
            assert!(!name.is_empty());
            assert!(
                qd::check_hello(
                    &ctl,
                    if from_alice { Role::Responder } else { Role::Dialler },
                    &cr.handshake_hash,
                    T0
                )
                .is_err()
            );
        }
        seen.push(format!("{what} {}", serde_json::to_string(&ctl).expect("json")));
    }
    assert_eq!(seen.len(), 7, "{seen:?}");
    assert!(seen[2].starts_with("offer ") && seen[3].contains("\"accept\":true"), "{seen:?}");

    // Hybrid handshake, from the dialler's side (the responder's ciphertext is fixed).
    let h = &q["hybrid"];
    let secret = h32(&h["mlkem_secret"]);
    let (mut i, m1) = Initiator::start(&ask, true, &secret, Some(&ea)).expect("start");
    assert_eq!(m1.len() as u64, h["msg1_len"].as_u64().expect("len"));
    assert_eq!(hex::encode(&m1), h["msg1"].as_str().expect("m1"));
    let r = Responder::read_msg1(&bsk, &m1, Some(&eb)).expect("read m1");
    assert!(r.is_hybrid());
    assert!(i.read_msg2(&bytes(&h["msg2"])).expect("m2"));
    let (m3, ci) = i.finish().expect("m3");
    assert_eq!(hex::encode(&m3), h["msg3"].as_str().expect("m3"));
    assert_eq!(hex::encode(ci.handshake_hash), h["handshake_hash"].as_str().expect("hh"));
}

#[test]
fn media_preview() {
    // PROTOCOL §5.4 preview fields, each checked on its own, and §5.5 where a byte of a file is.
    use veasna_proto::body::BlobRef;
    use veasna_proto::media::{Preview, spot};
    let v = v();
    let m = &v["media_preview"];
    let good: BlobRef = serde_json::from_value(m["blob_good"].clone()).expect("good");
    let e = &m["expect_good"];
    let p = Preview::of(&good);
    assert_eq!(p.width, e["width"].as_u64().map(|x| x as u32));
    assert_eq!(p.height, e["height"].as_u64().map(|x| x as u32));
    assert_eq!(p.duration_ms, e["duration_ms"].as_u64());
    assert_eq!(p.thumb, Some(bytes(&e["thumb_hex"])));
    let bad: BlobRef = serde_json::from_value(m["blob_bad"].clone()).expect("a bad preview keeps the file");
    assert_eq!(bad.size, good.size);
    assert!(Preview::of(&bad).is_empty());
    let size = m["file_size"].as_u64().expect("size");
    for s in m["spots"].as_array().expect("spots") {
        let at = spot(size, s["offset"].as_u64().expect("offset")).expect("in the file");
        assert_eq!(u64::from(at.part), s["part"].as_u64().expect("part"));
        assert_eq!(at.chunk, s["chunk"].as_u64().expect("chunk"));
        assert_eq!(at.within as u64, s["within"].as_u64().expect("within"));
        let total = blob::PART_PLAIN as u64;
        assert_eq!(blob::chunk_span(total, at.chunk).map(|(o, _)| o), s["sealed_at"].as_u64());
    }
}

#[test]
fn sticker() {
    // PROTOCOL §5.6: a sticker reference and its file.
    use veasna_proto::body::Body;
    use veasna_proto::sticker::{Source, Sticker};
    let v = v();
    let m = &v["sticker"];
    let file = bytes(&m["file_hex"]);
    let good: Sticker = serde_json::from_value(m["good"].clone()).expect("good");
    assert_eq!(good.check(), Some(Source::Builtin));
    assert!(good.file_matches(&file));
    let body = Body::parse(m["body_json"].as_str().expect("body"));
    assert_eq!(body.sticker.as_ref(), Some(&good));
    assert_eq!(body.text.as_deref(), Some(good.emoji.as_str()));
    assert_eq!(Body::sticker(good.clone(), None).to_json(), m["body_json"].as_str().expect("body"));
    let server: Sticker = serde_json::from_value(m["server"].clone()).expect("server");
    assert_eq!(server.server_url().as_deref(), m["server_url"].as_str());
    for b in m["bad"].as_array().expect("bad") {
        let s: Sticker = serde_json::from_value(b.clone()).expect("parses");
        assert_eq!(s.check(), None, "{b}");
    }
}

#[test]
fn groups_admins() {
    use veasna_proto::body::Body;
    use veasna_proto::group::GroupEvent;
    use veasna_proto::group_admin::{
        Change, Held, Judge, Kind, State, Succession, Votes, heal_delay_ms, judge,
    };
    let v = v();
    let g = &v["groups_admins"];
    let key = |s: &serde_json::Value| -> [u8; 32] {
        hex::decode(s.as_str().expect("hex")).expect("hex").try_into().expect("32")
    };
    let keys =
        |s: &serde_json::Value| -> Vec<[u8; 32]> { s.as_array().expect("list").iter().map(key).collect() };
    let opt_key = |s: &serde_json::Value| (!s.is_null()).then(|| key(s));
    let succession = |s: &serde_json::Value| {
        (!s.is_null()).then(|| Succession {
            prev_owner: key(&s["prev_owner"]),
            at_ms: s["at_ms"].as_i64().expect("at"),
        })
    };
    let state = |s: &serde_json::Value| State {
        members: keys(&s["members"]),
        order: keys(&s["order"]),
        admins: keys(&s["admins"]),
        owner: opt_key(&s["owner"]),
        title: s["title"].as_str().expect("title").to_owned(),
        succession: succession(&s["succession"]),
    };
    for c in g["judge"].as_array().expect("cases") {
        let name = c["case"].as_str().expect("name");
        let h = &c["held"];
        let held = (!h.is_null()).then(|| Held {
            epoch: h["epoch"].as_u64().expect("epoch"),
            state: state(&h["state"]),
            by: opt_key(&h["by"]),
            before: (!h["before"].is_null()).then(|| state(&h["before"])),
        });
        let e = &c["event"];
        let members = keys(&e["members"]);
        let admins = (!e["admins"].is_null()).then(|| keys(&e["admins"]));
        let order = e.get("order").map(&keys);
        let votes = e.get("votes").map(|x| Votes {
            owner: key(&x["owner"]),
            successor: key(&x["successor"]),
            at_ms: x["at_ms"].as_i64().expect("at"),
            voters: keys(&x["voters"]),
        });
        let got = judge(
            held.as_ref(),
            &Change {
                sender: key(&e["sender"]),
                epoch: e["epoch"].as_u64().expect("epoch"),
                hlc_ms: e["hlc_ms"].as_i64().expect("hlc"),
                members: &members,
                order: order.as_deref(),
                title: e["title"].as_str().expect("title"),
                admins: admins.as_deref(),
                owner: e.get("owner").map(&key),
                succession: None,
                votes: votes.as_ref(),
            },
        );
        let x = &c["expect"];
        let want = match x.as_str() {
            Some("refuse") => Judge::Refuse,
            Some("key_only") => Judge::KeyOnly,
            Some("lost") => Judge::Lost,
            _ => Judge::Accept {
                state: state(&x["accept"]["state"]),
                kind: match x["accept"]["kind"].as_str().expect("kind") {
                    "rekey" => Kind::Rekey,
                    "claim" => Kind::Claim,
                    "succession" => Kind::Succession,
                    "claim_back" => Kind::ClaimBack,
                    _ => Kind::Change,
                },
                replaces: x["accept"]["replaces"].as_bool().expect("replaces"),
            },
        };
        assert_eq!(got, want, "{name}");
    }
    // `admins_hex`, `owner_hex` and `order_hex` inside `group_event`, after the members.
    let b = Body::parse(g["group_event_with_admins"].as_str().expect("body"));
    let ev = b.group_event.expect("group_event");
    let k = ev.check().expect("checks");
    assert_eq!(k.admins.as_ref().map(Vec::len), Some(2));
    let st = State {
        members: k.members.clone(),
        order: k.order.clone().expect("order"),
        admins: k.admins.clone().expect("admins"),
        owner: k.owner,
        title: String::new(),
        succession: None,
    };
    let made = GroupEvent::new("rotate_key", &k.group_uid, "", 4, &k.key, &k.members)
        .with_admins(k.admins.as_deref().expect("admins"))
        .with_owner(&st);
    assert_eq!(made, ev);
    // The notes, byte for byte as Lite writes them.
    for f in ["group_invite", "group_invite_reply", "group_removed", "device_caps", "group_succession_ask"] {
        let json = g[f].as_str().expect("note");
        assert_eq!(Body::parse(json).to_json(), json, "{f}");
    }
    let inv = Body::parse(g["group_invite"].as_str().expect("inv")).group_invite.expect("invite");
    assert!(inv.ids().is_ok());
    for d in g["heal_delay_ms"].as_array().expect("delays") {
        let (r, p) = (d["rank"].as_u64().expect("r") as usize, d["place"].as_u64().expect("p") as usize);
        assert_eq!(heal_delay_ms(r, p), d["ms"].as_i64().expect("ms"));
    }
}

#[test]
fn own_pins() {
    use std::collections::BTreeMap;
    use veasna_proto::body::Body;
    use veasna_proto::pins::{CheckedPin, PinItem};
    let v = v();
    let (a, b, ac, bc) = certs(&v);
    let t = &v["own_pins"];
    let now = t["now_ms"].as_i64().expect("now");
    let d2 = DeviceKeys::from_secrets(
        &h32(&t["device2"]["device_sign_seed"]),
        &h32(&t["device2"]["device_enc_sk"]),
    );
    assert_eq!(hex::encode(d2.sign_public()), t["device2"]["device_sign_pub"].as_str().expect("pub"));
    let me = a.root.public();
    let sync = a.root.account_sync_keys();
    let mut held: BTreeMap<([u8; 32], [u8; 32], i64), CheckedPin> = BTreeMap::new();
    for (n, case) in t["cases"].as_array().expect("cases").iter().enumerate() {
        let name = case["name"].as_str().expect("name");
        let body = case["body_json"].as_str().expect("body");
        // The note seals the same way here (§7.1): to device 2 and the account-sync key.
        let by_bob = name == "sealed_by_another_root";
        let (dev, cert) = if by_bob { (&b.dev, &bc) } else { (&a.dev, &ac) };
        let hlc = T0 + 1000 + n as i64;
        let k = |base: u8| base + n as u8;
        let sealed = envelope::seal_with(
            &Seal {
                kind: Kind::Edit,
                conv_uid: dm_conv_uid(&me, &me),
                mailbox_tag: mailbox_tag(&me),
                hlc_ms: hlc,
                random_id: 500 + n as i64,
                expires_at_ms: hlc + envelope::DEFAULT_TTL_MS,
                body_json: body,
                sender: dev,
                sender_cert: cert,
                recipients: &[d2.enc_public(), sync.enc_public()],
                pq_keys: &[],
                pq_signer: None,
            },
            &Randomness {
                cek: [k(0x70); 32],
                payload_nonce: [k(0x80); 12],
                wraps: vec![([k(0x90); 32], [k(0xa0); 12]), ([k(0xb0); 32], [k(0xc0); 12])],
                kem: vec![],
            },
        )
        .expect("seals");
        let env: Envelope = serde_json::from_value(case["envelope"].clone()).expect("envelope");
        assert_eq!(sealed, env, "{name}");
        // Device 2 opens it, and so does the account-sync key.
        let opened = env.open(&d2, now, &[]).expect("device 2 opens");
        assert_eq!(env.open(&sync, now, &[]).expect("sync key opens").body_json, body);
        // §7.4 Sender: own root, another device; anything else is not applied.
        if opened.sender_cert.user_root_pub != me || opened.sender_cert.device_sign_pub == d2.sign_public() {
            assert_eq!(case["expect"], "ignored", "{name}");
            continue;
        }
        let pins = Body::parse(&opened.body_json).own_pins.expect("own_pins");
        assert_eq!(pins.v, 1);
        if pins.ask && !pins.snapshot {
            assert_eq!(case["expect"], "answered", "{name}");
            assert!(pins.items.is_empty());
            continue;
        }
        let mut applied = 0;
        for item in &pins.items {
            let Some(p) = item.check(now) else { continue };
            let key = (p.conv, p.author, p.random_id);
            if p.beats(held.get(&key).map(|h| (h.clock, &h.dev[..]))) {
                held.insert(key, p);
                applied += 1;
            }
        }
        match case["expect"].as_str().expect("expect") {
            "merged" => assert_eq!(applied, pins.items.len(), "{name}"),
            "ignored" => assert_eq!(applied, 0, "{name}"),
            "higher dev wins" => {
                let top = pins.items.iter().max_by(|x, y| x.dev.cmp(&y.dev)).expect("items");
                let key = held.values().find(|p| p.random_id == 8).expect("held");
                assert_eq!(&key.to_item(), top, "{name}");
            }
            other => panic!("unknown expectation {other}"),
        }
    }
    let sort = |mut l: Vec<PinItem>| {
        l.sort_by(|x, y| (&x.author, &x.target_id).cmp(&(&y.author, &y.target_id)));
        l
    };
    let want: Vec<PinItem> = serde_json::from_value(t["final"].clone()).expect("final");
    assert_eq!(sort(held.values().map(CheckedPin::to_item).collect()), sort(want));
}

#[test]
fn shake_vectors() {
    let all = v();
    let t = &all["shake"];
    let ep_seed = h32(&t["ep_seed"]);
    let ep_pub = h32(&t["ep_pub"]);
    let sk = ed25519_dalek::SigningKey::from_bytes(&ep_seed);
    let challenge = h32(&t["challenge"]);
    let pk_i = h32(&t["pk_i"]);
    let pk_r = h32(&t["pk_r"]);
    let at_ms = t["at_ms"].as_i64().expect("at_ms");
    let area = t["area"].as_str().expect("area");
    let h = h32(&t["handshake_hash"]);
    let r_i = h32(&t["r_i"]);
    let r_r = h32(&t["r_r"]);
    let sig = veasna_proto::shake::sign_ownership(&sk, &challenge, &pk_i, at_ms, area).expect("sign");
    let c_i = veasna_proto::shake::sas_commit(veasna_proto::shake::Role::Initiator, &h, &pk_i, &pk_r, &r_i);
    let c_r = veasna_proto::shake::sas_commit(veasna_proto::shake::Role::Responder, &h, &pk_i, &pk_r, &r_r);
    let sas = veasna_proto::shake::sas_derive(&h, &pk_i, &pk_r, &r_i, &r_r);
    assert_eq!(sk.verifying_key().to_bytes(), ep_pub);
    assert_eq!(sig.to_vec(), bytes(&t["sig"]));
    assert!(veasna_proto::shake::verify_ownership(&sk.verifying_key(), &challenge, &pk_i, at_ms, area, &sig));
    assert_eq!(c_i, h32(&t["c_i"]));
    assert_eq!(c_r, h32(&t["c_r"]));
    let want_sas: Vec<u8> = t["sas_indices"]
        .as_array()
        .expect("sas_indices")
        .iter()
        .map(|x| x.as_u64().expect("u64") as u8)
        .collect();
    assert_eq!(sas.to_vec(), want_sas);
}
