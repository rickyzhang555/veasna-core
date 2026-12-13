# Roadmap

Each milestone ends with something a person can try. Tasks marked 🟢 are good first issues: they
are small, self-contained and covered by test vectors.

## M0 — Spec and repo (now)

- [x] PROTOCOL.md draft 0.2 with test vectors
- [x] Contributor docs, AGENTS.md, ADRs
- [x] CI: fmt, clippy, test, wasm build, vectors, leak check, `cargo deny`
- [x] Issue and pull request templates

## M1 — `veasna-proto`: the pure protocol crate

- [x] 🟢 §2.2–2.3 certificates and revocations
- [x] 🟢 §2.5 derived ids and fingerprints
- [x] 🟢 24-word phrase ↔ root seed
- [x] 🟢 §5 blob encrypt and decrypt
- [x] 🟢 §10 relay list verify
- [x] §4 envelope seal, open and rewrap
- [x] §3.1 contact cards v1 and v2, links (card vectors added to the spec)
- [x] §3.2 pairing handshake (SPAKE2 is randomised, so no vectors: checked live against an existing app instead)
- [x] §6.2 / §7.2 frame codec (exact fields in PROTOCOL draft 0.3)
- [x] §6.3 beacon tag and packet
- [x] §2.6 honour certificates (verify, the deciding certificate)
- [x] §2.7 score stamps (verify; Lite reads stamps and badges from the relays)
- [x] §2.7 endorsing contacts and picking a `@@name` (standing, `rep_pow`, `endorsement` notes)
- [x] §2.7 witnessing names, the member directory, `recalc`, the task lease

**Done when** every vector passes and fuzzing (`cargo fuzz`) of `open`, the card parser and the
frame decoder has run for an hour without a crash.

✅ 2026-12-12: all three targets ran for an hour each without a crash (envelope_open 131 M runs,
card_parse 107 M, frame_decode 155 M) on an Apple silicon Mac.

## M2 — Two devices talk (`veasna-cli`)

- [x] `veasna-cli`: init, restore, phrase, run (link, add, contacts, accept, send, chat, peer)

- [x] SQLCipher store and migrations
- [x] Engine without a network: account (create, restore from 24 words), contacts, messages, edits, deletes, reactions, outbox with back-off
- [x] iroh endpoint, `hello` and `push` (pipelined, one round trip)
- [x] LAN beacon (send every 20 s, recognise contacts and own devices, wake their mail)
- [x] Contact request and accept (crossing requests approve both sides)
- [x] Outbox and delivery loop (wakes on send, on a device coming online, and every 30 s)
- [x] Files of up to 64 MiB: one blob, `need` and blob frames (§5, §6.2); `file` / `save` in `veasna-cli`
- [x] Chats with ImCloud over direct P2P (request, accept, messages, files, delivered ticks)
- [x] Loopback test account: the "Add Loopback Test" offer and the Jassica switches ([docs/features/loopback-test.md](docs/features/loopback-test.md))

**Done when** `veasna-cli` on two laptops can add each other by link and chat on the same Wi-Fi,
any device can complete a round trip with Jassica,
and across the internet through a public veasna-relay.

## M3 — Multi-device and offline

- [x] §8 device linking by 8-digit code or QR link, with the 4-emoji check (`veasna-cli link`, `link-device`)
- [x] §7 own-device sync: devices find each other (§4.7), contacts (§7.1) and history with files (§7.2)
- [x] §9 relay mailbox: passes, register, put, fetch; mailboxes picked from the signed relay list unless the app sets some
- [x] Read receipts (`read_up_to_ms`; delivery reports are sent since M2)
- [x] Profiles: name and picture (§4.6), honour badges and score stamps shown for contacts
- [x] Block and unblock (passed to own devices), search messages across chats

**Done when** a message sent while Bob's laptop is off arrives when it starts, and a newly linked
laptop shows the whole chat history.

## M4 — Desktop app (veasna-desktop)

- [x] Onboarding: create an identity, back up the 24 words, restore, link to an account
- [x] Chats, contacts, add by link, QR code or code, profiles, reputation
- [x] Files and pictures, notifications
- [x] Test pre-releases for Windows, macOS and Linux
- [ ] Signed builds (Apple Developer ID, Windows code signing)

**Done when** v0.1 ships as a public beta.

## Later

Calls wait until ImCloud / Nokor IM have a P2P call format (§1). Voice messages (PROTOCOL §5.1), quantum-safe key wraps (§2.4), post-quantum signatures (§2.4.1), Quick Drop on the LAN (§6.5), Nearby chat (§6.6) and groups of up to 50 that work with ImCloud and Nokor IM (§4.8) are in the engine.

**Phones**: `crates/veasna-ffi` puts the engine behind one UniFFI object (`Messenger`) for Kotlin
and Swift, with the same calls the desktop app makes.
- [x] Mobile layer (UniFFI), builds for Android
- [x] Android app ([veasna-android](https://github.com/veasna-im/veasna-android))
- [ ] iOS app (in progress)

**Quick Drop**: send files and folders to your own devices over the local network only, like
AirDrop (PROTOCOL §6.5). Files for other people go through a chat.

**Nearby**: chat with people on the same network who have Nearby open, with no account and
nothing kept, with Lite and Nokor IM (PROTOCOL §6.6).
- [x] Engine, phone layer, CLI `nearby-chat`; checked against Nokor IM
- [x] Desktop and Android screens
- [ ] iOS (needs Apple's multicast entitlement, like Quick Drop)
