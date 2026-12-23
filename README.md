# veasna-core

**The shared engine of Veasna Messenger Lite**: a private, serverless messenger that works on
Windows, macOS, Linux, and later Android and iOS.

Your devices talk to your contacts' devices directly. When they can't reach each other, an
open-source [veasna-relay](https://github.com/veasna-im/veasna-relay) passes encrypted packets
along, and holds mail for a device that is offline. There is no account server: nobody can read
your messages or see your contact list.

> **Status: design stage.** The protocol is written ([PROTOCOL.md](PROTOCOL.md), draft 0.2) and
> its test vectors are in place. The code comes next, following [ROADMAP.md](ROADMAP.md). Good
> first contributions are listed there.

## Try it on iPhone and iPad

Join the public beta in TestFlight: **https://testflight.apple.com/join/HVvbrfvJ**. Install
Apple's TestFlight app first, then open the link on your iPhone or iPad. The link works once
Apple has reviewed the beta build. Send feedback from the TestFlight app.

## What it does

- One identity for each person, backed up as **24 words**. Add phones and computers to it by
  scanning a QR code.
- **End-to-end encrypted** 1:1 chats, with replies, edits, deletes, reactions, read receipts,
  files and pictures.
- **Add a contact** by link, QR code or an 8-digit code read aloud.
- **Messages and history on all your devices**, synced device to device.
- **Works offline-first:** delivers directly on the same Wi-Fi, through relays across the
  internet, or later from a relay mailbox.
- **Talks to other apps that speak the same open protocol.**

## How the pieces fit

```
┌──────────────────┐   ┌──────────────────┐   ┌───────────────────┐
│  veasna-desktop  │   │  veasna-android  │   │    veasna-ios     │   apps (UI only)
│  Tauri + SolidJS │   │  Kotlin (later)  │   │   Swift (later)   │
└────────┬─────────┘   └────────┬─────────┘   └─────────┬─────────┘
         │ Rust API             │ UniFFI                │ UniFFI
┌────────┴──────────────────────┴───────────────────────┴─────────┐
│                     veasna-core (this repo)                      │
│  identity · contacts · envelopes · transport · sync · storage    │
└────────────────────────────────┬────────────────────────────────┘
                                 │ iroh QUIC
                  ┌──────────────┴──────────────┐
                  │  veasna-relay (open source) │   relays, mailbox, rendezvous
                  └─────────────────────────────┘
```

Details are in [ARCHITECTURE.md](ARCHITECTURE.md).

## Repository map

| Path | What |
|---|---|
| [PROTOCOL.md](PROTOCOL.md) | **The wire protocol.** The source of truth. |
| [test-vectors/](test-vectors/) | Fixed inputs and expected bytes. Every implementation must pass them. |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Crates, modules, threads, storage, FFI |
| [ROADMAP.md](ROADMAP.md) | Milestones and open tasks |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [AGENTS.md](AGENTS.md) | Rules for AI coding agents (also read by people) |
| [SECURITY.md](SECURITY.md) | Reporting vulnerabilities, threat model |
| [docs/features/](docs/features/) | App features built on the protocol (e.g. the loopback test account) |
| [docs/GLOSSARY.md](docs/GLOSSARY.md) | Every term used here, in plain words |
| [docs/adr/](docs/adr/) | Why things are the way they are |

## Building

```bash
cargo test                     # unit tests + test vectors
```

Try it: make an account and go online. No setup is needed, because the current relays are built in,
and the public iroh relays step in if none of them can be reached
([ADR 0007](docs/adr/0007-relays-out-of-the-box.md)).

```bash
cargo run -p veasna-cli -- --data /tmp/alice init --name Alice
cargo run -p veasna-cli -- --data /tmp/alice run     # then type: help, status, link
```

The workspace holds three crates (see [ARCHITECTURE.md](ARCHITECTURE.md)):

| Crate | What it is |
|---|---|
| `veasna-proto` | the protocol as pure functions, checked against `test-vectors/` |
| `veasna-core` | the engine: encrypted store, contacts, messages, outbox, iroh transport, LAN beacon |
| `veasna-cli` | a command-line client for tests and scripting |

Try two accounts on one machine (they find each other by LAN beacon):

```bash
cargo build -p veasna-cli
python3 scripts/cli-chat-test.py          # scripted: request, accept, two messages
# or by hand, in two terminals:
target/debug/veasna-cli --data alice init --name Alice
target/debug/veasna-cli --data alice run   # then: link, add <link>, contacts, accept 1, send 1 hi
```

Rust 1.87 or newer (edition 2024).

## Licence

MIT, see [LICENSE](LICENSE). The names "Veasna" and "Veasna Messenger" and the logo are not
covered by the licence: see [TRADEMARKS.md](TRADEMARKS.md).
