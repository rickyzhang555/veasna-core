# Changelog

Plain-language notes for people who use or build on veasna-core. Newest first.

## Unreleased

- Faster delivery: a device tells its relays it is online (and through which relay to dial it), and when a contact can't be reached it asks where they are online, its own relay first when relays share that with each other. Links and hints now name two relays, the home relay and a backup.
- `veasna-ffi`: errors reach Kotlin and Swift as the exception's message (flat error), and the Kotlin bindings use Android's own cleaner (`android = true`).
- `veasna-ffi`: the engine for phones, as one UniFFI object (`Messenger`) with the desktop app's calls (account, contacts, pairing codes, Jassica, linking devices, messages, files, read ticks, forwarding, profiles, reputation, search, block and unblock, settings) and an event listener. Kotlin and Swift bindings come from the built library (`cargo run -p veasna-ffi --bin uniffi-bindgen -- generate --library …`).
- Fuzzing: `envelope_open`, `card_parse` and `frame_decode` each ran for an hour without a crash, so milestone M1 is done.
- `Core::unblock`: the person is no longer a contact and may ask again; the other own devices unblock them too (§7.1). `Core::search`: messages whose text or file name has the words, across chats. `veasna-cli`: `block`, `unblock`, `search`.
- Sending never waits behind another device: each push to a device runs on its own and records that device's result as soon as it answers, so a new message goes out at once even while an offline own device or a contact taking a large file is still being dialled. Relay mailbox puts run beside direct pushes, and own-device history sync dials all own devices at once.
- Reputation for the holder: `Node::rep_standing` (score, endorsements left, whether you may pick a name), `Node::endorse` (an approved contact of 3 days or more, once a relay takes it the contact and your other devices get it, received ones in `endorsements_received`), `Node::pick_name` (your `@@name` from Trusted; contacts get your new stamp). The proof of work relays ask from new members is done when asked. `endorse_state` says whether Endorse can be offered. `veasna-cli`: `standing`, `endorse N [reason]`, `name NAME`.
- Link a new device (§8): the new device shows an 8-digit code or a QR link, a device that has the account types or scans it, both show the same 4 emoji, and on the user's yes the new device gets the account. Contacts and chat history then follow by §7. Old messages that arrive from an own device give one `HistoryAdded` event, not a notification each. `veasna-cli link [--qr]` on the new device, `link-device`, `approve-device`, `decline-device` on the old one.
- Own devices: a device announces its certificate in the own relay mailbox and to contacts (§4.7), devices of one account learn each other, and contacts, approvals and blocks follow the account (§7.1), sealed also to the account-sync key so a device restored from the 24 words gets them. History and files follow too (§7.2): own devices offer what they hold and fetch what they lack, at start and every 10 minutes. Works with ImCloud devices on the same account. `veasna-cli devices`.
- `veasna-cli`: `read N`, `profile NAME [PIC|-]` and `whois N`, and it shows read ticks and profile changes. Checked with an ImCloud device: pictures both ways, and read ticks both ways.
- Read ticks: `mark_read` tells a contact you read their messages, and their app shows ✓✓ on yours; unread counts per contact. Profiles: set your name and picture (`set_profile`); contacts get them, and `avatar` opens theirs. Badges and reputation: honour certificates and relay-signed score stamps are checked and kept, fetched from the relays for you and your contacts (`refresh_reputation`, `rep` in `veasna-cli`), and shown in `person`.
- Devices are found by key through the relays' address services (pkarr), and publish their home relay there (never their addresses). Contacts whose card has no address hint, such as an ImCloud card that names only a Mini LAN Agent, are now reached.
- `Node::status()`: online or not, home relay, offline-mail relays up, messages waiting, relay list in use (`status` in `veasna-cli`).
- Pairing codes work: one device makes an 8-digit code, the other types it, and both become contacts without a further question. The code meets through a relay's pairing slots. `veasna-cli`: `pair`, `pair-join <code>`.
- The signed relay list is used: the app fetches it (`--relay-list` in `veasna-cli`), learns it from peers, and takes its relays, offline-message relays and pairing relays from it.
- The loopback test contact, Jassica, is built in: `add_loopback` (`jassica` in `veasna-cli`) asks her to chat; she accepts and answers every message.
- Offline messages: when a contact's device can't be reached, the message waits in their relay mailbox and arrives when they come back, with the delivered tick once it does. Contacts tell each other where their mailbox is and give each other a pass, so the relay never learns who talks to whom. Works with ImCloud in both directions of the protocol. `veasna-cli run --mailbox URL#ENDPOINT_ID` picks the relay.
- Files: send a file of up to 64 MiB to a contact (`file <n> <path>` in `veasna-cli`, `save <#>` to keep one that arrived). It travels encrypted, in the same exchange as its message, and works with ImCloud too. Mail for a contact whose app restarted no longer stalls for a minute.
- Lite and ImCloud now chat with each other over direct P2P: contact request and accept either way, messages both ways, and ImCloud shows the delivered tick for messages Lite received. Lite answers at the address a device dialed in from, answers a repeated contact request with a fresh accept, and sends delivery reports. `veasna-cli` gains `waiting` and shows the root key in `whoami`.
- `veasna-cli`: create or restore an account and chat from a terminal. Two copies on the same network find each other by themselves.
- Two devices now talk over the network: each runs an iroh QUIC endpoint keyed by its device key, delivers waiting messages when the other side is reachable, and confirms delivery.
- The engine (`veasna-core`) keeps an account in an encrypted database: create or restore it from the 24 words, add contacts by link, accept requests, send, edit, delete and react, with an outbox that retries with back-off. Two accounts can already talk when envelopes are carried between them; the network comes next.
- Pairing codes: two devices swap contact cards with an 8-digit code, and pair with ImCloud apps too.
- Contact cards (both layouts) and contact links, and the frame codec of the direct transport, with new test vectors that an existing app also reads.
- First code: the `veasna-proto` crate checks keys, device certificates, revocations, the 24-word phrase, envelopes, file encryption, the relay list, the LAN beacon and honour badges against the test vectors. It builds for WebAssembly too.
- CI runs formatting, lints, tests, the WebAssembly build, the spec vectors, the leak check and `cargo deny` on every pull request.
- Your own devices on the same network talk over the LAN directly, and your private addresses are shared only with your own devices.
- Profiles: your name and picture reach your contacts and your own devices; pictures are stripped of location and other metadata.
- Badges can also give a blue Verified or gold Official check, signed by the project owner.
- Reputation: endorse people you know; points raise your level, which gives bigger relay limits, a `@@username` and a place in the member directory (PROTOCOL §2.7, with test vectors).
- Relay mail waits up to 30 days, and a copy of mail you already collected isn't delivered twice.
- Loopback test account: add Jassica to check that your app can send and receive.
- Honour badges: permanent badges signed by the project owner, shown next to a person's name.
- The wire protocol is written down (PROTOCOL.md draft 0.2), with test vectors that anyone can
  check.
- Contributor guide, architecture notes and instructions for AI coding agents.
