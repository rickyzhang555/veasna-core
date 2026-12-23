# Glossary

Plain meanings of the words used in PROTOCOL.md and the code.

| Term | Meaning |
|---|---|
| **Account** | One person. It is defined by a root key, not by a username or phone number. |
| **Root key** | The Ed25519 key that *is* the account. It only signs device certificates. It is backed up as 24 words. |
| **24 words** | The root seed written as a BIP-39 English phrase. Anyone with these words owns the account. |
| **Device** | One install of the app on one phone or computer. It has its own signing and encryption keys. |
| **Device certificate** | 200 bytes, signed by the root, saying "this device belongs to this account". |
| **Revocation** | 160 bytes, signed by the root, saying "stop trusting this device". It never expires. |
| **Contact card** | A signed link or QR code that tells someone how to add you. |
| **Pairing code** | An 8-digit code (`482 19375`) you read to someone so their app fetches your card. |
| **Contact request / accept** | The two notes that make two accounts contacts. |
| **Safety number** | A number both people can compare to be sure nobody is in the middle. |
| **Envelope** | One signed and encrypted unit: a message, edit, reaction or note. |
| **Note** | An `edit` envelope with no target. It carries control data such as profiles and receipts. |
| **CEK** | Content encryption key: the random key that encrypts one envelope. |
| **Wrap** | The CEK, encrypted for one receiving device. |
| **Conversation id** (`conv_uid`) | A hash naming a 1:1 chat. It is the same on every device. |
| **Mailbox tag** | A hash naming an account's mailbox, without revealing the account. |
| **HLC** | Hybrid logical clock: a timestamp that never goes backwards on one device. |
| **Blob** | An encrypted file, named by its SHA-256. |
| **iroh** | The open-source QUIC library that connects devices directly or through relays. |
| **Endpoint id** | A device's address in iroh. In Veasna it equals the device signing public key. |
| **Relay** | A server that passes encrypted packets between devices that can't reach each other. |
| **veasna-relay** | Our open-source relay. It is iroh-compatible, and adds a mailbox, rendezvous and lookup. |
| **Home relay** | The relay a device stays connected to, so others can reach it. |
| **Relay list** | The signed list of relays apps use by default. The newest one is built in, and it can be updated without an app update. |
| **Mailbox** | Storage on a relay that holds envelopes for an offline device. |
| **Pass** | A per-contact key that allows dropping mail in someone's mailbox. The relay never learns who holds it. |
| **Rendezvous slot** | A numbered meeting point on a relay where two apps exchange pairing messages. |
| **Beacon** | A small packet sent on the local network so nearby contacts can find a device. |
| **pkarr** | Signed DNS-style records that let a device publish "you can reach me via this relay". |
| **Own-device sync** | Your devices exchanging contacts, history and files with each other. |
| **Rewrap** | Giving an existing envelope's CEK to one more device, without changing the envelope. |
| **Linking** | Adding a new device to your account by QR code (PROTOCOL §8). |
| **One-field rule** | A new body field travels alone in its own note, so older apps can skip it safely. |
| **Clean-room** | Writing code only from the spec and public sources, never from someone else's private code. |

## Emoji table (PROTOCOL §8)

Byte `b` maps to entry `b mod 64`. Entries are listed left to right, 16 per row.

```
 0 🐶 🐱 🐭 🐹 🐰 🦊 🐻 🐼 🐨 🐯 🦁 🐮 🐷 🐸 🐵 🐔
16 🐧 🐦 🐤 🦆 🦅 🦉 🐺 🐗 🐴 🦄 🐝 🐛 🦋 🐌 🐞 🐢
32 🐍 🦎 🐙 🦑 🦀 🐡 🐠 🐟 🐬 🐳 🦈 🐊 🐘 🦒 🦘 🐪
48 🌵 🌲 🌴 🍀 🍁 🍄 🌻 🌙 ⭐ 🔥 🌈 ❄️ 🍎 🍋 🍇 🍒
```
