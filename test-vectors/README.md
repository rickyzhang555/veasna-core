# Test vectors

`vectors.json` holds fixed inputs and the exact output that PROTOCOL.md requires. Any
implementation, in any language, must reproduce it. That is how we know two apps will understand
each other without sharing code.

- `vectors.py` computes every value from the spec alone, using only Python's `cryptography`
  package. It is deliberately short and readable: it is the spec written as code.
- The Rust tests in `veasna-proto` load `vectors.json` and check each entry.

```bash
python3 -m pip install cryptography
python3 test-vectors/vectors.py | diff - test-vectors/vectors.json && echo OK
```

| Entry | PROTOCOL |
|---|---|
| `keys` | §2.1 (test keys: `0x01…`, `0x11…` patterns, never use them for anything real) |
| `device_certificate`, `device_revocation` | §2.2, §2.3 |
| `derived_ids` | §2.5 |
| `envelope` | §4.1–4.4 (fixed CEK, nonces and ephemeral keys, so the bytes are exact) |
| `blob` | §5 (a 3-chunk file and an empty file) |
| `beacon` | §6.3 |
| `relay_list` | §10 |
| `honour_badge`, `honour_badge_official`, `honour_badge_early_bird` | §2.6 |
| `reputation` | §2.7 (every record, the score formula; cross-checked against ImCloud's `reputation_v1.json`) |
| `cards` | §3.1 (a v1 and a v2 card for the same device) |
| `frames` | §6.2 (frame header, compact JSON frames, a blob frame with its hex hash) |
| `groups` | §4.8 (group mailbox tag; an `init` key hand-out to Bob; a group message with its `msg_key` and AAD). Opened by ImCloud's own code. |
| `mailbox` | §9.1–9.2 (a pass derived for one contact, its public key and signature over an envelope id, a registration signature, the `hello` v2 frame) |
| `quick_drop` | §6.5 (beacon; a classic Noise XX handshake and a whole one-file drop, frame by frame; a hybrid XXpsk3 + ML-KEM handshake with a fixed ciphertext, as in `pq_wrap`). Checked against ImCloud's own code (snow with the same fixed ephemeral keys). |
| `groups_admins` | §4.8.7–§4.8.10 (44 `judge` cases for group changes with and without admins: the owner, leaving, succession by votes, claiming back and two events for one epoch too; a `group_event` with `admins_hex`, `owner_hex` and `order_hex`, the `group_succession_ask` body, the `group_invite`, `group_invite_reply`, `group_removed` and `device_caps` bodies, and healing delays) |
| `own_pins` | §7.4 (six own-device notes to a second device of Alice, applied in order: a delta, a snapshot with a tombstone, an `ask`, an item 11 minutes ahead, two items with one clock and different `dev`, and a note sealed by Bob; with the pins held at the end) |
| `mldsa` | §2.4.1 (ML-DSA-65 keys, `pq_cert` v1/v2, `pq_device_claim`, `sender_pq_sig`, relay list `pq_sig`). `cryptography` signs with fresh randomness, so the records in `mldsa_records.json` were made by ImCloud's own code (deterministic signing); `vectors.py` rebuilds every signed byte from the spec and verifies each signature. |

Cross-checked on 2026-12-10: a second, independent implementation of the protocol reproduces every
entry.

To add a vector: extend `vectors.py`, regenerate `vectors.json`, cite the section in the table
above, and make the Rust test read it. Do all of that in the same pull request as the spec change.
