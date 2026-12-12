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
| `honour_badge`, `honour_badge_official` | §2.6 |
| `reputation` | §2.7 (every record, the score formula; cross-checked against ImCloud's `reputation_v1.json`) |
| `cards` | §3.1 (a v1 and a v2 card for the same device) |
| `frames` | §6.2 (frame header, compact JSON frames, a blob frame with its hex hash) |
| `groups` | §4.8 (group mailbox tag; an `init` key hand-out to Bob; a group message with its `msg_key` and AAD). Opened by ImCloud's own code. |
| `mailbox` | §9.1–9.2 (a pass derived for one contact, its public key and signature over an envelope id, a registration signature, the `hello` v2 frame) |

Cross-checked on 2026-12-10: a second, independent implementation of the protocol reproduces every
entry.

To add a vector: extend `vectors.py`, regenerate `vectors.json`, cite the section in the table
above, and make the Rust test read it. Do all of that in the same pull request as the spec change.
