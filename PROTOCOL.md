# Veasna P2P Protocol

| | |
|---|---|
| Version | draft 0.3 (2026-12-12) |
| Status | Draft. Sections 2–7, 9 and 10 describe the protocol that interoperable apps already speak, and are checked by the test vectors. Section 8 (linking a device) is spoken by Veasna Lite only so far. |
| Wire versions | ALPN `imcloud/p2p/1`, envelope `v: 1`, `hello.v: 1`, relay protocol `imcloud/relay/1` v2–v3 |
| Test vectors | [`test-vectors/vectors.json`](test-vectors/vectors.json), made by [`test-vectors/vectors.py`](test-vectors/vectors.py) |

This document is the **source of truth** for everything one Veasna device sends to another. Code
in `veasna-core` follows it, and code review checks against it. If the code and this text disagree,
one of them is a bug: fix it here first (see §13).

**Reading guide.** If you are new, read §1 (scope) and §2.1 (keys), then §4.2 (sealing): that is
the heart of the protocol. Every other section builds on those. For the words used here, see
[docs/GLOSSARY.md](docs/GLOSSARY.md).

**Conventions.** Everything here is normative unless it is marked *Note*. MUST, SHOULD and MAY mean
what RFC 2119 says. Integers are big-endian. `i64` and `u64` take 8 bytes and `u16` takes 2.
`‖` is concatenation. `H(x)` is SHA-256. `hex` is lowercase hex unless stated. String literals in
quotes are ASCII bytes, and `\0` is a zero byte. JSON objects may carry fields in any order.

**About the labels.** The domain-separation labels (`"imcloud-dm-v1\0"` and the like) are fixed
byte strings. They are kept as they are so that every app speaking this protocol, old and new, can
talk to every other one. They carry no meaning beyond keeping hashes from different uses apart.
**New** constructions added from now on use `veasna-` labels (for example §8).

---

## 1. Scope

Veasna Messenger Lite is serverless. Two people's devices talk to each other directly, or through
an open relay when they can't reach each other. A relay can also hold mail for a device that is
offline. No server ever sees who talks to whom, or what they say.

| In v0.1 | Later |
|---|---|
| Accounts with several devices (§2, §8) | |
| Adding contacts by link, QR code or 8-digit code (§3) | Voice and video calls |
| 1:1 messages, replies, edits, deletes, reactions, read receipts, profiles (§4) | Secret chats with a double ratchet |
| Quantum-safe key wraps (§2.4) | |
| Groups of up to 50 (§4.8) | |
| Files and pictures up to 64 MiB (§5) | Post-quantum signatures (§2.4.1) |
| Stickers from built-in, Main Server and P2P packs (§5.6) | Animated stickers |
| Direct QUIC transport, LAN discovery (§6) | Quick Drop: files and folders on the LAN (§6.5) |
| History and contacts on every own device (§7) | |
| Offline mail on a relay (§9) | |

**Calls.** ImCloud's 1:1 voice and video calls are WebRTC, signalled through its Main Server's
WebSocket (with the server's STUN/TURN), and its group meetings use a LiveKit server. Neither has
a server-free form, so there is no P2P call protocol to match yet; Lite's calls will be specified
here when they are designed.

A receiver MUST ignore envelope kinds and body fields that it does not know (§4.5). So a Lite
device can sit in the same conversation as a richer app: it reads what it understands and skips
the rest.

## 2. Identity

### 2.1 Keys

| Key | Algorithm | Lives on | Purpose |
|---|---|---|---|
| **Root key** | Ed25519 | every device of the account (encrypted at rest), and as a 24-word phrase on paper | Who you are. It signs device certificates and nothing else. |
| **Device signing key** | Ed25519 | one device | It signs envelopes. It is also the device's iroh endpoint key (§6.1). |
| **Device encryption key** | X25519 | one device | Envelope keys are wrapped to it (§4.3). |

The root seed is 32 bytes. It is shown to the user as a **24-word BIP-39 English phrase**: the
seed is the BIP-39 entropy, with no passphrase and no PBKDF2 stretching. *Note:* this means the
24 words alone restore the identity on any app that speaks this protocol.

### 2.2 Device certificate (200 bytes)

```
offset  size  field
     0    16  "imcloud-dcert-v1"
    16    32  user_root_pub
    48    32  device_sign_pub
    80    32  device_enc_pub
   112     8  seq             u64, ≥ 1; a higher seq for the same device replaces a lower one
   120     8  issued_at_ms    i64
   128     8  expires_at_ms   i64; default issued + 365 days
   136    64  root_sig        Ed25519(root, bytes 0..136)
```

A verifier MUST check, in order: the length is 200, the magic and the signature. It then checks
that `now ≤ expires_at_ms`, where `expires_at_ms` = 0 means "never expires". Last, it checks
that no revocation for the same root and device exists (§2.3). *Note:* `issued_at_ms` is not
checked against the clock, so a device with a slow clock still accepts new certificates. Vector: `device_certificate`.

### 2.3 Device revocation (160 bytes)

```
     0    16  "imcloud-drevk-v1"
    16    32  user_root_pub
    48    32  revoked_device_sign_pub
    80     8  rev_seq         u64, ≥ 1
    88     8  revoked_at_ms   i64
    96    64  root_sig        Ed25519(root, bytes 0..96)
```

A revocation is **sticky**: it never expires, and it beats every certificate for that device,
whatever their dates. Vector: `device_revocation`.

### 2.4 Post-quantum keys

Every X25519 key has an **ML-KEM-768** (FIPS 203) key derived from it, so the 24 words still
recover everything:

```
seed64   = HKDF-SHA256(salt = "imcloud-mlkem-seed-v1", ikm = x25519_sk, info = x25519_pub) → 64
(ek, dk) = ML-KEM-768.KeyGen_internal(d = seed64[0..32], z = seed64[32..64])
```

(`seed64` is the 64-byte seed form of FIPS 203.) A device publishes its encapsulation key in a
**key record** of 1 368 bytes:

```
"imcloud-pqkey-v1"(16) ‖ user_root_pub(32) ‖ device_sign_pub(32) ‖ device_enc_pub(32)
‖ mlkem768_ek(1184) ‖ issued_at_ms(8, BE) ‖ Ed25519(device_sign_sk, all preceding bytes)(64)
```

**Announcing.** A device makes its record once and sends it hex in the body field `pq_key`,
alone in a note (§4.5), to its own other devices and to every approved contact. It sends it again
whenever its own or that contact's device set changes.

**Receiving.** A receiver that hasn't blocked the sender keeps a record only when it verifies
and names the very device that signed the envelope (root, signing key and encryption key all
match its certificate). The newer `issued_at_ms` wins. Records are **never dropped**, so wraps to
that device stay hybrid (pinning). Apps send a record again only when a device set changes, so an
app that starts reading records after an update SHOULD look once through the notes it already
stored.

**Sending.** A wrap to a device whose record is known is hybrid (§4.3). Other devices get classic
wraps, because an app without ML-KEM can't open a hybrid wrap. The account sync key (§7.2) is
held by every own device, so its wrap is hybrid only while every own device has a record.

**What it covers.** Hybrid wraps keep message keys safe from a future quantum computer that
records traffic today. Vector: `pq_wrap`.

#### 2.4.1 Post-quantum signatures (ML-DSA-65)

ImCloud / Nokor IM apps sign with **ML-DSA-65** (FIPS 204) **next to** Ed25519. The Ed25519
signatures and the 200-byte certificate stay exactly as they are, so an app that knows nothing of
ML-DSA keeps working; the ML-DSA records travel beside them.

**Keys.** Each key comes from a 32-byte seed `ξ`, as `ML-DSA-65.KeyGen_internal(ξ)` (the 32-byte
seed form of FIPS 204). Public keys are 1 952 bytes, signatures 3 309 bytes.

```
root key      ξ = HKDF-SHA256(salt = "imcloud-mldsa-root-v1",     ikm = root_seed,        info = root_pub)
device key    ξ = HKDF-SHA256(salt = "imcloud-mldsa-device-v1",   ikm = device_sign_seed, info = device_sign_pub)
operator key  ξ = HKDF-SHA256(salt = "imcloud-mldsa-operator-v1", ikm = operator seed,    info = operator Ed25519 pub)
```

Every ML-DSA signature below is pure ML-DSA (no pre-hash) with the FIPS 204 context string `ctx`
named next to it. ImCloud signs deterministically; receivers only verify, so a hedged
(randomised) signature is just as valid.

**Certificate attestation (`pq_cert`).** The root's ML-DSA key attests one device certificate.
Version 2 also names the key that signs that device's envelopes:

```
v1 (5 549 bytes) = "imcloud-pqcert-1"(16) ‖ cert(200) ‖ root_mldsa_pub(1952)
                   ‖ issued_at_ms(8, BE) ‖ bind(64) ‖ sig(3309)
v2 (7 501 bytes) = "imcloud-pqcert-2"(16) ‖ cert(200) ‖ root_mldsa_pub(1952) ‖ device_mldsa_pub(1952)
                   ‖ issued_at_ms(8, BE) ‖ bind(64) ‖ sig(3309)

bind = Ed25519(root_seed, "imcloud-pqroot-v1\0" ‖ root_pub ‖ root_mldsa_pub)
sig  = ML-DSA-65.Sign(root ML-DSA key, every preceding byte, ctx = "imcloud-pqcert-v1")   (v1 and v2)
```

`bind` ties the ML-DSA root key to the Ed25519 root, so only the 24 words can make it. A reader
picks the version by length and magic, then checks, in order: the certificate (§2.2: signed by its
root, inside its validity window), `bind` with the certificate's `user_root_pub`, and `sig` with
`root_mldsa_pub`.

**Device claim (`pq_device_claim`, 5 309 bytes).** A device without the root seed asks a device
with it to attest its ML-DSA key:

```
"imcloud-pqdev-1\0"(16) ‖ device_sign_pub(32) ‖ device_mldsa_pub(1952)
‖ ML-DSA-65.Sign(device ML-DSA key, every preceding byte, ctx = "imcloud-pqdev-v1")(3309)
```

The claim proves possession of the key only. A receiver keeps it only when `device_sign_pub`
equals the certificate of the envelope that carried it, and the first claim for a device stays.

**Envelope signature (`sender_pq_sig`).** The sealed inner payload (§4.2 step 2, and group
messages in §4.8) may carry a third field after `sender_sig`:

```
{"sender_cert": "…", "sender_sig": "…", "sender_pq_sig": "<base64>", "body": {…}}
sender_pq_sig = base64(ML-DSA-65.Sign(device ML-DSA key, sig_input, ctx = "imcloud-env-sig-pq-v1"))
```

`sig_input` is the very same byte string Ed25519 signs (§4.2 step 1). base64 is the standard
alphabet with padding. The field is left out when empty.

**Relay list (§10).** A list may carry `pq_key` (hex of the operator's ML-DSA key, derived from
the same seed as `key`) and `pq_sig` (base64 of ML-DSA-65.Sign(operator key,
`"imcloud-relay-list-v1\0" ‖ list`, ctx = `"imcloud-operator-pq-v1"`)), over the same bytes as
`sig`. ImCloud requires both once it knows the operator's ML-DSA key (built in, or the first one it
saw on a valid list); a list without them is otherwise accepted.

**Sending.** `pq_cert` and `pq_device_claim` are body fields (hex), each **alone** in a note
(§4.5), like `pq_key`:
- A device holding the root seed attests itself with a v2 record, and every other own device: v2
  once that device's claim arrived, v1 until then (an app that sends no claim, such as Lite, gets
  v1). It sends each record to its own other devices and to every approved contact, and again when
  its own or that contact's device set changes.
- A device without the root seed sends its claim to its own other devices (when there are any),
  and again when the own device set changes.

**Receiving (what ImCloud does).**
- A `pq_cert` counts only when it verifies and its certificate's root is the root of the envelope
  that carried it. The **first** root ML-DSA key verified for an account is pinned; a record under
  another root ML-DSA key is refused. A v2 record also pins the device's ML-DSA key (first one
  wins). For one device, the newer `issued_at_ms` replaces the stored record.
- Once a device's ML-DSA key is pinned (a v2 record), **every** envelope from that device MUST
  carry a valid `sender_pq_sig`, or it is refused. From devices without a pinned key,
  `sender_pq_sig` is optional and not checked.
- Once an account's root ML-DSA key is pinned, an envelope from a device of that account that was
  **first seen after the pin** and has no `pq_cert` yet (v1 or v2) is held: kept, not shown, until
  its record arrives. Devices seen before the pin keep working.

**Lite.** Every Lite device holds the root seed, so each attests itself with a v2 record and
signs **every** envelope it seals (1:1, notes and group messages) from its first start; receivers
that have not pinned its key ignore the extra field. It attests its other own devices as above
(v1 for a device that sent no claim, or passes on that device's own v2) and sends no claim. It
receives by the rules above, with one difference: it never holds envelopes from its **own**
devices, because their certificates carry its own root's signature. Relay lists: Lite pins the
operator's ML-DSA key from the first valid list that carries one, and from then on refuses lists
without a valid `pq_sig` under that key. Vector: `mldsa` (the records are in
`test-vectors/mldsa_records.json`).

### 2.5 Derived values

| Name | Definition | Vector |
|---|---|---|
| DM conversation id | `H("imcloud-dm-v1\0" ‖ min(rootA, rootB) ‖ max(rootA, rootB))`, comparing bytes | `dm_conv_uid` |
| Mailbox tag | `H("imcloud-mailbox-v1\0" ‖ user_root_pub)` | `mailbox_tag_bob` |
| Device enc id | `H(device_enc_pub)[0..8]` | `device_enc_id_bob` |
| Identity fingerprint | `H(root_pub)[0..12]` as six groups of 4 uppercase hex, joined by `-` | `identity_fingerprint_alice` |
| Safety number | `H("imcloud-safety-v1\0" ‖ min ‖ max)[0..16]`, grouped the same way | `safety_number` |
| Local DM chat id | `1 200 000 000 000 000 + (u64(H("imcloud-p2p-dm-v1\0" ‖ conv_uid)[0..8]) mod 10¹⁴)` | `local_dm_chat_id` |

People compare the **safety number** (in person, or by scanning each other's QR code) to rule out
a man in the middle. The local chat id names a chat in own-device sync (§7.2), so every device of
an account gives a chat the same number.

### 2.6 Honour badges

The project owner gives a person a **badge** ("Tester", "Supporter", "Contributor", "Early Bird") with a signed
certificate. Badges never expire. The **newest** certificate for a person decides their badges, so
the owner takes a badge back by signing a newer certificate without it; one with no badges takes
them all back.

```
offset  size  field
     0    16  "veasna-honour-v1"
    16    32  subject root pub        the person who holds the badge
    48     4  badges        u32       see the table below; other bits reserved
    52     8  serial        u64       random
    60     8  issued_at_ms  u64       ≤ i64::MAX
    68    32  issuer root pub
   100    64  sig           strict Ed25519 (RFC 8032 cofactorless, canonical encodings) by issuer over bytes 0..100
```

A receiver MUST check all of the following:
- the length is 164
- the magic matches
- the issuer is a **trusted issuer**
- the strict signature verifies

| Bit | Badge | Kind |
|---|---|---|
| 0 | Tester | badge |
| 1 | Supporter | badge |
| 2 | Contributor | badge |
| 3 | Verified (blue check) | check |
| 4 | Official (gold check) | check |
| 5 | Early Bird | badge, display only |

Bits 3 and 4 set together mean Official. Which certificate decides is under *Keeping them
visible* below.

**Showing them.** After the person's name, show the check first, then Tester, Supporter,
Contributor and Early Bird:
- **One check only:** show the highest one the person has, Verified below Official. Apps that
  know other sources of checks (such as a "Notable" check) rank them Verified < Notable <
  Official. Lite has no other sources.
- **Badges:** one icon for each badge. Contributor is a green (`#1f7a4d`) disc with a white
  `</>` and a thin white ring, the same size and outline as the Tester disc. Early Bird is an
  amber (`#a35200`) disc with a white bird, a small morning sun behind it, and the same ring.
- **Early Bird is display only:** some of the first people to use the app. It doesn't count as a
  badge for endorsing (§2.7.5, "a badge" means bits 0–4), points or `@@name` keeping. Relays do give
  its holders the badge mailbox limits (veasna-relay PR 52).
- **No rights:** a check from a certificate is for display only. It gives no naming or other
  rights.

**Giving them.** The owner's action is *P2P Give Badges*, with switches for Verified, Official,
Tester, Supporter, Contributor and Early Bird. Verified and Official exclude each other.

**Keeping them visible.** A holder sends its whole certificate set again to its own devices and
its contacts whenever the set changes, and once a month.
Reserved bits are covered by the signature but not shown. A person's badges are the known bits of
their **newest** valid certificate: the highest `issued_at_ms`, then the highest `serial`, then the
greater bytes, so every app and relay picks the same one, whichever trusted issuer signed it. A
certificate with no known bits is valid and means "no badges". Keep and pass on older certificates
too. Show one icon for each badge.

**Kept by the relays:** Veasna Relays with the `reputation` feature keep every certificate from a
trusted issuer (at most 32 a person), sync them, and answer `rep_badges` with a person's set. Apps
hand newly signed certificates to them and ask for their contacts' sets from time to time, so a
holder can't hide a badge being taken back.

**Trusted issuers.** The project owner's root key
`1b78e5450cc1297f6e4b9f9b0d1b04019755f316bb85e68734afac011ae2bdcf`
(fingerprint `732F-F2E7-A306-A894-62E6-5916`, §2.5) and its offline backup
`e8f1c73da90a18468e304460297046eb258e789ea2b712ed7df84564e5adb9d1`
(`7664-AF40-917B-55F8-3212-CC7B`).

**Transport.** The certificates travel in the body field `honour_certs: [cert hex]`, **alone** in
a note (§4.5). They are sent to your own devices and your approved contacts, the same way device
certificates are. A receiver keeps every valid certificate, whoever sent it. The owner gives a
badge by sending its certificate to the subject.

**Backup file** (`.veasna-badge`, text):
- It may start with header lines (`Badges:`, `For:`, `Issued:`, `Signed by:`). Readers ignore
  them on import.
- Then one or more blocks: `-----BEGIN VEASNA BADGE CERTIFICATE-----`, the 164 bytes in base64
  (64 characters per line), then `-----END VEASNA BADGE CERTIFICATE-----`.
- A bare 328-character hex string is also accepted.

Vectors: `honour_badge` (Tester + Contributor) and `honour_badge_official` (bit 4). The vector uses a test issuer (seed `0x11`×32), so its verification test
trusts that test key instead of the owner's.

### 2.7 Reputation, `@@usernames` and the member directory

Status: **locked** 2026-12-10 (ImCloud Issue #444). Veasna Messenger Lite and ImCloud share every
record below byte for byte; veasna-relay implements the relay side.

People earn **points** when others **endorse** them. Points raise a person's **level**. A higher
level unlocks bigger relay limits, a `@@username` and a place in the **member directory**. The
Veasna Relays in the signed relay list (§10) keep the ledger and sign each person's **score stamp**.
Anyone can check a stamp with one signature check, without asking any server.

#### 2.7.1 Score

**Badge base** (from §2.6 badges): Verified / Official / Contributor / Supporter **1000**, Tester
**500**, everyone else 0. In `veasna-honour-v1`, bit 3 is the Verified check and bit 4 the Official
check.

**Endorsement weight** comes from the endorser's highest badge:

| Endorser | Weight |
|---|---|
| Verified / Official | 100 |
| Contributor / Supporter | 50 |
| Tester | 25 |
| Trusted issuer key (§2.7.4) | 100 |
| Normal user | 10, and only with a score of at least 100 |

There is one endorsement per (endorser, subject). If there are several, the highest weight counts.
Endorsements are permanent and never taken from the endorser.

With **B** = points from badge holders and issuer keys, and **N** = points from normal endorsers:

```
low    = B + min(N, 80)
earned = low < 100 ? low : max(B, min(B + N, 300))
earned = 0 while an owner flag is in force (§2.7.4)
score  = base + min(500, earned) + sum of owner bonus grants
```

So normal endorsements alone stop at 80. Passing 100 needs B ≥ 20, which means at least one
Tester. Past 100, normal endorsements count again up to 300. Above that, only badge holders add,
capped at 500. Beyond 500, only owner grants add. The result doesn't depend on order.

**Levels:**

| level | name | score | open intros | request inbox / day | relay file | endorsements given / 30 days | `@@username` | directory |
|---|---|---|---|---|---|---|---|---|
| 0 | New | 0–99 | 3 | 20 | 256 KiB | can't endorse | automatic name with the first endorsement | exact lookup only |
| 1 | Trusted | 100–299 | 10 | 50 | 2 MiB | 5 | own pick (free): ≥ 5 characters including a digit | listed |
| 2 | Established | 300–499 | 20 | 100 | 8 MiB | 5 | one change on reaching it: ≥ 4 characters | listed |
| 3 | Respected | 500–999 | 30 | 150 | 16 MiB | 5 (Tester 10) | one more change | listed |
| 4 | Honoured | 1000+ | 50 | 200 | 32 MiB | Contributor / Supporter 20, Verified / Official 30, issuer keys no limit | one more change | listed |

Rules:
- A level's name change doesn't carry over. If someone skips a level, they get only that level's
  change, and their first own pick is free.
- Apps offer **Endorse** only for an approved contact of at least 3 days.
- Relays accept an endorsement only once the subject is 7 days old on the relay.
- The holder sees their exact score and who endorsed them. Others see the level, the `@@name` and
  the name certificate with its witnesses.

#### 2.7.2 Records

Every record follows these conventions:
- It starts with its ASCII magic.
- Integers are big-endian.
- Keys are 32-byte Ed25519 public keys.
- `text` is `len (1) ‖ UTF-8 bytes`.
- It ends with a strict Ed25519 signature (as in §2.6) over every byte before it.
- A receiver MUST refuse a wrong magic, a wrong length (no trailing bytes) and a bad signature.

| Record | Layout | Signed by |
|---|---|---|
| endorsement | `veasna-endorse-v1` ‖ endorser ‖ subject ‖ issued_at_ms u64 ‖ reason text (≤ 80 characters, ≤ 240 bytes, no control characters) ‖ sig | endorser (≠ subject) |
| points grant | `veasna-points-v1` ‖ subject ‖ points u32 (> 0) ‖ serial u64 ‖ issued_at_ms u64 ‖ issuer ‖ sig — 164 bytes | issuer key |
| flag | `veasna-flag-v1` ‖ subject ‖ action u8 (1 flag, 0 clear) ‖ serial u64 ‖ issued_at_ms u64 ‖ issuer ‖ sig — 159 bytes | issuer key |
| name request | `veasna-name-req-v1` ‖ holder ‖ name text ‖ seq u16 ‖ kind u8. Only its 64-byte signature travels, inside the name cert | holder |
| name cert | `veasna-name-v1` ‖ holder ‖ name text ‖ seq u16 ‖ kind u8 (0 auto, 1 chosen, 2 owner, 3 re-pick) ‖ level u8 ‖ issued_at_ms u64 ‖ request sig (64; all zero for auto and owner) ‖ registrar ‖ sig | registrar relay; for kind 2, an issuer key |
| name witness | `veasna-name-witness-v1` ‖ SHA-256(whole name cert) ‖ witness key ‖ witnessed_at_ms u64 ‖ sig — 158 bytes | a relay, an issuer key or a Verified root |
| name revoke | `veasna-name-revoke-v1` ‖ holder ‖ name text ‖ issued_at_ms u64 ‖ issuer ‖ sig | issuer key |
| identity move | `veasna-identity-move-v1` ‖ old root ‖ new root ‖ issued_at_ms u64 ‖ issuer ‖ sig — 191 bytes | issuer key |
| score stamp | `veasna-score-v1` ‖ subject ‖ score u32 ‖ level u8 (MUST equal the level of the score) ‖ badges u32 ‖ witnesses u32 ‖ name text (may be empty) ‖ issued_at_ms u64 ‖ expires_at_ms u64 ‖ relay ‖ sig | a listed relay |
| directory profile | `veasna-dirprofile-v1` ‖ holder ‖ flags u8 (bit 0: find me by display name) ‖ display name text (≤ 64 bytes) ‖ thumbnail SHA-256 (32; all zero = no public photo) ‖ issued_at_ms u64 ‖ sig | holder |

For kinds 1 and 3, the name cert MUST carry the holder's valid request signature. That way no
registrar can give a name to someone who didn't ask for it.

#### 2.7.3 `@@usernames`

**Syntax:**
- a–z, 0–9 and `_`, stored in lower case
- starts with a letter, doesn't end with `_`, no `__`
- 1–32 characters, never ending in `bot`
- names under 4 characters are owner-given only (kind 2)
- for kinds 1 and 3: at Trusted, at least 5 characters including a digit; from Established, at
  least 4 characters

**Look-alikes** share a folded key, and only one holder per key is allowed. To fold a name:
lowercase it, drop `_`, replace `rn` with `m`, then map `0`→`o`, `1`→`l`, `i`→`l`, `5`→`s`.

**Automatic names** are 10 characters from 10 random bytes `r`:
- position 0: `abcdefghjkmnpqrstuvwxyz[r0 mod 23]`
- position `1 + r0 mod 9`: `23456789[r mod 8]`
- every other position: `abcdefghjkmnpqrstuvwxyz23456789[r mod 31]`
- if the result ends in `bot`, its last character becomes `2`

**Registrar:** relays with the registrar role, in the signed list's order. The primary issues
names; the next relay takes over after 60 s without the primary. If two certs ever exist for one
folded key, the earlier `issued_at_ms` wins, and the other holder gets a free re-pick (kind 3).

**Witnesses:** apps collect a witness from every listed relay that hasn't signed yet. The owner's
keys and Verified members confirm names **peer-to-peer, not through a relay**:
- the first time they and a contact have both written in their direct chat, their app (holding the
  root seed) signs a witness for the contact's current name cert (from the contact's `rep` record)
- it goes to the contact as `rep.confirm`; the contact's app checks it is the sender's and for its
  own cert, and hands it to a relay with `rep_submit`
- once per contact and cert; a relay takes a member's witness only when the cert already carries
  the registrar plus one more relay

There is no cap on witnesses. Apps show a name only with at least one witness besides the
registrar. A *certificate* view lists every witness and can be exported as a `.veasna-cert` file:
the name cert and its witnesses, each block armored like §2.6 with
`-----BEGIN VEASNA NAME CERTIFICATE-----` / `-----BEGIN VEASNA NAME WITNESS-----`.

**Freeing names:**
- a name given up is locked for 90 days
- a name is freed after 12 months without a stamp refresh (then locked 90 days), unless the holder
  has a badge
- only an issuer key can revoke a name, and the holder then gets a free re-pick
- names can't be transferred

**Links:** `veasna://@@name` and `imcloud://@@name` open the profile card. An old name never
points to the new one.

#### 2.7.4 Owner records

**Trusted issuer keys** (the same as for §2.6):
- `1b78e5450cc1297f6e4b9f9b0d1b04019755f316bb85e68734afac011ae2bdcf` (`732F-F2E7-A306-A894-62E6-5916`)
- the offline backup `e8f1c73da90a18468e304460297046eb258e789ea2b712ed7df84564e5adb9d1`
  (`7664-AF40-917B-55F8-3212-CC7B`)

They are the only signers of points grants, flags, name revokes, owner names and identity moves.

**Flag:** the newest record for a subject decides (by `issued_at_ms`, then serial). While a flag is
in force:
- the subject's earned points are 0
- their endorsements don't count
- those who endorsed them can't endorse for 30 days
- they leave the directory, and their name is freed after a 90-day lock
- badges are untouched

**Identity move:** moves badges, endorsements received, grants, score and name (with its witnesses)
to the new root. The old root shows as moved.

**Reports** go to an owner review queue on the relays. They never change a score by themselves.

#### 2.7.5 Evidence, stamps and transport

**Normal endorsements prove themselves:** the endorser attaches their own score stamp. The stamp
must:
- be from a listed relay
- show a score ≥ 100
- be issued at most 30 days before the endorsement

Badge holders attach their §2.6 certificates.

**Body fields** (each alone in a note, §4.5):
- `endorsement`: `{"e": hex, "stamp": hex?, "badges": [hex]?}`. Sent to the subject and to the
  endorser's own devices. The subject keeps it as evidence.
- `rep`: `{"stamp": hex, "name": hex?, "witnesses": [hex]?, "confirm": hex?}`. Sent to own devices
  and approved contacts when it changes and once a month. `confirm` is a witness of the
  recipient's name cert by the sender (see *Witnesses*), sent once on its own.
- a contact request or intro MAY carry `rep_stamp: hex` (an optional field, ignored by older apps).

**Score stamps:**
- valid 30 days, refreshed every 7
- they count only from relays in the **current** signed list
- a relay removed from the list cancels its stamps
- names that relay issued stay valid when other witnesses have signed them

**Recalculate:** a member can send all their evidence (endorsements, badges, grants, name cert and
witnesses, identity moves) to a relay again, about once a day. Flags, quotas, ages and the clock
come from the relays' own records.

**One device per identity** runs these tasks:
- devices rank themselves, best first: always-on desktop, then desktop, then a phone on Wi-Fi and
  charging, then any phone (a Mini LAN Agent holds no member key: it fetches members' stamps and
  badges for them instead)
- each device asks the relay for the identity's 1-hour task lease with its rank (`rep_lease`
  `{"rank": n}`, 0 pinned, 1 a desktop on mains power, 2 another desktop, 3 a phone on Wi-Fi and
  charging, 4 any other phone); a free lease goes to the asker, a better (lower) rank takes a live
  one over, and the holder renews 15 minutes before it ends. A device that sends no rank only takes
  a free lease. Devices without the lease skip the tasks and refresh their own stamp about daily.

**Member directory:**
- Every listed relay rebuilds it from the synced ledger. It lists people at Trusted or higher with
  their `@@name`, level, root key, display name and, only if they opted in, a 128×128 WebP
  thumbnail (≤ 16 KiB, EXIF removed, its SHA-256 in their directory profile).
- Search by `@@name` (exact or prefix, ≥ 3 characters) or by display name (contains, ≥ 3
  characters, unless switched off).
- At most 20 results, sorted by level then match, and about 30 searches a minute per caller.

The relay endpoints (ledger, stamps, registrar, badge certificates, leases, directory, reports) are
specified in veasna-relay's PROTOCOL.md.

**Lite v0.1** asks a listed relay with the `reputation` feature (`rep_stamp`, `rep_badges`) for its
own and its contacts' stamps and badges about every 6 hours and when a profile is opened, keeps the
valid ones, and passes its own on in `honour_certs` and `rep` notes. A stamp in a `rep` note counts
only when it is about the sender. It also acts for its holder, in a session where it registered its
mailbox (preferring one of its own mailbox relays), and does `rep_pow` when the relay answers
`pow_required`:

- **Standing:** `rep_standing` shows the score, endorsements left and whether a name may be picked.
- **Endorse:** offered for an approved contact of at least 3 days (counted from when this device
  saw the approval), once per contact, and only at Trusted or with a badge. The app signs the
  record with the root, sends `rep_endorse` with its stamp and badge certificates, and only when
  the relay answers `new` or `duplicate` sends the `endorsement` note to the subject and its own
  devices. A device keeps endorsements from notes when the record's endorser is the sender and
  the subject is itself (or, from an own device, the endorser is itself).
- **`@@name`:** from `rep_standing`'s `may_pick` (`first` or `change` → kind 1, `repick` → kind 3)
  and `next_name_seq`, it signs the request, sends `rep_name`, checks that the returned certificate
  names itself and the name it asked for, fetches its new stamp, and sends a `rep` note to every
  approved contact.

- **Names and witnesses:** about daily it asks every listed `reputation` relay for its own
  certificate (`rep_cert`) and keeps the union of the valid witnesses. It keeps a contact's name
  cert and witnesses from their `rep` note when a listed relay or an issuer key signed it, and
  shows a name only with a witness besides the registrar. Its own `rep` notes carry `name` and
  `witnesses`. A `confirm` is kept when it is the sender's witness of its own current cert, and
  handed in with `rep_submit`.
- **Witnessing:** when its root is an issuer key or holds a Verified badge, it witnesses each
  approved contact's cert once, after both have written in the direct chat, and sends the witness
  as `confirm`.
- **Directory:** `rep_lookup` for an exact `@@name` and `rep_search` (≥ 3 characters), merged, at
  most 20; thumbnails from `rep_thumb` are checked against their hash. Its own directory profile
  is opt-in: signed again when the display name changes, and handed in with `rep_submit` with the
  thumbnail the app made in `extra`.
- **Task lease and `recalc`:** every hour it renews `rep_lease` with its rank (phones 4, or 3 when
  the app says it is on Wi-Fi and charging; desktops 2; `veasna-cli` 1). While it holds the lease
  it sends all its evidence with `rep_submit` `recalc: true` about once a day (endorsements
  received, badges, name cert and witnesses, directory profile). Records waiting for a relay go
  out in batches of at most 64; ones the relay was too busy for are tried again.

Vectors: `reputation` (test owner seed `0x55`×32, so tests trust that key instead of the real one).

## 3. Contacts

Adding someone takes two steps. First you get their **contact card**: by link, QR code or
8-digit code. Then you send a **contact request**, and they **accept** it. Until they accept, they
receive no files from you and can't be flooded: each sender root can have at most one pending
request.

### 3.1 Contact card

A link is `<prefix><base64url(card)>`, with no padding. Readers MUST accept both prefixes,
`veasna://contact/` and `imcloud://contact/`, and they also accept a bare base64url string.
Lite writes `veasna://contact/`. The first byte tells the two layouts apart: `0x49` (`'I'`) is
v1, and `0x02` is v2.

**v1 (full card: up to 8 devices)**

```
"ICC1" ‖ root_pub(32) ‖ issued_at_ms(i64) ‖ name_len(1) ‖ name(≤64 B UTF-8)
‖ n_certs(1, 1..8) ‖ cert(200) × n ‖ ext_len(u16) ‖ ext ‖ signer_pub(32) ‖ sig(64)
sig = Ed25519(signer, "ImCloud-ContactCard-v1\0" ‖ every byte before sig)
```

The signer MUST be one of the card's certificates and valid now. Certificates that don't verify
now are dropped. The card is refused if `issued_at_ms` is more than 10 minutes in the future.

`ext` is a list of TLVs: `tag(1) ‖ len(u16) ‖ value`. Readers skip unknown tags.
- Tag `0x02`, **device hint**: `device_sign_pub(32) ‖ relay_len(1) ‖ relay_url ‖ n(1) ‖
  (addr_len(1) ‖ "ip:port")×n`. There are at most 4 hints and 6 addresses each. The hint is kept
  only for a device that has a valid certificate in the card. Addresses in a card MUST be public
  addresses, never private LAN addresses (§7.3, privacy rule).
- Tag `0x03`, **device relays**: `device_sign_pub(32) ‖ n(1, ≤ 2) ‖ (relay_len(1) ‖ relay_url)×n`.
  The relays the device can be reached through, the home relay first, then the second relay it
  keeps a mailbox session on (§9.2). Readers take it in place of tag `0x02`'s relay when both are
  there; tag `0x02` stays for older readers. The same rule about valid certificates applies. In a
  v2 card it uses v2's TLV form (`varint` length) and names the card's one device.
- Tag `0x01` is used by other apps (a route through an office device). Lite skips it.

**v2 (compact card: the sharing device only, fits a small QR code)**

```
0x02 ‖ root_pub(32) ‖ device_sign_pub(32) ‖ device_enc_pub(32)
‖ varint(seq) ‖ varint(cert_issued_at_ms) ‖ varint(E) ‖ root_sig(64)
‖ varint(card_issued_at_s) ‖ name_len(1) ‖ name ‖ varint(ext_len) ‖ ext ‖ sig(64)
E = 0 when the certificate never expires, else zigzag(expires − issued) + 1
sig = Ed25519(device_sign, "ImCloud-ContactCard-v2\0" ‖ every byte before sig)
```

- **Varints** are LEB128, canonical: no trailing zero groups.
- **Rebuilding the certificate:** the reader rebuilds the 200-byte certificate from its fields
  (§2.2) and verifies it.
- **Compact `ext`:** TLVs are `tag(1) ‖ varint(len) ‖ value`. Tag `0x02` is
  `url ‖ n(1, ≤3) ‖ addr×n`.
  - `url` is `flags(1) ‖ len(1) ‖ rest`. Flag bit 0 means `https://` was removed, bit 1 means
    `http://` was removed, and bit 2 means a trailing `/` was removed.
  - `addr` is `4 ‖ ip(4) ‖ port(u16)` or `6 ‖ ip(16) ‖ port(u16)`.

Vectors: `cards.v1_hex` and `cards.v2_hex` (the same device, relay and public address in both
layouts; checked against an existing app's parser).

### 3.2 Pairing code

This is an 8-digit code read aloud or typed: `SSS NNNNN`.

- **Slot `SSS`:** names a meeting point. Slots 990–999 mean the local network, and other ranges
  come from relays with the `rendezvous` feature (`rdv_slots` in the relay list, §10). The
  meeting-point binding is `relay:<endpoint id hex>` or `lan`.
- **Secret `NNNNN`:** never leaves the two devices. A code lives for 180 s.

Protocol (each message base64, standard alphabet):

```
binding = "ImCloud-Pair-v1" ‖ "|" ‖ place_binding ‖ "|" ‖ slot as 3 digits
A = creator (shows the code), B = joiner (types it)
SPAKE2, Ed25519 group (as in the RustCrypto `spake2` 0.4 crate):
  idA = binding ‖ "|creator", idB = binding ‖ "|joiner", password = secret as 5 digits
1. both send   0x01 ‖ spake2_message
2. K = SPAKE2 key; k_role = HKDF-SHA256(salt = binding, ikm = K, info = "ImCloud-Pair-v1 card " ‖ role) → 32
3. both send   0x01 ‖ ChaCha20-Poly1305(k_own_role, nonce = 0¹², card_link_utf8, aad = binding)
```

A wrong secret makes the card fail to open. The meeting point accepts only one joiner for each
slot, so a guesser gets one try in 100 000. Relay messages for slots are defined in
veasna-relay's PROTOCOL.md ("rendezvous"): the creator sends `rdv_open` and reads out the slot
it gets; the joiner sends `rdv_join`. Each side sends its SPAKE2 message and then its sealed card
as `rdv_send` data (the base64 text above), reads the other's with `rdv_wait`, and ends with
`rdv_close` (`done`, or `wrong_code` when the card fails to open). The code
proves that both people agreed, so each side then adds the other's card as an **approved** contact at
once, without waiting for an answer, and sends its `contact_request` (§3.3) once. The request tells
the other app, and unlocks one that still waits: an older app that only asks, or one whose earlier
approval got lost (so it goes even when the contact was approved already). A blocked person stays
blocked. Lite v0.1 always makes
relay codes, and can't join a local-network code (990–999) yet: that meeting point is not
specified here.

### 3.3 Request and accept

Both are carried by an `edit` envelope with **no** `edit_target_id` (§4.5):

| Field | Body |
|---|---|
| `contact_request` | `{note: string ≤ 200 chars, certs_hex: [cert hex]}` |
| `contact_accept` | `{certs_hex: [cert hex]}` |

A receiver keeps at most **one** pending request for each sender root. It answers `need` with no
blobs for a sender it has not approved (§6.2), and it drops requests from roots the user blocked.
A `contact_request` from a root that is already approved gets a fresh `contact_accept`: the
sender still thinks its request is waiting (for example both sides added each other's card).

**Asking again.** A request that has no answer goes again, because the answer may have had no way
back (the sender asked while it had no relay, so its request carried no mailbox to answer to). It goes
again at once when the sender can be reached through other relays than when it last asked, and
otherwise 1, 2, 4, 8 and 16 hours after the last time, then once a day, for 30 days from the first
time. It never goes again while the last copy is still waiting to leave. A receiver that already holds
a pending request from that root keeps it and does not ask its user again. This cannot loop: a
repeated request is answered at most with one `contact_accept`, and an accept is never answered.

### 3.6 The Add box

Apps read every pasted or scanned link in one place, by its prefix (case of the scheme ignored,
spaces around it ignored): `veasna://contact/` or `imcloud://contact/` is a contact card (§3.1),
`veasna://relay-admin?` or `imcloud://relay-admin?` a relay admin invite (§9.7), `veasna://link/`
a new device asking to join this account (§8). Anything else is not read there. Bare codes are
never read as links: a pairing code (§3.2) has its own screen. The app describes the link and
acts only after the person confirms.

## 4. Envelopes

Every message, edit, reaction and control note between devices is an **envelope**: signed by the
sending device, encrypted once, and with its key wrapped for each receiving device. Relays and
mailboxes store and forward envelopes without being able to read them.

### 4.1 Structure

```json
{ "v": 1, "id": "…", "kind": "message",
  "conv_uid": "64 hex", "mailbox_tag": "64 hex",
  "hlc_ms": 0, "random_id": 0, "expires_at_ms": 0,
  "recipients": [ { "device_enc_id": "16 hex", "ephemeral_pub": "64 hex",
                    "nonce": "24 hex", "wrapped_cek": "96 hex" } ],
  "payload_nonce": "24 hex", "ciphertext": "hex" }
```

| Field | Meaning |
|---|---|
| `kind` | `message`=1, `edit`=2, `delete`=3, `reaction`=4, `cert`=5, `revocation`=6, `group_event`=7. The number is the **kind tag**, used in hashes. Lite v0.1 sends 1–5 (5 only as an announcement, §4.7); groups add 7 (§4.8). |
| `conv_uid` | The conversation (§2.5) |
| `mailbox_tag` | The recipient's mailbox (§2.5). For an own-device note it is the sender's own mailbox. |
| `hlc_ms` | A hybrid logical clock: `max(now_ms, last_hlc_ms + 1)` |
| `random_id` | A random i64 chosen by the sender. (sender root, conv, random_id) names a message. |
| `expires_at_ms` | Relays may drop the envelope after this. 0 means sticky. Lite uses `hlc_ms + 30 days`. |
| `id` | Below. Vector: `envelope.envelope.id`. |

```
id = hex(H("imcloud-env-id-v1\0" ‖ v(1) ‖ kind_tag(1)
          ‖ conv_uid_hex ‖ "\0" ‖ mailbox_tag_hex ‖ "\0"
          ‖ hlc_ms ‖ random_id ‖ expires_at_ms
          ‖ payload_nonce_hex ‖ "\0" ‖ ciphertext_hex))
```

The hex fields are hashed **as their ASCII text**. The serialized envelope MUST be ≤ 64 KiB.

### 4.2 Sealing

```
1. sig_input = "imcloud-env-sig-v1\0" ‖ kind_tag ‖ conv_uid ‖ mailbox_tag ‖ hlc_ms ‖ random_id ‖ body_json
   sender_sig = Ed25519(device_sign_sk, sig_input)
2. inner = {"sender_cert": hex(cert), "sender_sig": hex(sender_sig), "body": <body_json, verbatim>}
3. CEK = random 32 bytes; payload_nonce = random 12 bytes
   aad = "imcloud-env-v1\0" ‖ kind_tag ‖ conv_uid ‖ mailbox_tag ‖ hlc_ms ‖ random_id ‖ expires_at_ms
   ciphertext = ChaCha20-Poly1305(CEK, payload_nonce, inner, aad)
4. for each distinct recipient device_enc_pub: recipients += wrap(CEK)   (§4.3)
```

In step 1, `conv_uid` and `mailbox_tag` are the raw 32 bytes, **not** hex. The recipients are
every valid device of every recipient root, **plus every other device of the sender's own
account**, so a message shows up on all your devices. Vector: `envelope`.

### 4.3 Key wrap

```
eph = fresh X25519 key pair
ss  = X25519(eph_sk, recipient_enc_pub)          reject if all-zero (low-order point)
KEK = HKDF-SHA256(salt = "imcloud-env-wrap-v1", ikm = ss, info = eph_pub ‖ recipient_enc_pub) → 32
wrapped_cek = ChaCha20-Poly1305(KEK, nonce = random 12, CEK, aad = conv_uid ‖ mailbox_tag ‖ device_enc_id)
```

**Hybrid wrap** (to a device with a key record, §2.4):

```
(mlkem_ct, ss_pq) = ML-KEM-768.Encaps(recipient_ek)                  mlkem_ct is 1 088 bytes
ss_ec = X25519(eph_sk, recipient_enc_pub)                            reject if all-zero
KEK   = HKDF-SHA256(salt = H("imcloud-wrap-pq-v1" ‖ eph_pub ‖ recipient_enc_pub ‖ mlkem_ct),
                    ikm = ss_pq ‖ ss_ec, info = "imcloud-wrap-pq-v1") → 32
ephemeral_pub = hex(eph_pub ‖ mlkem_ct)                              1 120 bytes, 2 240 hex
```

The nonce, AAD and `wrapped_cek` are as for a classic wrap. The ciphertext rides inside
`ephemeral_pub` so relays and apps that pass envelopes on keep it. A receiver tells the two kinds
apart by the length of `ephemeral_pub`. Vector: `pq_wrap`.

### 4.4 Opening

1. Check the structure: `v == 1`, the id recomputes, and the size limit.
2. Find the `recipients` entry whose `device_enc_id` is this device's own, then unwrap the CEK and
   decrypt. Decrypt on a copy: nothing is stored unless every check passes.
3. Parse `inner` while **keeping the exact bytes of `body`**. Verify `sender_cert` against a known
   root (§2.2), then verify `sender_sig` over those exact bytes. **Never re-encode the body before
   checking:** a field this app doesn't know would change the bytes and break the signature.
4. Check that the sender's root may write here. The sender is a party to `conv_uid`, or it is your
   own account. A contact request is the only thing allowed from a stranger.

### 4.5 Body fields

The body is JSON. Unknown fields MUST be ignored. Fields Lite v0.1 sends or reads:

| Field | Type | Carried by | Meaning |
|---|---|---|---|
| `text` | string | `message`, `edit` | The text, at most 4,096 characters (below) |
| `reply_to_id` | i64 | `message` | The `random_id` of the message being answered, in the same conversation |
| `sender_name` | string | `message` | Display name hint before a profile arrives |
| `p2p_only` | bool | every 1:1 envelope | Always `true` in Lite |
| `blob` | object | `message` | An attachment (§5) |
| `edit_target_id` | string | `edit` | The `random_id` of the message being edited, as a decimal string (below). Absent means a **note** (below). |
| `delete_target_id` | string | `delete` | The `random_id` of the message to delete, as a decimal string |
| `reaction_target_id`, `reaction_emoji` | string | `reaction` | The `random_id` of the message reacted to, as a decimal string, and the emoji (empty takes it back) |
| `read_up_to_ms` | i64 | note | "I read this chat up to this time" |
| `profile` | §4.6 | note | Name and picture. Newest `updated_ms` wins. |
| `contact_request`, `contact_accept` | §3.3 | note | |
| `p2p_sync` | §7.1 | note to own mailbox | Contacts on all own devices |
| `mailbox_helper` | §9.3 | note | Where my offline mail waits |
| `net_hint` | object | note to own mailbox, own devices only | Same-LAN path (§7.3) |
| `own_pins` | §7.4 | note to own mailbox, own devices only | Personal pins on all own devices |

**Long text.** A text over 4,096 characters (Unicode scalar values) goes as several `message`
envelopes in order, as Nokor IM sends it: each part is cut at the last line break within 4,096
characters, else the last space, else at a character, and the line break or space at the cut is
dropped. `reply_to_id` goes on the first part only. Receivers show each part as it comes.

**Naming a message.** Replies, edits, deletes and reactions name their message by its `random_id`
(§4.1), which the author chose and every device of both people stores: `reply_to_id` as a number,
the three `*_target_id` fields as the number written in decimal (`"-4611686018427387903"`), as Nokor
IM sends them. A receiver looks the `random_id` up within the same conversation; for an edit or a
delete, only among the sender's own messages. A target it doesn't have yet is ignored. Interop note:
Lite builds before this change sent the envelope id (64 hex characters) in the `*_target_id` fields
and their own local row id in `reply_to_id`; a receiver SHOULD still accept a target that isn't a
decimal number as an envelope id. Apps never put a local id or an envelope id on the wire.
| `honour_certs` | [cert hex] | note | Honour badges (§2.6) |
| `pq_key` | record hex | note | The sending device's ML-KEM key record (§2.4) |
| `group_event` | object | `group_event` envelope | A group's key, epoch and members (§4.8.2) |
| `group_devices` | object | `group_event` envelope | Lite: members' devices and relays (§4.8.6) |
| `group_invite`, `group_invite_reply` | object | note | Adding a member with their agreement (§4.8.8) |
| `group_removed` | object | `group_event` envelope | "Your account is no longer in this group" (§4.8.9) |
| `device_caps` | object | note | What the sending device's app supports (§4.8.10) |
| `voice_note` | `{duration_ms, waveform_hex}` | `message` with an audio `blob` | A voice message (§5.1) |
| `sticker` | object | `message`, with `text` = its emoji | A sticker (§5.6) |
| `voice_played` | [envelope id] | note | "I played these voice messages" (§5.1). At most 100. |
| `delivery_report` | `{device, items:[{env_id, random_id, via, at_ms}]}` | note | "These reached this device". At most 200 items. `device` is the device's name in plain words, `via` the route in plain words (`"direct P2P"`), `at_ms` the receiver's clock; never an address. A receiver sends one for the messages of each push it takes from a contact; apps show the sender's "delivered" tick from it. A message with a file is reported only once the whole file is here (every part, §5.3), so a tick never claims a file that hasn't arrived. Likewise a read mark (`read_up_to_ms`) shows a file message read only once it was also reported delivered. |

A **note** is an `edit` envelope with no `edit_target_id`. Notes carry control data that older
apps can safely ignore.

**Read marks.** When a chat is on screen and the window is visible, the reader sends
`read_up_to_ms` = the `hlc_ms` of the newest incoming message, to the contact and its own devices,
only when it moved forward and only for approved contacts. A receiver from the contact shows the read
tick (✓✓) on every outgoing message with `hlc_ms ≤ read_up_to_ms` (which also counts as
delivered). A receiver on the reader's own device moves its own read mark, so the unread count
clears there too.

**Who gets the profile, badges and stamp.** On becoming approved contacts, each side sends the
other its `mailbox_helper`, `profile` (§4.6), `honour_certs` (§2.6, if it holds any) and `rep`
(§2.7.5, if it has a valid stamp), each alone in a note.

**The one-field rule.** A body field added to the protocol later MUST travel **alone** in a note of
its own. An app that doesn't know the field then ignores one note, and keeps reading everything
else.

### 4.6 Profile

Each account has one profile: a display name and an optional picture. It travels as the `profile`
field, **alone** in a note (`p2p_only: true`):

```json
"profile": { "display_name": "Dara",
             "avatar": { "sha256_hex": "…", "size": 48213, "mime_type": "image/jpeg",
                         "file_name": "avatar.jpg", "file_key_hex": "…" },
             "updated_ms": 0 }
```

| Field | Rule |
|---|---|
| `display_name` | ≤ 64 characters |
| `avatar` | A blob (§5). Absent means no picture, which removes a previous one. `mime_type` is `image/jpeg`, `image/png` or `image/webp`. The blob is ≤ 512 KB. |
| `updated_ms` | i64. A newer profile replaces an older one. Reject a profile dated more than 10 minutes ahead (§12). |
| `username` | **Reserved.** Its form is `@@name`, with `a-z0-9_`, 3–32 characters. Nothing assigns it yet, and senders MUST omit it while it's empty. |

- **Who gets it:** every approved contact whose last copy is older, plus a copy to your own
  mailbox sealed to your own devices only. The own copy is sent even when you have no contacts.
- **Who it's accepted from:** approved contacts and your own devices only.
- **Pictures:** apps send a 512×512 JPEG. Before encrypting, they strip all metadata (EXIF and GPS,
  XMP, PNG text chunks, WebP EXIF and XMP).
- **Contact cards** (§3.1) never carry the picture.
- **Several accounts on one app:** each identity has its own, independent profile.

*Note:* a peer that doesn't know `username` may reject the whole profile body, because the field
breaks the one-field rule (§4.5). That is why senders leave it out until it is assigned.

### 4.7 Device announcements

A device certificate (§2.2) or revocation (§2.3) is signed by the root, so it travels **in the
clear**, in an envelope with no recipients:

```json
{ "v": 1, "id": "…", "kind": "cert", "conv_uid": "<root key, 64 hex>",
  "mailbox_tag": "<the mailbox it is for, 64 hex>", "hlc_ms": 0, "random_id": 0,
  "expires_at_ms": 0, "ciphertext": "<the 200-byte certificate, hex>" }
```

- `kind` is `cert` (the 200-byte certificate) or `revocation` (the 160-byte record).
- `conv_uid` is the hex of the account's **root key**, not a conversation id.
- `recipients` and `payload_nonce` are left out. The id (§4.1) is computed with an empty
  `payload_nonce`.
- A receiver checks the id, then verifies the record (§2.2 or §2.3) and checks that its root is
  `conv_uid`. It keeps records of its own account and of its contacts, and ignores the rest.
- A revocation of the receiving device itself is never applied from an announcement.

**When a device announces itself:**
- to its own relay mailbox (§9.2) at start and every 6 hours. Fetching devices do **not**
  acknowledge announcements, so they stay for every device, and the relay drops them by age.
- once to each approved contact, directly, so contacts can write to a device they have never seen.

A device also learns another device of its own account from any envelope that device signed.
Vector: `cert_announcement`.

### 4.8 Groups

A P2P group is a set of accounts that share an **epoch key**. Group messages are encrypted once with
that key, so one envelope serves every member. The key itself travels to each member in a 1:1
envelope (`group_event`). There is no server and no relay that knows the members.
This section is how ImCloud and Nokor IM P2P groups work today, so apps that follow it share groups
with them. Vector: `groups`.

#### 4.8.1 Group id and mailbox tag

| Value | Formula |
|---|---|
| `group_uid` | 32 random bytes, chosen once by the creator. It never changes. |
| Group mailbox tag | `H("imcloud-group-mbox-v1\0" ‖ group_uid)`. Vector: `groups.group_mailbox_tag`. |

*Note:* ImCloud groups that also exist on its Main Server use `H("imcloud-hybrid-group-v1\0" ‖
server_url ‖ "\0" ‖ chat_id)` instead, and set `cloud_chat_id` (§4.8.2). A P2P-only app never makes
one, but MUST accept its envelopes the same way.

#### 4.8.2 Handing out the key: `group_event` (kind 7)

The creator, and later any member who changes the key, sends **one envelope per member account**,
sealed and wrapped as in §4.2–4.3:

| Field | Value |
|---|---|
| `kind` | `group_event` (tag 7) |
| `conv_uid` | `group_uid` |
| `mailbox_tag` | that member's own mailbox tag (§2.5), so it travels like any 1:1 envelope |
| `random_id` | 0 |
| `expires_at_ms` | 0 (sticky) |
| `recipients` | every device of that member. The sender's own account is a member too: its copy goes to its own mailbox. Apps SHOULD wrap it to all their own devices. ImCloud wraps its `init` copy to the sending device only, and its other devices get the key through ImCloud's own-device sync. |

The body holds one field, `group_event`, plus the optional `sender_name` (and `text: ""`, which
ImCloud always writes):

```json
{"text":"","group_event":{"action":"init","group_uid_hex":"…","title":"Trip",
  "epoch":1,"group_key_hex":"…","member_root_pubs_hex":["…","…"]},"sender_name":"Dara"}
```

| Field | Type | Meaning |
|---|---|---|
| `action` | string | `init` (epoch 1, a new group) or `rotate_key` (a new key). `add_member` and `remove_member` are defined, but no app sends them: membership changes are a `rotate_key` with the new list (§4.8.5). A receiver treats all four the same way. |
| `group_uid_hex` | 64 hex | The group |
| `cloud_chat_id` | i64, optional | Only ImCloud server-backed groups. P2P apps leave it out. |
| `title` | string | The group's name, ≤ 128 characters. Empty means "unchanged". |
| `epoch` | u64 | 1 for `init`, then +1 for each new key |
| `group_key_hex` | 64 hex | The 32-byte epoch key, random |
| `member_root_pubs_hex` | [64 hex] | Every member's root key in this epoch, the sender included, **sorted** as hex text |
| `admins_hex` | [64 hex], optional | The group's admins from this epoch on, **sorted** as hex text (§4.8.7). A sender that doesn't know the field leaves it out, and that changes nothing: the admins stay as they were. Written after `member_root_pubs_hex`. |
| `owner_hex` | 64 hex, optional | The group's owner (§4.8.7). Left out: the owner held, or the earliest admin. |
| `order_hex` | [64 hex], optional | The members from the earliest to join to the latest (§4.8.7). Left out: the order held, new members last. |
| `prev_owner_hex`, `succeeded_ms` | 64 hex, i64, optional | Set while an owner replaced by the members may still claim the group back (§4.8.7.1). |
| `votes` | [object], optional | Only on the event that replaces an owner: the members' signed votes (§4.8.7.1). |
| `readable_by` | [64 hex], optional | ImCloud only: set on a copy sealed to a Mini LAN Agent. Members never see it. |

Field order above is the order ImCloud writes, which the vector uses. Receivers verify the exact
bytes (§4.4), so order doesn't matter to them.

**Receiving a `group_event`:**

1. Open it as a 1:1 envelope (§4.4).
2. Ignore it unless your own root key is in `member_root_pubs_hex`.
3. For a group without `cloud_chat_id`, ignore it unless the sender is an approved contact or your own
   account. If you hold the group, a root in the member list of the epoch you hold may also send,
   contact or not. ImCloud checks only the contact.
4. Apply §4.8.7. It says whether to refuse the whole event.
5. Keep the key **for that epoch**, and keep every older epoch's key, so older messages still open.
6. If `epoch` is above the newest one held, make it current: take its member list, its admins
   (§4.8.7) and its title unless the title is empty. A lower epoch never replaces a higher one: only
   its key is kept. For the epoch already held, §4.8.7.2 says which event's state stays; an app
   without §4.8.7 takes the later one.

`action` stays as it is. Apps send `rotate_key` for every change after `init`, and a receiver
treats all four actions the same way.

**Agent routes.** ImCloud also sends each member a second kind-7 envelope after the key, whose body
holds only `group_routes` (`{group_uid_hex, routes:[{root_hex, hints_hex}]}`): the members' Mini LAN
Agent hints. P2P-only apps ignore it. Because of the one-field rule (§4.5), it never shares an
envelope with `group_event`.

#### 4.8.3 Group messages

`message`, `edit`, `delete` and `reaction` envelopes for a group are sealed **once**, with the epoch
key, not wrapped per device:

| Field | Value |
|---|---|
| `conv_uid` | `group_uid` |
| `mailbox_tag` | the group mailbox tag (§4.8.1) |
| `group_epoch` | u64, the epoch whose key sealed it. Present only on group envelopes. |
| `recipients` | none (left out) |
| `expires_at_ms` | `hlc_ms + 30 days`, as for 1:1 |

```
1. sig_input, sender_sig and inner: exactly as §4.2 steps 1–2, with conv_uid = group_uid and
   mailbox_tag = the group mailbox tag. The epoch is NOT signed.
2. payload_nonce = random 12 bytes
   msg_key = HKDF-SHA256(salt = payload_nonce, ikm = epoch_key,
                         info = "imcloud-grp-msg-v1\0" ‖ group_uid ‖ u64(epoch)) → 32 bytes
3. aad = "imcloud-env-v1\0" ‖ kind_tag ‖ group_uid ‖ group_mbox ‖ hlc_ms ‖ random_id ‖ expires_at_ms
         ‖ "\0ge" ‖ u64(epoch)
   ciphertext = ChaCha20-Poly1305(msg_key, payload_nonce, inner, aad)
4. id: as §4.1, then ‖ "\0ge" ‖ u64(epoch) at the end
```

`"\0ge"` is three bytes: zero, `g`, `e`. `inner` is the same JSON as §4.2:
`{"sender_cert": hex, "sender_sig": hex, "body": …}`. It may also carry `sender_pq_sig` (§2.4),
which a receiver without post-quantum keys ignores. Vector: `groups.message` (with `msg_key` and
`aad_hex`).

**Body.** The same fields as a 1:1 message (§4.5): `text`, `reply_to_id`, `blob`,
`edit_target_id`, `delete_target_id`, `reaction_target_id`, `reaction_emoji`. ImCloud also sets
`p2p_only: true` and `sender_name` on every P2P group envelope. Notes (an `edit` with no target)
work the same way; `read_up_to_ms` isn't used in groups.

**Opening a group envelope:**

1. Check the structure (§4.4 step 1, with the id from step 4 above). `mailbox_tag` must equal the
   group mailbox tag of `conv_uid`.
2. Find the key for `group_epoch`. If you don't hold it yet, **keep the envelope** and try again when
   a `group_event` brings that epoch. ImCloud applies the `group_event`s of a batch before it opens
   the messages in it, and senders send the key first, but envelopes from different senders can
   still arrive in any order.
3. Derive `msg_key`, decrypt, parse `inner` keeping the exact `body` bytes, and verify `sender_cert`
   with no expected root (any root may have signed it).
4. Refuse it if the sender's root is not in the current member list, if the device is revoked, or if
   `hlc_ms` is past the certificate's expiry. Then verify `sender_sig` over the exact body bytes.

#### 4.8.4 Delivery without agents

- **Group messages** go over the direct transport (§6): the sender pushes each envelope to every
  device it knows of every member in the current list, and to its own other devices. Blobs travel
  with the push as for 1:1 (`need` / `blob` frames, §6.2): the receiver asks the device that pushed.
- They do **not** go to relay mailboxes (§9). A relay mailbox holds mail for one person's mailbox
  tag, and a group envelope carries the group's tag. A member who is offline gets the message when
  the sender, or any member's device that holds it, reaches them later. ImCloud keeps retrying from
  its outbound queue until the envelope expires (30 days).
- **`group_event` envelopes** carry a member's own mailbox tag, so they go like 1:1 envelopes:
  pushed directly **and** put in that member's relay mailbox (§9.4).
- A receiver stores group envelopes by id, so the same envelope arriving twice (directly and from
  another member) is applied once.

#### 4.8.5 Members and keys

- **Creating:** pick `group_uid` and a key, set epoch 1, list yourself and the members (approved
  contacts only, each with at least one known device), and send `init` to everyone, yourself
  included. The `init` carries `admins_hex = [creator]` (§4.8.7).
- **Changing members:** send `rotate_key` with a new random key, `epoch + 1` and the new list, to the
  members of the new list only. A removed member never gets the new key, so they can't read what
  follows. A new member gets only the new key, so they can't read what came before.
- **Leaving:** §4.8.9. ImCloud removes the group on the leaving device only and tells no one; the
  others keep sending to that member until someone rotates the key without them.
- **Who may rotate:** §4.8.7. In a group without admins, any member may change the members and
  the title, as ImCloud does. In a group with admins, only an admin may; any member may still rekey
  with the same members and title, and leave. When two members rotate at the same time, the higher
  epoch wins everywhere. Two rotations to the **same** epoch leave members with different keys for
  it (ImCloud opens that epoch with the first key it got, and sends with the last); the next
  rotation ends that. So pick `epoch` = the highest epoch you hold + 1, and don't rotate again until
  your own rotation has gone out.
  Apps that follow §4.8.7 settle the same epoch the same way everywhere instead (§4.8.7.2).
- **Size:** ImCloud puts no limit. Veasna Lite allows 50 members. Every message is pushed to each
  member's devices, so large groups cost the sender bandwidth.

#### 4.8.6 Members who aren't contacts (Lite)

A member can only push to devices it knows, and members of a group are often not each other's
contacts. So right after each `init` or `rotate_key` envelope, a Lite app sends each recipient a
second kind-7 envelope (same addressing) whose body holds only `group_devices`:

```json
{"group_devices":{"group_uid_hex":"…","members":[
  {"root_hex":"…","certs_hex":["200-byte certificate hex"],"relays":[["device_sign hex",["https://…"]]]}]}}
```

`certs_hex` are the device certificates the sender knows for that member (at most 16), and
`relays` the relays to dial a device through (home relay first, at most 2, never IP addresses).
A receiver acts on it only when it holds the group and the sender is in its current member list.
It keeps a certificate only when it verifies (§2.2) and names that member's root, and only for
members in that list. Apps that don't know the field ignore it, as ImCloud does `group_routes`.
Members who are still unreachable get the message when the sender reaches them later.

An app that implements §4.8.7 MUST also send `group_devices` after every `init` and `rotate_key`, as
this section says, and apply it as written. It never shares an envelope with `group_event`.

#### 4.8.7 Admins and the owner

A root is an **admin** of an epoch when it is in both `admins_hex` and `member_root_pubs_hex` of
that epoch. A root that isn't a member is never an admin. The group is **managed** when the newest
epoch you hold has at least one admin. Otherwise it is **unmanaged**, and every member may still
change the members and the title, as before this section.

One admin of a managed group is its **owner**, the ultimate admin. Only the owner takes the admin
right from another admin or takes an admin out of the group; admins never remove each other.

**Seniority.** `order_hex` lists the members from the earliest to join to the latest. The
**earliest admin** is the admin that comes first in it, and the **earliest member** the member that
comes first. A device keeps the order of the newest epoch; members missing from it (an event from an
app without this field) come after those in it, sorted as hex text. A new member goes last.

**Who the owner is.** The owner is the root in `owner_hex` when it is an admin of the epoch.
Otherwise (an event without the field, or an owner who is no longer an admin) the owner is the
earliest admin. So a managed group always has exactly one owner, and every device names the same.

So a member who leaves is never still an admin or the owner, and an app that leaves `admins_hex`
out changes nothing: the admins stay as they were.

**What a device keeps.** Besides the newest epoch's members, order, admins, owner and title, a
device that follows this section keeps, for the group:

- `by`: the sender root of the event whose state it holds for the newest epoch (§4.8.7.2);
- `before`: the members, order, admins, owner, succession and title as they were just before that
  event (unknown for a group first held at that epoch);
- `succession`: after an owner was replaced by the members (§4.8.7.1), the replaced owner
  (`prev_owner_hex`) and when (`succeeded_ms`, the `hlc_ms` of that event). Events carry both while
  they are set, so a device that joins later knows them too. They are cleared 6 months after
  `succeeded_ms`, when the replaced owner claims the group back, or when the replaced owner is no
  longer a member.

##### The rules

Compare an event with the newest epoch you hold (for an event for that same epoch, see §4.8.7.2).
"Unchanged" means the same as that epoch; an empty `title` means unchanged; `admins_hex` or
`owner_hex` left out means the ones held. The **successor** is the earliest admin other than the
owner, or, with no other admin, the earliest member other than the owner.

| The group is | The sender is | The event | You |
|---|---|---|---|
| (not held yet) | | any | **accept all**; its admins, owner and order are the event's |
| unmanaged | a member | same members, same title, `admins_hex` is exactly `[sender]` | **accept all**. This is a *claim*: the group is now managed, and the sender is its owner |
| unmanaged | a member | anything else | accept it as before this section; leave `admins_hex` out |
| managed | any member but the owner | members are yours minus the sender, same title, the admins held minus the sender, same owner | **accept all**: the sender *leaves*. If the sender was the last admin, the event must make the earliest remaining member admin and owner (*the group passes on*); otherwise refuse |
| managed | the owner | members are yours minus the sender, same title, the owner is the successor and an admin, the other admins stay | **accept all**: the owner leaves and the successor takes over |
| managed | the owner | the owner stays an admin (and, while `succession` is set, so does `prev_owner_hex`, who also stays a member), or hands ownership to another admin of the event (not while a `succession` is set: an owner made by the members waits 6 months) | **accept all** |
| managed | an admin, not the owner | every admin held stays an admin and a member, except the sender may step down; same owner | **accept all**: rename, add and remove members who are no admin, make admins, step down |
| managed | a member | `owner_hex` is the successor, who is an admin of the event; the old owner stays an admin and a member; nothing else changes; and `votes` holds valid signatures (§4.8.7.1) | **accept all**: the owner was replaced. `succession` is set |
| managed | `prev_owner_hex`, still a member | `owner_hex` is the sender, who is an admin of the event; the owner held stays an admin and a member; nothing else changes; the event's `hlc_ms` is less than 6 months after `succeeded_ms` | **accept all**: the replaced owner *claims the group back*. `succession` is cleared |
| managed | any member | same members, same title, same admins, same owner | accept the key and the epoch. Nothing else changes |
| managed | | anything else | **refuse the whole event**: no key is kept, nothing changes |

The rows are read in this order; the first that fits decides. `order_hex` follows the members: it
must hold the members held in the same order, without those who left, with new members at the end;
an event whose order breaks this is refused (an event without the field keeps the order held).

- **An admin** renames the group, adds and removes members who are not admins, makes admins, and
  steps down. **The owner** also removes admins (they stay members) and takes admins out of the
  group, and may hand ownership to another admin.
- **The last admin leaving** makes the earliest remaining member admin and owner in the same event,
  and so on, until nobody is left; the group then ends. The owner leaving makes the successor owner.
- **The owner can't step down** without handing ownership over (or leaving).
- An event below the newest epoch you hold changes nothing; only its key is kept.

##### 4.8.7.1 An owner who is gone: succession by the members

An owner who loses a device gets the group back from their other devices or their 24 words. An owner
who is gone for good would leave the group without anyone who can remove an admin. So the members
may replace them, but only together:

- **Who.** Only the successor (§4.8.7, the rules) may become owner this way. Every member's app
  knows who that is, so nobody chooses, and nobody can put themself forward.
- **When.** An app counts the owner as *gone* when the device has had no envelope (of any kind, in
  any conversation) signed by the owner's root for **30 days**. Receivers can't check the wait, so
  they check agreement instead.
- **The ask.** The successor's app, once it counts the owner as gone, sends by itself a
  `group_succession_ask` note to the group, sealed once with the epoch key:
  `{"v":1,"group_uid_hex":"…","owner_hex":"<the owner>","successor_hex":"<the sender>","at_ms":…}`,
  at most once per group per 24 hours, until it becomes owner or the owner is heard from again.
- **A vote.** A member's app answers an ask **by itself**, with no question to the person, only when
  the ask names the owner it holds and the successor it computes, and it too counts the owner as
  gone. It sends at most one vote per ask. The vote is a `group_succession_vote` note to the group,
  sealed with the epoch key:
  `{"v":1,"group_uid_hex":"…","owner_hex":"…","successor_hex":"…","at_ms":…,
  "root_hex":"<the voter>","cert_hex":"<the voting device's certificate>","sig_hex":"…"}`.
  `sig_hex` is the device key's Ed25519 signature over
  `"veasna-group-succession-v1\0" ‖ group_uid ‖ owner_root ‖ successor_root ‖ u64(at_ms)`
  (32-byte roots, `at_ms` big-endian), where `at_ms` is the ask's.
- **Enough votes.** Votes from at least `ceil(2/3 × n)` distinct member roots, where `n` is the
  number of members other than the owner, the successor's own vote included. Then the successor
  sends one `rotate_key` with `owner_hex = [successor]`, the successor in `admins_hex`, everything
  else unchanged, and `votes`: the votes (each as above, without `v` and `group_uid_hex`).
- **Checking** (every receiver): each vote's certificate verifies and names its `root_hex`, the
  signature verifies with its device key, the roots are members of the event other than the old
  owner, they are distinct, the owner and successor named are the owner held and the event's new
  owner, all votes carry one `at_ms`, and that `at_ms` is at most 14 days before the event's
  `hlc_ms`. Anything short of that refuses the whole event. A modified app can't make a vote it was
  not given, so it can't take a group over on its own.
- **After.** The old owner stays an admin and a member, and the new owner can't remove them as admin
  or take them out while `succession` is set. When they come back within **6 months** of the vote,
  their app offers *Claim the group back*: one rekey with `owner_hex = [them]`, nothing else changed
  (the rules' claim-back row); the owner made by the members stays an admin. For those 6 months the
  owner made by the members can't hand ownership to anyone else, so ownership can't be passed on
  before the old owner had the chance to come back. After 6 months `succession` is cleared, and the
  old owner is an admin like the others.
- The app shows a line for each step: *"{owner} hasn't been seen for 30 days. The members agreed to
  make {successor} the owner."* and *"{owner} claimed the group back."*

##### 4.8.7.2 Two events for one epoch

Two members rotate from the same epoch at the same time, so both events carry the next one: two
claims, a rename and a step-down, an owner's removal and an admin's leaving. Devices get them in
different orders, and each sender holds its own key for that epoch. So every device picks the same
**winner** for the epoch, from what the events are, not from when they came:

1. An event that **changes** something (members, order, admins, owner or title) beats one that only
   rekeys.
2. Between two that are alike, the **lower sender root hex** wins.

An event for the epoch you hold, from another sender than `by`, is judged against `before` with the
rules above (not against the state it would replace). Then:

- **Refused** against `before`: drop it quietly (no line, no healing: its sender heals, below).
- **It wins** over the event held: apply it. Its state replaces the one held for this epoch, and `by`
  becomes its sender. **Keep the key you hold** for the epoch.
- **It loses**: keep nothing. A rekey that changes nothing keeps its key only if you hold none.

When `before` is unknown, keep only the key, as an event below the newest epoch.

**Healing after a lost epoch.** The loser's devices hold their own key for that epoch, the others
hold the winner's. When a device sees an event win over the one it holds from **its own account**,
it sends **one** plain rekey for the next epoch (the members, order, admins, owner and title it now
holds) after `1 minute × place`, its place among its account's devices sorted by device key,
unless a later epoch arrived meanwhile. If its own lost event changed something, the app shows a
line in the group: *"Your change crossed with {winner}'s and wasn't kept. Try again."* It does not
send its change again by itself.

Two losers' healing rekeys meet again only as two plain rekeys for one epoch, and the lower root
wins that one, so each round leaves one loser fewer, and it ends.

##### Refusing, and healing after a refusal

When you refuse an event for an epoch **above** the one you hold, write it to the debug log and
show a line in the group: *"{sender} is on an older app and can't change this group. Ask them to
update."*

The sender's app accepted its own event, so it holds a key for that epoch that nobody else has. One
plain rekey for the next epoch (same members, same title, same `admins_hex` as you hold; its epoch
above the refused one) puts everyone back on one key.

- Each **admin** device that refused the event sends that rekey after
  `2 minutes × rank + 1 minute × place`. `rank` is its admin's place in the sorted admin list (the
  lowest admin waits 0), and `place` is its own place among that admin's devices it knows of, sorted
  by device key.
- It doesn't send if a `group_event` for an epoch above the refused one has arrived by then.
- A device sends at most one healing rekey per refused epoch, and **at most 3 per group in 24
  hours**, whatever the reason. The cap stops an older app and an updated one from undoing each
  other's rekeys for good (an app of the 2026-12-20 version of this section refuses a demote).

So the lowest admin that is online heals at once, the others stand down when it arrives, and an
admin who is away doesn't block the rest. Vectors: `groups_admins.judge` (the same-epoch cases too),
`groups_admins.heal_delay_ms`.

#### 4.8.8 Adding a member: the invite

An admin adds an approved contact of theirs for whom they hold a device certificate. The invited
person agrees first, and the key comes only with their joining.

```json
"group_invite": { "v": 1, "invite_id": "<32 random bytes, 64 hex>",
                  "group_uid_hex": "…", "title": "Trip", "epoch": 7,
                  "members_hex": ["…"], "admins_hex": ["…"] }
```

- **The invite** is a 1:1 note to the invited account's devices, with `expires_at_ms` = `hlc_ms` +
  7 days. It holds **no key**. `epoch`, `members_hex` and `admins_hex` describe the group when it
  was sent; the receiver only shows them.
- **The receiver** takes it only from an approved contact. It shows the title, who invites and who
  is in, with Accept and Decline. Nothing is applied to any group. A newer invite for the same group
  replaces the older one; one invite waits per group.
- **The answer:** `{"group_invite_reply": {"v": 1, "invite_id": "…", "group_uid_hex": "…",
  "accept": true}}`. It is a 1:1 note to the inviter's devices, also wrapped to the sender's own
  devices (as every 1:1 envelope), so their other devices drop the invite too. Either answer closes
  the invite.
- **The inviter** counts an answer only when both of these hold: the device sent an invite with
  that `invite_id` that has not expired and was not answered, and the sender certificate's root is
  the invited root. With `accept: true` it checks that it is still an admin at its newest epoch and
  that the group has room (§4.8.5), then sends **one** `rotate_key` (§4.8.5) with the new member.
  With `false` the invite is closed. No key is ever sent before an accepted answer. The inviter's
  other devices see the invite in their own copy of the note and close it when the answer comes.
- **Asking again.** An invite with no answer goes again with the same `invite_id`, after 1, 2, 4, 8
  and 16 hours and then daily, as a contact request does (§3.3), until it expires. An expired or
  declined invite leaves nothing behind.
- Creating a group is unchanged: the `init` goes to approved contacts without an invite.

Vectors: `groups_admins.group_invite`, `groups_admins.group_invite_reply`.

#### 4.8.9 Leaving and being removed

- **Leaving.** A member sends `rotate_key` with the members minus themselves (§4.8.7 accepts it
  from any member), then removes the group on its devices. To tell its own other devices, it also
  sends the field below to its own mailbox with `left: true`.
- **Removing.** An admin sends `rotate_key` without the member, then the field below to that
  member's devices. An admin who can address none of that member's devices leaves it out; the
  member then finds that nothing gets through.

```json
"group_removed": { "v": 1, "group_uid_hex": "…", "epoch": 8, "left": false }
```

- It travels like `group_devices` (§4.8.6): alone in a kind-7 envelope with `conv_uid` =
  `group_uid`, to the member's own mailbox, with `expires_at_ms` = `hlc_ms` + 30 days, because the
  member may not be a contact of the admin. `epoch` is the epoch of the event that took the
  receiver out.
- **The receiver** takes it only from an admin of the epoch it holds (a contact or not), or from its
  own root, and only for an epoch above the one it holds. The group then shows *You were removed*
  (or *You left*) and can't be written to; the last members and title stay. If a `group_event`
  later brings its root a key, the group is live again.

Vector: `groups_admins.group_removed`.

#### 4.8.10 What a device supports: `device_caps`

```json
"device_caps": { "v": 1, "caps": ["group_admin", "group_admin_v2"] }
```

- A note with this field alone. `caps` lists what the app of **the device that signed the
  envelope** supports. A receiver ignores names it doesn't know. `caps: []` takes everything back.
  `group_admin` means the app follows §4.8.7–§4.8.9. `group_admin_v2` means it also follows the
  owner, succession and same-epoch rules of §4.8.7 (owner version, 2026-12-21). An app of the
  2026-12-20 version would refuse an owner's removal of an admin.
- **Keeping it.** A receiver keeps `caps` for that root and device only when the sender is its own
  root, an approved contact, or, for a note sealed with a group's epoch key, a root in that group's
  current member list. A newer note from the same device (by `hlc_ms`) replaces the older.
- **Sending.**
  1. To your own mailbox, at start and every 6 h.
  2. To each approved contact: once when you become contacts, when you learn a new device of
     theirs, and when your caps change.
  3. To a group, as a note sealed once with the epoch key and with no `edit_target_id` (§4.8.3). A
     device sends **at most one such note per group per epoch, and at most one per group per 24
     hours**: when it first holds the group, and then once in each later epoch.
- **"Supports group admin."** A member supports it when **every** unrevoked device certificate you
  hold for their root has `group_admin`, and you hold at least one. Your own devices count. A
  device with no entry does not support it.
- Caps decide only what the app shows: admin tools, Claim admin and the invite picker. Apps hide
  them while any member doesn't support `group_admin`, because an older app's change would be
  refused. **Caps never decide whether an event is accepted.** §4.8.7 doesn't read them.
- **Remove admin, Step down, Make owner and Claim back** (§4.8.7, §4.8.7.1), and the succession
  ask and votes, happen only while every
  member supports `group_admin_v2` (as above, with that name). Two exceptions, for both names: a
  member who is an admin of the newest epoch counts as supporting `group_admin` (only an app with
  §4.8.7 ever names admins), and a member from whom the device has had no envelope at all in the
  last 30 days is left out of the check, so an owner who is gone doesn't hold up their succession.

Vector: `groups_admins.device_caps`.

**Why none of this loops.** Applying an event never sends one, except one healing rekey per refused
epoch per device and one per lost epoch (§4.8.7.2), at most 3 healing rekeys per group in 24 hours
in all. A healing rekey changes nothing, so it can only lose to a change or to a lower root's
healing rekey, and each such round has one sender fewer. An invite's answer closes it, and a closed invite
is never answered again. `device_caps` has a hard budget: one note per device per group per epoch
and per 24 hours, one per contact per change, and the own note every 6 hours. A note is never sent
because a note arrived, with one exception: a member's app answers a succession ask with at most
one vote per ask, and the successor's app sends at most one ask per group per 24 hours, only while
the owner is gone, so votes are bounded by members × asks. A vote never makes anyone send.

## 5. Attachments

```
file_key = random 32 bytes
blob = "ICBL" ‖ total_len(u64) ‖ chunk_0 ‖ chunk_1 ‖ …
chunk_i = ChaCha20-Poly1305(file_key, nonce = 0⁴ ‖ u64(i), plain[i·65536 .. (i+1)·65536],
          aad = "imcloud-blob-v1\0" ‖ total_len(u64) ‖ u64(i) ‖ final(1))
```

- **Empty file:** one empty chunk with `final = 1`.
- **Limit:** a blob is at most 64 MiB. A file has no size limit of its own: a big file goes in
  parts (§5.3).
- **Addressing:** a blob is addressed by `sha256 = H(blob)`.
- **Body:** a message points at a blob with
  `blob: {sha256_hex, size, mime_type, file_name, file_key_hex}`, and for a photo, video or audio
  clip optionally its preview: `width`, `height`, `duration_ms`, `thumb_b64` (§5.4).
- **Larger files:** a file over 32 MiB goes as several blobs, listed in `parts` (§5.3). A profile
  picture always fits one blob and never has `parts`.
- **Determinism:** blobs are built the same way every time. Any device that holds the file and its
  key rebuilds the identical blob, which own-device sync relies on (§7.2).

Vectors: `blob`, `blob.empty_file_hex`.

### 5.1 Voice messages

A voice message is a `message` whose `blob` is the recording (`mime_type` `audio/…`; apps record
AAC in MP4, `audio/mp4`, where they can, else Opus in WebM or Ogg) with one more field:

```
voice_note = { "duration_ms": 4250, "waveform_hex": "…" }
```

- **Length:** 1 s to 1 h. Senders don't send shorter recordings.
- **Waveform:** 100 loudness samples of 0..31, the loudest at 31, packed 5 bits each, least
  significant bit first: sample *i* starts at bit 5·*i*. That is 63 bytes, 126 hex characters.
  Packing has no length, so senders always pack 100 samples.
- **Receivers** show a voice message with a player only when the file is audio, the length is in
  range and the waveform is 63 bytes; anything else shows as an ordinary audio file. An app that
  doesn't know `voice_note` shows the same file.
- **Played:** the first time someone plays a contact's voice message, their app sends
  `voice_played: [envelope id]` alone in a note, to the contact and its own devices. The contact's
  apps then show that their message was played; the player's other devices stop showing it as new.

Vector: `waveform`.

### 5.2 Albums

Two or more photos or videos one person sent one after another show as one grid. There is no album
id on the wire: every app works the albums out from the messages it has, the same way as Nokor IM,
so albums work on every route and older apps simply show the items one by one.

- An album starts at a message with an `image/*` or `video/*` file (not deleted, not a voice
  message). The next message joins it when it is also one, from the same sender, sent within 60 s of
  the one before, with no text (caption) and no `reply_to_id` of its own: a caption or a reply starts
  a new album. At most 10 items; the 11th starts the next album. A single photo is no album.
- Sending needs nothing new: several pictures sent one after another, the caption on the first, make
  an album.

### 5.3 Large files: parts

A file of up to **32 MiB** (33 554 432 bytes) is one blob under `file_key`, as above, with no
`parts`. A bigger file is cut into parts of 32 MiB of plaintext (the last one shorter), and each
part is a blob of its own under its own key:

```
part_key(i) = HKDF-SHA256(ikm = file_key, salt = none, info = "imcloud-blob-part-v1" ‖ u32(i)) → 32 bytes
part i      = blob (§5) of plain[i·32 MiB .. (i+1)·32 MiB] under part_key(i), i = 0, 1, 2 …
```

- **Body:** `blob.sha256_hex` names part 0 and `blob.parts` the others, in order; `blob.size` is
  the size of the whole file and `file_key_hex` the file key (never a part key). At most **4096**
  parts (128 GiB).
- **Why a key per part:** each blob numbers its chunks from 0, so parts under one key would repeat
  nonces.
- **Opening:** a receiver opens the file only when it has every part, each part opens under its
  own key, and the plaintext adds up to exactly `size`. A missing, swapped or extra part refuses
  the file.
- **Resuming:** a part is the unit that travels and is kept. A receiver keeps each part that
  arrives (checked against its hash) at once, and asks only for parts it doesn't have yet (§6.2
  `need`), so a broken connection or a restart goes on from the parts already here. A part cut
  off half way is asked for again in full.
- **Memory:** a sender can seal and a receiver open a file one part at a time, so neither has to
  hold more than 32 MiB of it; Lite does (`veasna_core::files`). Forwarding a file reuses its
  blobs and key.
- **Same format as Nokor IM** (its protocol 79), so big files go both ways. Lite builds before this
  showed such a file as unavailable; small files are unchanged, so nothing changes for them.

Vector: `blob_part_key`.

### 5.4 Media: one profile, and a preview

Pictures, videos and sound sent **as media** are encoded again before sending, the same way by
every app (Veasna Messenger and Nokor IM), so they are small and every app can play them with the
hardware decoders that every platform has. A file sent **as a file** keeps its original bytes and
name, and the receiving app opens it with the system's default app for its type.

| Media | Sent as |
|---|---|
| Photo | JPEG, quality 85, the long side at most 2048 px (a smaller picture is never made bigger). PNG only when something in it is transparent. Turned upright first, then sent with no metadata (no EXIF, no location); an embedded colour profile MAY stay. An animated picture goes as it is. |
| Video | MP4 with the `moov` box first ("faststart"), H.264 (High or Main profile), the short side at most 720 px, at most 30 frames a second, about 2 Mbit/s, a keyframe at least every 2 s. Sound AAC-LC, 96 kbit/s, when the video has any. |
| Voice message, audio clip | AAC-LC in MP4 (`audio/mp4`, `.m4a`), mono, about 32 kbit/s, where the platform can record it (§5.1). Opus is for live sound only. |

An app that can't encode a video to the profile sends it as a file, and says so. Receivers play
whatever arrives if they can; the profile is what senders aim for, not a check.

**Preview.** So that a chat can show a photo or video at its real size, with a blurred picture,
before the file has arrived, `blob` MAY carry these fields next to the others:

| Field | Type | Meaning |
|---|---|---|
| `width`, `height` | u32 | The size the picture or video is shown at, in pixels, after turning it upright. 1 to 16 384 each. |
| `duration_ms` | u64 | A video's or audio clip's length. 1 to 86 400 000 (a day). |
| `thumb_b64` | string | A tiny JPEG of the picture or of the video's first frame, standard base64 with padding. Its long side at most 96 px, at most 4 096 bytes before base64. |

- **Optional:** a sender leaves out what it doesn't know. A photo sends `width`, `height` and
  `thumb_b64`; a video all four; an audio clip `duration_ms` (a voice message keeps its own
  `voice_note`, §5.1).
- **Receivers** ignore a value out of range, and a `thumb_b64` that is too big or isn't a JPEG
  (`FF D8 FF` first), each on its own: the rest of the message and of `blob` still count. Apps
  show a preview only for `image/*` and `video/*` files.
- **Compatibility:** these are fields inside `blob`, which apps read with unknown fields ignored,
  so older apps (Lite builds before this, and Nokor IM's) show the same file without a preview.
  Forwarding a file and own-device history (§7.2) keep the `blob` object, so the preview goes
  with it.

Vector: `media_preview`.

### 5.5 Playing while it downloads

A video or audio clip can play, and seek, while its file is still arriving. Nothing new travels
for this; it follows from how blobs are built (§5) and asked for (§6.2):

- **Chunks open one by one.** Each 64 KiB chunk of a blob is sealed on its own, with its index and
  the blob's length in the AAD. A receiver MAY open each chunk as soon as its bytes are here, and
  hand the plaintext to its player, before the whole blob has arrived and its hash was checked: a
  chunk that opens came from someone holding the file key. It keeps the blob only once the hash
  matches; if the hash doesn't match, it throws the blob away (and the player stops).
- **Where a byte is:** plaintext byte *p* of the file is in part ⌊*p* / 32 MiB⌋ (one part for a
  file up to 32 MiB), and inside that part's blob in chunk ⌊*q* / 65 536⌋ with *q* = *p* mod
  32 MiB, whose sealed bytes start at 12 + *k*·65 552 for chunk *k*.
- **Order.** A receiver asks for a file's parts in order, part 0 first (`need`, §6.2), and a sender
  sends them in the order asked, so a video can start as soon as its first chunks are here. When
  someone seeks into a part that isn't here yet, the receiver MAY put that part first in its next
  `need`; it can't change the order of a push already under way.
- **Faststart matters:** an MP4 with its `moov` box at the end can't start before the end has
  arrived, which is why the profile asks for faststart (§5.4).

### 5.6 Stickers

A sticker is a picture from a **pack**, shown large and without a bubble. The message carries a
small **reference** to the sticker, never its bytes: the receiver takes the file from where the
pack lives and checks it against the hash in the reference, so no place that serves sticker files
has to be trusted. Lite and Nokor IM use the same reference in every kind of chat.

**The message.** A sticker is a `message` envelope whose body has `text` set to the sticker's main
emoji and a `sticker` object. It has no `blob` and no caption; `reply_to_id` works as usual.

```
sticker = { "src": "builtin", "pack": "fluent3d", "id": "fire",
            "sha256": "…64 hex…", "size": 18452, "w": 512, "h": 512,
            "emoji": "🔥", "kind": "webp" }
```

| Field | Type | Meaning |
|---|---|---|
| `src` | string | Where the pack lives (below). At most 300 bytes. |
| `pack` | string | The pack's id at that place: 1–64 characters of `a-z`, `0-9`, `_`, `-`, starting with a letter or digit. |
| `id` | string | The sticker's id in the pack, the same characters, 1–64. |
| `sha256` | string | SHA-256 of the sticker file's exact bytes, 64 lowercase hex characters. |
| `size` | u32 | The file's length in bytes, 1 to 262 144 (256 KiB). |
| `w`, `h` | u32 | The picture's size in pixels: one side 512, the other 1 to 512. |
| `emoji` | string | The sticker's main emoji, at most 32 bytes. Also the message's `text`. |
| `kind` | string | `webp`: a static WebP. Other kinds are reserved (animated stickers come later). |
| `relays` | [string] | Only with a `p2p:` source: at most 2 relay URLs that hold the pack (§5.6.3). |

**Where a pack lives (`src`):**

- `builtin`: one of the released packs every app bundles, from the shared sticker repository
  (`veasna-im/stickers`, `index.json`, packs with `"release": true`). No download is ever needed.
- `server:<host>`: a pack on a Nokor IM Main Server, `<host>` being a DNS name, optionally with
  `:<port>`. Anyone may read it over HTTPS without an account:
  `GET https://<host>/stickers/f/<sha256>` returns the file and
  `GET https://<host>/stickers/p/<pack>` the pack (§5.6.2).
- `p2p:<root>`: a pack its creator published without any server, `<root>` being the creator's
  root public key in hex (§5.6.3).

**Receiving.**

1. Check every field above. A sticker that breaks any rule, or has a `kind` or `src` form the app
   doesn't know, is shown as an ordinary text message with its `text`.
2. Find the file, in this order: the app's bundle (`builtin`), the app's own sticker cache, the
   person's LAN agent if their app has one, the pack's place (`server:` or the relays of a `p2p:`
   pack), and for a `p2p:` pack the sender's own devices (`need`, §6.2, by `sha256`).
3. Keep and show a file only when its length is `size` and its SHA-256 is `sha256`. Read the
   WebP header and check the size before decoding it. Anything else is thrown away and the next
   place is tried.
4. Show it without a bubble in a fixed square box (160 points), the same size before and after the
   file is here, so the chat doesn't move. Until then, and if no place has it, show `emoji` large
   in that box. A sticker is never part of an album (§5.2).
5. Tapping it opens its pack: its title and stickers, and **Add pack**.

**Sending.** An app sends only stickers whose file it holds and has checked against the pack.
Forwarding a sticker sends the same reference. Notifications and the chat list show
"Sticker" and the emoji.

**Compatibility.** `sticker` rides on a `message` with `text` (like `voice_note` rides with its
`blob`), so an app that doesn't know stickers shows the emoji as a text message.

Vector: `sticker`.

#### 5.6.1 Built-in packs

`index.json` (format 2) lists each pack (`id`, `version`, `title` by language, `release`,
`licence`, `credit`, `icon`) and each sticker (`id`, `emoji`, `keywords` by language, `file`,
`size`, `sha256`, `w`, `h`, `added_in`). A published sticker never changes: its file, size and
hash are fixed for good, so a reference sent today shows the same picture in every later app.
Apps bundle the released packs and show each pack's `credit` and licence text in their licences
screen.

#### 5.6.2 Main Server packs

What a Nokor IM Main Server serves to anyone, without an account:

| Request | Answer |
|---|---|
| `GET /stickers/f/<sha256>` | The file (`image/webp`), cached for good (`Cache-Control: public, max-age=31536000, immutable`). 404 when no pack on the server has it. |
| `GET /stickers/p/<pack>` | The pack as JSON: `{id, title, creator, verified, version, hash, icon, stickers: [{id, sha256, size, w, h, emoji, keywords}]}`. An `ETag` of `hash`; `If-None-Match` with it answers 304. 404 for a removed pack. |
| `GET /stickers/search?q=&lang=&limit=` | Packs whose title or sticker keywords match (`{packs: [...]}`, at most 50, Verified first). Packs their creator hid from search are left out. |
| `GET /stickers/featured` | Verified packs (`{packs: [...]}`). |

Making and changing packs needs an account on that server; that is Nokor IM's own API.

#### 5.6.3 P2P packs

Anyone can make a pack without a server: the app makes each picture into a sticker file, one of
the person's devices signs the pack, and relays that offer `stickers` (veasna-relay PROTOCOL.md
`stickers`) keep it for everyone to read. Its stickers carry `src = "p2p:<root>"` and, in
`relays`, the relays that keep it (at most 2).

**Making a sticker.** Any PNG, JPEG, GIF (first frame) or WebP picture becomes a static WebP whose
long side is 512 pixels (the other side keeps the picture's shape), transparency kept, at most
256 KiB: the app lowers the quality until it fits.

**The pack document** is a JSON object, at most 64 KiB, kept and passed on as the exact bytes that
were signed:

```
{ "v": 1, "root": "…64 hex…", "pack": "cats", "version": 3, "title": "My cats",
  "icon": "hello", "made_ms": 1766200000000,
  "stickers": [ { "id": "hello", "sha256": "…", "size": 30112, "w": 512, "h": 480,
                  "emoji": "👋", "keywords": ["hi", "wave"] } ] }
```

- `pack` and each sticker `id` follow §5.6's id rules; ids are unique in the pack.
- `title` has 1–64 characters, `version` starts at 1 and goes up with every change, `made_ms` is
  when it was made. `icon` is empty or one of the sticker ids.
- 1–100 stickers, each with the §5.6 rules for `sha256`, `size`, `w`, `h` and `emoji`, and at most
  8 `keywords` of 1–32 bytes.

**Signature.** A device of the creator signs `"veasna-stpack-v1\0" ‖ SHA-256(document bytes)` with
its signing key (Ed25519). The pack travels with that device's certificate (§2.2, 200 bytes, hex)
and the signature (64 bytes, hex). An app shows a P2P pack only when the certificate is a valid
certificate of the document's `root`, the signature checks, and the document follows the rules.

**Publishing.** The app hands the pack to up to two of the person's own mailbox relays that offer
`stickers` (in a session that registered the person's mailbox): `stk_put` with the document, then
`stk_file` with each file the relay is missing. Changing a pack is publishing a higher `version`.
Packs stay on a relay 30 days after their last use (publishing again, or anyone reading the pack
or one of its files), so a pack in use stays, and the creator's app hands its packs in again now
and then. A relay keeps at most 5 packs a person.

**First-seen claims.** The first time a relay sees a sticker file in any pack, it records who
published it and when, and signs that: `relay (32) ‖ file sha256 (32) ‖ root (32) ‖ first_ms
(8 BE) ‖ sig (64)`, `sig = Ed25519(relay endpoint key, "veasna-stclaim-v1\0" ‖ the first 104
bytes)`. The relay returns the claims with the pack. An app shows a pack whose file's claim names
someone else ("first published by someone else"), so a copied picture is visible, and offers to
report it.

**Reading.** `GET https://<relay>/stickers/p/<root>/<pack>` returns `{doc, cert, sig, claims}` and
`GET https://<relay>/stickers/f/<sha256>` the file. The receiver checks every file against the
reference as for any sticker (§5.6), and a pack against its signature as above.

Vector: none (the signatures are plain Ed25519 over the bytes above; the engine's tests carry a
claim and a document signature made by the relay's crate).

## 6. Direct transport

### 6.1 Endpoint

Every device runs one **iroh** QUIC endpoint (iroh 1.x). Its endpoint secret key **is the device
signing key**. The ALPN is `imcloud/p2p/1`. QUIC's TLS handshake proves the key. The certificate
in `hello` ties that key to the account.

### 6.2 Frames

Each exchange uses one bidirectional stream, opened by the dialer.

```
frame = type(1) ‖ len(u32) ‖ payload
type 1  JSON object, ≤ 16 MiB, tagged by "t" (snake_case)
type 2  blob: sha256 as 64 lowercase hex ASCII characters ‖ bytes, ≤ 100 MiB + 64
```

A reader refuses a frame whose `len` is over the limit for its type **before** reading the
payload. The hash in a blob frame is the **hex text**, not 32 raw bytes; a reader lowercases it,
and keeps the blob only when it asked for that hash and `H(bytes)` matches.

**Delivering envelopes:**

```
dialer                                   receiver
hello {v:1, cert_hex, relay_list?, app?, hint?}  →
push {envelopes: [≤500]}                 →
(blobs_done, when the push carries no files)  →
                     ← hello_ok {cert_hex, relay_list?, app?, hint?}  |  refused {reason}
                     ← need {blobs: [sha256 hex]}
blob × n, blobs_done                     →     (only if the dialer did not send blobs_done above)
                     ← ack {accepted}
```

- **Pipelining:** the dialer sends `hello`, `push` and, for a push without files, `blobs_done`
  at once, without waiting for `hello_ok`. The QUIC handshake already proved the receiver's key,
  and the envelopes are sealed to its account, so nothing leaks if it then refuses. This makes a
  text message one round trip.
- **Receiver:** reads `hello`, answers `hello_ok` or `refused`, reads `push`, always answers
  `need` (possibly empty), reads blob frames until `blobs_done`, then answers `ack`.
- **`need`:** a receiver asks for at most 4096 blobs (the parts of big files, §5.3); a sender
  sends at most what was asked, in the order asked. Lite builds before §5.3 asked for at most 64.
- **Slow links:** a blob frame of a 32 MiB part takes about 18 minutes at 30 KB/s. A reader gives up
  on a frame only when **no bytes** arrive for 60 s, never after a fixed total time; the dialer
  does the same while writing. A part that was cut off is sent again in full the next time.
- **The `ack` comes last:** the receiver sends it only after `blobs_done`, so a dialer that gets
  `ack` knows every blob asked for arrived. A dialer that loses the stream before `ack` tries the
  same push again later.

**Fields.** Unknown fields MUST be ignored. Optional fields are left out when empty.

| Frame (`t`) | Fields |
|---|---|
| `hello` | `v`: 1 · `cert_hex`: the sender's device certificate (§2.2) · `relay_list`?: the sender's signed relay list (§10) **as a JSON string** · `app`?: the app's version, a string · `hint`? |
| `hello_ok` | as `hello`, without `v` |
| `refused` | `reason`: a string for logs |
| `push` | `envelopes`: [envelope (§4.1)] |
| `need` | `blobs`: [sha256 hex] |
| `blobs_done` | none: `{"t":"blobs_done"}` |
| `ack` | `accepted`: u32, how many envelopes were new to the receiver |
| `hint` (object) | `relay`?: home relay URL · `relays`?: [relay URL], at most 2, the home relay first, then the second relay the device keeps a mailbox session on and announces at (§9.6) · `addrs`?: ["ip:port"], at most 6. Readers take `relays` when present, else `relay`; writers that send `relays` also send `relay` for older apps |

Other apps may also send `announcements` (a string) in `hello` and `hello_ok`; Lite ignores it.

The receiver MUST check that the certificate's `device_sign_pub` equals the QUIC remote endpoint
id, and the dialer checks the same for `hello_ok`. The receiver MUST refuse blocked roots, and it
asks no blobs from unapproved senders. `hint` says where to dial this device next time without a
lookup. In a `hello` or `hello_ok` to a device of **another** account, `addrs` MUST hold only
public addresses (§7.3). `relay_list` passes on the sender's newest signed relay list (§10).
Vector: `frames`.

### 6.3 LAN beacon

The beacon goes to UDP multicast `239.255.73.77:49737` every 20 s:

```
"ICP1" ‖ tag(16) ‖ quic_port(u16)
tag = H("ImCloud-P2PBeacon-v1\0" ‖ device_sign_pub ‖ i64(floor(now_ms / 86 400 000)))[0..16]
```

Only someone who already knows the device key (a contact or an own device) recognises the tag,
and the tag changes every UTC day. Receivers also try the day before and the day after, to allow for
clock skew. Vector: `beacon`.

**One address per device.** A device heard on several networks at once (Wi-Fi and a cable, say)
keeps the address in use while that address was heard in the last 25 s; another address takes over
only after that. Quick Drop (§6.5) and Nearby (§6.6) keep their addresses the same way, so an
address doesn't flip with every beacon. Receiving only, no wire change.

**In the background.** While the app is in the background (a phone's screen shows something else),
a device sends no timed LAN or Quick Drop beacons and runs its main round every 2 minutes instead of
every 30 s, to save the battery. It still listens, answers probes and Nearby beacons, and takes what
contacts push to it. Coming back to the foreground, it beacons and runs a round at once. Sending
only; no wire change.

### 6.4 Finding a device

Try these in order: the address a device last dialed you from, a fresh `hint` from an earlier `hello`, then the LAN beacon, then device hints
from the contact card, then a pkarr lookup at relays with the `dns` feature, and a presence
lookup (§9.6) when a dial fails. Add every relay a hint names: iroh tries all known paths at once,
so a stale one costs nothing. A device publishes
its home relay through pkarr (its home relay only, never its IP addresses) and holds a connection
to that home relay. The pkarr lookup is what finds a contact whose card has no device hint (an
ImCloud card that names only a Mini LAN Agent) or who moved to another relay. *Note:* iroh closes an
idle connection to a non-home relay after 60 s. Keep connections that you reuse warm.
When a device dials in from an address none of its open connections came from, it restarted:
close its older connections. Otherwise iroh keeps routing your own dials to it through a dead
connection until that times out, and mail for it stalls.

### 6.5 Quick Drop: files and folders on the LAN

ImCloud's **Quick Drop** sends files and whole folders from one device straight to another on
the same local network: no relay, no internet path, no size limit. It is only between the
devices of one account: a device takes a drop from its own devices at once and declines anyone
else's (files for other people go through a chat, §5). ImCloud first also took contacts' drops
after asking; Nokor IM and Lite stopped that on 2026-12-13. It is separate from
§6.1–6.4: its own beacon, its own TCP port and a Noise channel. Lite speaks it as below, to and
from ImCloud devices too. Lite also checks that the Noise static key is the `device_enc_pub` in the
hello's certificate, and it answers `"IMPQNX2-capable"` in every classic message 2. Vector: `quick_drop`.

**LAN only.** Dial and accept only private IPv4 (10/8, 172.16/12, 192.168/16), link-local,
loopback, IPv6 ULA (fc00::/7) and IPv6 link-local (fe80::/10) addresses, including IPv4 mapped
into IPv6. CGNAT space (100.64/10, which VPN overlays use) does not count.

#### 6.5.1 Beacon

Every 10 s, to UDP multicast `239.255.73.77:49738` on every interface, and also to each subnet
broadcast and to 255.255.255.255:

```
"IQD1" ‖ tag(16) ‖ tcp_port(u16, BE)                                   (22 bytes)
tag = H("ImCloud-QuickDrop-v1\0" ‖ device_sign_pub ‖ i64_BE(floor(now_ms / 86 400 000)))[0..16]
```

As in §6.3, only a device that knows that signing key (your own devices, your contacts) recognises
the tag; Lite lists and dials only its own devices; receivers also try the day before and after, and ignore a datagram that isn't exactly
22 bytes or has port 0. The 4-byte probe `"IQDP"` asks every device to answer at once with a
beacon sent straight back to the prober. A device not heard for 45 s has left. ImCloud pings
(§6.5.4) a device it hears for the first time, at a new address, or not checked for 10 minutes,
to learn its name and whether it admits us; after a refusal it waits 5 minutes, and after a
network failure it tries again in 15 s.

#### 6.5.2 Channel

Plain TCP to the port in the beacon. **Every** Noise message on the stream, handshake or
transport, is framed as:

```
len(u16, BE) ‖ noise_message          (≤ 65 535 bytes, so ≤ 65 519 bytes of plaintext)
```

**Classic handshake** (every device speaks it):

```
Noise_XX_25519_ChaChaPoly_SHA256, prologue = "ImCloud Quick Drop v1"
-> e                                   (32 bytes, empty payload)
<- e, ee, s, es, payload               payload = "IMPQNX2-capable" (15 bytes) if the responder also
                                       speaks the hybrid handshake, else empty
-> s, se                               (empty payload)
```

The Noise **static key is the device's X25519 encryption key**, `device_enc_sk`, whose public key
is `device_enc_pub` in its certificate (§2.2). It is not the account-sync key. Each handshake step
times out after 10 s.

**Hybrid handshake** (ML-KEM-768 inside the same three messages):

```
Noise_XXpsk3_25519_ChaChaPoly_SHA256, prologue = "ImCloud Quick Drop v1"
-> e, payload = "IMPQNX2\0" ‖ ek(1184)       ek: a fresh ML-KEM-768 key of the initiator
<- e, ee, s, es, payload = ct(1088)          the responder encapsulates to ek
-> s, se, psk                                psk = the ML-KEM shared secret
```

Because of the psk modifier, `e` is also mixed into the key, so the first payload is encrypted and
message 1 is exactly 1 240 bytes. ImCloud makes `ek` from a random 32-byte secret as in §2.4; any
fresh ML-KEM-768 key works. The responder sets the psk after writing message 2, the initiator
after reading it.

**Who uses which.** The initiator starts a hybrid handshake only with a responder whose static
key it has already seen answer `"IMPQNX2-capable"` in a classic message 2 (it remembers that key,
across restarts too). So the first connection to a device is always classic. The responder tells
them apart by message 1: exactly 1 240 bytes that open as XXpsk3 and start with `"IMPQNX2\0"` is
hybrid; anything else is read as classic. When a hybrid message 2 fails to open, the initiator
forgets that key and uses classic next time.

**Transport.** After message 3 the Noise split gives the initiator's sending key first. Nonces
count from 0, with no associated data. A **control message** is a JSON object tagged by `"t"`
(camelCase): first one transport message holding its byte length (u32, BE, at most 32 MiB),
then the JSON in transport messages of at most 65 519 bytes. **File bytes** are plain transport
messages with no header. Every read times out after 30 s.

#### 6.5.3 Hello

Right after the handshake the dialler sends `hello`; the responder checks it and answers with its
own `hello`, or `refused` and closes.

```
{"t":"hello","v":1,"cert":"<base64 of the 200-byte certificate>","sig":"<base64>","device":"<name>"}
sig = Ed25519(device_sign_sk, "ImCloud Quick Drop v1 hello\0" ‖ role ‖ handshake_hash)
```

`role` is one byte: `I` (0x49) in the dialler's hello, `R` (0x52) in the responder's.
`handshake_hash` is the 32-byte Noise handshake hash after message 3. base64 is the standard
alphabet with padding. The signature binds the device key to this channel; ImCloud does not also
compare the Noise static key with the certificate's `device_enc_pub`.

A receiver checks: `v` is 1; the certificate verifies (§2.2) now; `sig` verifies with its
`device_sign_pub`; and the dialler checks it is the device whose beacon it dialled. Then it
**admits** the other side only when the certificate's root is its own (a device not revoked) or
an approved contact's (not blocked, no identity change waiting, §3.3). Otherwise it answers
`refused`. `device` is the device's name: control characters removed, at most 64 characters,
"Device" if empty.

#### 6.5.4 A drop

| Message (`t`) | Fields |
|---|---|
| `hello` | above |
| `refused` | `reason`: a sentence for people |
| `ping`, `pong` | none: `{"t":"ping"}`. After the hellos the dialler sends `ping`, the other answers `pong`, and the connection closes |
| `offer` | `id`: 24 lowercase hex characters (12 random bytes) · `items`: [{`p`, `s`, `d`?}] |
| `answer` | `accept`: bool · `reason`: a sentence for people, `""` when accepted |
| `fileEnd` | `sha256`: lowercase hex of the file's bytes |
| `done` | none |

In `items`, `p` is the path relative to the drop, with `/` between parts; `s` is the size in
bytes (always present, 0 for a folder); `d` is `true` for an empty folder and left out otherwise.
Folders that hold files appear only in their files' paths. At most 100 000 items and 64 levels.

```
dialler                                  receiver
hello                    →
                         ←  hello | refused
offer {id, items}        →
                         ←  answer {accept, reason}
for each file, in offer order (not folders):
  its s bytes in transport messages,
  fileEnd {sha256}       →
                         ←  done | refused {reason}
```

**Receiver rules.**
- Own device: accept at once. Anyone else (an approved contact whose hello checked out): answer
  `{"t":"answer","accept":false,"reason":"Quick Drop only works between your own devices."}`.
  Devices of the old rule may still ask their person first, so a sender waits up to 75 s for the
  `answer`.
- Every path part is made safe before anything is written, or the whole offer is declined: no
  empty, `.` or `..` part and no leading `/`; control characters and `<>:"/\|?*` become `_`;
  trailing dots and spaces and leading spaces are removed; a part whose name before the first dot
  is `CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9` or `LPT0`–`LPT9` (any case) gets a leading `_`;
  at most 240 bytes.
- Decline when the free space is under the total size plus 64 MiB.
- A top-level name that already exists in the save folder gets ` (2)`, ` (3)`… before its
  extension.
- Write each file to `<name>.qdpart` and rename it only when the hash in `fileEnd` matches. More
  bytes than `s` is an error. A stopped or damaged drop leaves no partial files.
- Either side stops a drop by closing the connection.

### 6.6 Nearby: chat with people on the same network

**Nearby** lets people on one local network who have it open chat with each other, with no relay
and no account. It is how Nokor IM's Nearby works on the wire, written here from Nokor IM's public
description and checked against a running Nokor IM; Lite and Nokor IM see each other. Nothing in
it reveals an identity: each run makes a **fresh X25519 session key**, and only a chosen name
(≤ 40 characters) and emoji are sent. Nothing is stored: chats live in memory and end when
Nearby stops.

- **Opt-in.** Nothing is sent until the person turns Nearby on (*Be visible*). It stays on while
  its screen is open, or up to 30 minutes after with *Stay visible*. You see others only while
  you are visible.
- **LAN only**, the addresses of §6.5.

#### 6.6.1 Beacon

UDP to `239.255.73.77:49739` (multicast on every interface, plus broadcast) every 5 s:

```
"INB1" ‖ session_pub (32) ‖ tcp_port (u16 BE)        38 bytes
```

`"INBP"` asks for beacons now; answer it by unicast. Answer every beacon heard with your own, sent by
unicast to the address it came from, at most once per 5 s per address: a device that can send
multicast but never hears it (an iPhone or iPad without Apple's multicast entitlement) still finds
you. Dial a newly heard key once (`hi`) for its card. Someone unheard for 20 s has left; a `bye`
says so at once.

An optional shake beacon notifies nearby peers when the user shakes their device:

```
"INBS" ‖ session_pub (32) ‖ shake_at_ms (i64 BE) ‖ tcp_port (u16 BE)   46 bytes
```

Two shakes within ±10 s (`SHAKE_WINDOW_S = 10`) match. A device whose own shake is still within
the active window replies once by unicast per `(session_pub, shake_at_ms)` (and at most once per
5 s per address) so two shaking devices do not echo each other in a loop. Once the window passes,
the local shake timestamp expires.

#### 6.6.2 Channel

One short TCP connection per command. `Noise_XX_25519_ChaChaPoly_SHA256`, prologue
`"Nokor Nearby v1"`, static key = the session key; handshake payloads are empty. The dialler
checks that the responder's static key is the one in its beacon. Framing as §6.5.2: each Noise
message has a u16 BE length. A JSON message is its u32 BE length in one transport message, then
the JSON (≤ 16 KiB) in one more.

#### 6.6.3 Messages

After the handshake each side sends its card, `{"t":"card","v":1,"name":"…","emoji":"…"}` (a
blocked dialler gets `{"t":"refused"}` instead). Write your card before reading theirs. The dialler
then sends one command and the receiver answers `{"t":"ok"}`, `{"t":"busy"}` or
`{"t":"refused"}`:

| Command | Meaning |
|---|---|
| `{"t":"hi"}` | Just the cards. |
| `{"t":"wave","id","text"}` | The first message to someone, ≤ 300 characters. |
| `{"t":"accept"}` | Takes the other side's wave: the chat is open. |
| `{"t":"msg","id","text"}` | A message in an open chat, ≤ 1 000 characters; `refused` before. |
| `{"t":"contact","card"}` | *Add as contact*: the sender's contact link (§3.1) as a string. |
| `{"t":"bye"}` | Leaving Nearby: forget the chat. |

Unknown fields are ignored. Text is plain: no files, photos, typing or read receipts. `id` is
random (32 hex in Lite) and repeats are dropped.

#### 6.6.4 Rules

- **Consent.** Until a wave is accepted nothing more is taken from its sender, and the sender
  can't write again. If both wave, the chat opens. A wave nobody answers lapses after 10 minutes.
- **Ignore** is silent: the sender isn't told, and their waves are dropped for 10 minutes.
  **Block** forgets the chat and refuses that session key **and its address** for 24 h.
- **Spam limits.** At most 3 waves shown at once (the rest wait); at most 10 waves a minute from
  everyone together (more get `busy`); per person a bucket of 5 messages refilled one a second
  (more are dropped). At most 500 messages a chat.
- **Add as contact needs both.** Each side sends `contact` with its card; only when both have
  does each add the other (§3), and then the normal contact rules apply. That is the first time
  anything about an account is shared. One tap alone adds no one.

## 7. Own-device sync

### 7.1 Contacts

A `p2p_sync` note keeps the contact list the same on every device of the account:

```
p2p_sync { entries: [ {root_hex, display_name, contact_name, contact, blocked, approved,
                       certs_hex: [..] (≤ 8), updated_ms, declined_ms} ] }
```

**Sealing.** An own-device note is an `edit` envelope with no `edit_target_id`, in the account's
own conversation: `conv_uid` = DM conversation id of (root, root) (§2.5), `mailbox_tag` = the
account's own mailbox. It is sealed to every known device of the account **and** to the
**account-sync key**:

```
account_sync_x25519_secret = HKDF-SHA256(salt = none, ikm = root_seed,
                                         info = "ImCloud-AccountSync-X25519-v1\0", 32 bytes)
```

Every device holds the root seed, so a device the others don't know yet (one just restored from
the 24 words) can still open it. Vector: `keys.alice.account_sync_x25519_pub`.

**Sending.** A device sends a snapshot of the approved and blocked people and its open requests
when one of them changes, and again when the set of own devices changes (so a new device gets
one sealed to it). It goes directly to the other devices and to the own relay mailbox.

**Taking.** A receiver accepts a snapshot only when it was signed by a device of its own root. Per
person, the newer `updated_ms` wins. An entry dated more than 10 minutes ahead is ignored.

| Entry | Meaning on the receiving device |
|---|---|
| `blocked` | Block them. |
| `approved` | Approved contact (no new accept is sent: the other device did that). |
| `contact` only | A request this account sent; kept when the person is new here. |
| none, with `declined_ms` | Their request was declined: remove it. |
| none, when blocked here | Unblocked: remove them. |

An unblock leaves nobody to list, so for 30 days after it a device keeps sending an entry for that
person with `contact`, `blocked` and `approved` all false, dated when they were unblocked. A
device that unblocked someone ignores older entries that still block them.

`contact_name` is the name the account gave them (empty: use `display_name`). The certificates
are imported, so the device can write to the person at once. `archived` entries (chat archive
marks) may be present; Lite ignores them. `muted` entries are chat notification mutes (§7.1.2).

#### 7.1.1 Private chat wallpapers

An optional standalone own-device note uses §7.1 sealing and the single field
`wallpaper: {chat_id, updated_ms, value}`. Only accept it from the same account in its own
conversation. It is never a chat message. The positive integer chat_id for a DM is the §2.5
local DM id. For a P2P group use 1 400 000 000 000 000 + (big-endian u64 of the first eight
bytes of SHA-256("imcloud-p2p-group-v1\0" || group_uid) modulo 10¹⁴). Other chat IDs are
application-specific. Devices never match by contact name, phone number or display order.

The value is `default` (persistent reset), `none`, `doodle`, `dawn`, `ocean`, `forest` or
`jpeg:` followed by lowercase hex for an orientation-corrected, metadata-free JPEG up to
16 KiB. Bound the decoded dimensions to 1024 pixels on either side. Ignore invalid notes
and timestamps outside (0, now + 600000]. Keep the greatest (updated_ms, value) per chat
using bytewise order, including resets. Local edits advance past the stored timestamp.
Receiving never triggers a reply. Old clients can ignore the field. Existing local photos
require an explicit new selection before sharing. Defaults and theme remain device-local.

#### 7.1.2 Chat notification mutes

A muted chat raises no notification and doesn't count on the app icon; its messages still arrive
and show. The snapshot of §7.1 carries the account's mutes in an optional field, left out when
there are none:

```
p2p_sync { entries: [..], muted: [ {chat_id, until_ms, updated_ms} ] }
```

- `chat_id` is the chat id of §7.1.1 (a DM or a P2P group). Ignore any other id.
- `until_ms`: muted until then (ms since the epoch). `0`: not muted (an unmute). "Until I turn it
  back on" is `253370764800000` (9999-01-01). A time that has passed means not muted.
- `updated_ms`: when the account changed it, on the device that did. A local change takes a time
  later than the one stored for that chat, so it beats every change this device knew of.

**Taking.** Per chat, keep the entry with the greater `updated_ms`; ignore one dated more than
10 minutes ahead. A device sends at most 500 entries, newest first, and leaves out mutes that ran
out (an unmute is kept, so it can beat an older mute).

**Sending.** A device sends a snapshot when a mute changed **on this device** since its last
snapshot, as well as for the reasons of §7.1. Taking a mute from another device never sends a
snapshot, so a change goes out once from the device where it was made and nothing bounces between
devices. Apps that don't know the field ignore it.

### 7.2 History

These frames are exchanged **only** between two devices of the same root: both certificates in
`hello` and `hello_ok` must carry the same `user_root_pub`.

```
sync_offer {chats: [{chat_id, ids: [env id], hlcs: [hlc_ms]}], since_ms}  →
           ← sync_reply {envelopes: [..], want: [env id]}
sync_wanted {envelopes: [..]}             →
           ← ack {accepted}
fetch_blobs {blobs: [{sha256_hex, file_key_hex, file_name}] ≤ 32}  →
           ← blob × n, blobs_done
```

- **Fields:** `chat_id` is an i64 (§2.5). `hlcs` lists the `hlc_ms` of each id in the same order;
  it may be absent (older apps), and then nothing is skipped. `since_ms` is left out when 0.
  `ack.accepted` counts the new envelopes. `fetch_blobs` asks for at most 32 blobs, each
  `{sha256_hex, file_key_hex, file_name}`; the answer is blob frames (§6.2), then `blobs_done`.
  A device that does not support `fetch_blobs` answers nothing, which the dialer reads as "not
  supported".
- **`since_ms`:** the dialer's history window. 0 means everything, and a phone may keep less.
- **Rewrap:** the answering device can open each envelope it sends, so it adds a wrap of the
  **same** CEK for the other device to `recipients`. The id, ciphertext and signature stay
  unchanged. The receiver opens and verifies the envelope exactly as if it had been a recipient
  from the start.
- **Blobs:** the answering device rebuilds them from its decrypted copy (§5).
- **Which chats:** the DM conversations of approved contacts, by local chat id (§2.5), with every
  envelope kept for them (messages, edits, deletes, reactions and notes).
- **When (Lite):** a device dials each other device of its account soon after start and every 10
  minutes; one that can't be reached is tried again after 2 minutes. An answer carries at most
  about 12 MiB of envelopes; the rest comes with the next round.

### 7.3 Same-LAN direct path between own devices

Two devices of one account on the same network should talk over the LAN, not through a relay
across the world. To find each other, they tell **only their own devices** their private
addresses.

**1. Online report.** A note to your own mailbox, sealed **only to your own device keys**, with
this field alone (§4.5):

```json
"net_hint": { "v": 1,
              "device": "<sending device signing key, hex>",
              "lan": [ { "ip": "<address>", "prefix": 24, "port": 4242 } ],
              "relay": "<home relay URL; omitted when empty>",
              "at_ms": 0 }
```

- `lan` has at most 4 entries. Each one is a private IPv4 address (RFC 1918), a CGNAT address
  (100.64.0.0/10) or an IPv6 ULA (fc00::/7). Loopback, link-local and public addresses are never
  allowed.
- A device sends the note when its address set or home relay changes (it checks every 3 s), and
  every 12 h anyway.

**2. Keeping it.** A receiver keeps a hint only when both of these hold:
- the sender certificate's root equals the receiver's own root
- `device` is the key that signed the envelope

It keeps the newest hint per device (by `at_ms`) and ignores hints older than 24 h.

**3. Match.** A peer's entry counts when it lies on a subnet this device is also on, using the
shorter of the two prefixes. A match only means a dial is worth trying.

**4. Probe.** A QUIC dial (ALPN `imcloud/p2p/1`, §6.1) to the matching IPs only, with no relay in
the address. The limit is 1.5 s, and the selected path must be an IP path. On failure, retry after
60 s, or at once when a new hint arrives.

**5. LAN direct.** Once a probe succeeds, all traffic to that device dials the IP directly with no
relay: pushes, own-device sync and own blobs. A kept relay-path connection to it is closed and
redialled. Re-check every 60 s. The LAN path ends after 2 failed direct dials in a row, or when
this device's local networks change.

**6. Privacy rule.** Private LAN addresses go **only** to the account's own devices. Contact cards
(§3.1) and the `hello` / `hello_ok` `hint` (§6.2) sent to any other account carry only the relay
and public addresses.

### 7.4 Pins

Pins are personal: each account pins messages for itself. They follow the account's devices,
and nobody else ever sees them. Secret chats put no pins on the wire.

An `own_pins` note carries changes, an ask, or a snapshot, with this field alone (§4.5):

```json
"own_pins": { "v": 1,
  "items": [ { "conv": "<the conversation: DM conversation id or group_uid, 64 hex>",
               "author": "<the message author's root, 64 hex>",
               "target_id": "-4611686018427387903",
               "pinned": true, "clock": 1760000000123,
               "dev": "<the device that pinned: its signing key, 64 hex>" } ] }
```

**Addressing.** As every own-device note (§7.1): `conv_uid` = the DM conversation id of (root,
root), `mailbox_tag` = the account's own mailbox, sealed to every known device of the account
**and** the account-sync key. `expires_at_ms` = `hlc_ms` + 30 days.

| Rule | |
|---|---|
| Key | `(conv, author, target_id)`. `conv` is the conversation the message is in (§2.5 DM conversation id, or the `group_uid`, §4.8). `target_id` is the message's `random_id` as a decimal string, like the other `*_target_id` fields (§4.5). A local row id never leaves the device. |
| Order | The larger `(clock, dev)` wins: `clock` as a number, then `dev` as hex text. Equal means already known: nothing happens. |
| Merge | An item wins when its `(clock, dev)` is greater than what is held for that key, and loses otherwise. An unpin is an item with `pinned: false`. It is kept as a tombstone for as long as the chat exists. A device's own pin or unpin takes a `clock` past the one it holds for that key. |
| Ahead of time | Ignore an item whose `clock` is more than 10 minutes ahead of your clock (§12). |
| Malformed | An item with a key that isn't 64 lowercase hex, or a `target_id` that isn't a decimal i64, is ignored on its own; the rest of the note still counts. |
| Cap | The newest 100 pinned items of a conversation are shown. Nothing is evicted or sent for the cap. |
| Sender | Own root, another device. Anything else is ignored and not applied. |
| Size | At most 200 items per note, and never more than keeps the envelope under 64 KiB (§11). More items go in more notes. |
| Secret chats | Never in a note. |

**Sending.** A pin or unpin on this device marks its row *to send*. To-send rows leave within
about 3 s: one note per conversation, each row once with its latest state. A row stays *to send*
until its note is queued, so a restart sends it once. A failed send keeps the delivery back-off;
nothing is re-marked on a short timer. Applying a note never marks anything.

**Snapshot.** `{"own_pins": {"v": 1, "ask": true}}` asks for one. A device answers with
`{"own_pins": {"v": 1, "snapshot": true, "as_of": <its clock>, "items": […]}}`: everything it
holds, tombstones included, newest first, at most 2,000 items, in as many notes as it takes. A
device answers even when it holds nothing (one note with no `items`). It answers a given device at
most once per 30 minutes, and a snapshot is never answered.

A snapshot is merged item by item like any other note. It never means "not listed = unpinned".

A device asks at most once a day: when it starts or comes back online and its last ask was more
than 24 hours ago. Asking matters because the own mailbox is shared: the first device to fetch a
note acknowledges it (§9.2), so a device that was away can miss a pin or an unpin made meanwhile.

**Older pins.** An app that kept pins on one device only (by its local message id) converts them
once: it looks up each pinned message's `random_id` and author, and marks the row to send. Rows
whose message is gone or deleted are dropped, and the app says how many. Until that conversion is
in, an app must not send `own_pins`.

*Note (Lite):* Lite has no secret chats. It asks whenever it runs and its last ask is more than
24 hours old (checked every few seconds), and its own pins and the converted ones carry this
device's signing key in `dev`.

**Why it can't loop.** Applying a note never marks a row; a snapshot is sent only to answer an
`ask`, at most once per 30 minutes per asking device, and is never answered; an `ask` goes at
most once a day per device. No digest that devices compare includes pins.

## 8. Linking a new device

**Goal:** add a computer or phone to your account by typing a code or scanning a QR code,
without a server and without typing the 24 words. Lite-only for now: ImCloud's P2P apps don't
link this way yet, but a device linked here is an ordinary device of the account (§4.7, §7).

**The new device N** makes its device keys, opens a slot at a rendezvous relay (§3.2, veasna-relay
`rdv_open`) and shows one of:

- **8 digits** `SSS NNNNN`, as in §3.2. Password: the 5-digit secret.
- **A QR code** with `veasna://link/<base64url, no padding (0x01 ‖ slot u16 BE ‖ secret 32 ‖
  relay endpoint id 32)>`. Password: the secret as 64 lowercase hex characters. The relay must be
  in the signed relay list (§10) with `rendezvous`; the 8-digit form finds it by slot range.

**The existing device E** types or scans it, joins the slot (`rdv_join`), and both run §3.2's
handshake with these changes:

```
binding = "veasna-link-v1|" ‖ place_binding ‖ "|" ‖ slot as 3 digits
SPAKE2 identities as §3.2 (binding ‖ "|creator", binding ‖ "|joiner"); N is the creator
k_role = HKDF-SHA256(salt = binding, ikm = K, info = "veasna-link-v1 " ‖ role) → 32
check  = SHA-256("veasna-link-v1 sas" ‖ K)[0..4], each byte mod 64 → 4 emoji (table below)
```

Then, each message sealed as §3.2 step 3 (ChaCha20-Poly1305, nonce 0¹², aad = binding) with the
sender's own role key, and sent with `rdv_send`:

1. **N → E:** `{"t":"link_request","device_sign_pub":hex,"device_enc_pub":hex,"device_name":≤ 64
   bytes,"app":≤ 64 bytes}`. If it doesn't open, the code was wrong: E closes with `wrong_code`.
2. Both devices show the 4 emoji. E asks: "*Laptop* wants to join your account. Does it show
   the same 4 pictures?"
3. **On Approve, E → N:** `{"t":"link_grant","cert_hex":hex,"root_seed_hex":hex,"name":the
   account's display name}`. The certificate is signed by the root for N's two keys (seq 1, 365
   days), and E keeps it as one of its own devices at once. On Decline, E closes the slot with
   `cancel` and sends nothing.
4. **N checks the grant:** the seed derives the certificate's root, the certificate names N's own
   keys, and it is valid now. N then keeps the account and closes with `done`.

Each key seals exactly one message, so the all-zero nonce is safe. The grant is about 600 bytes,
within the relay's 6 KiB per message. A slot lasts 180 s from `rdv_open`, so the user on E has
until then to approve.

**After linking**, N goes online as a device of the account: it announces its certificate to its
own mailbox and its contacts (§4.7), and gets the contacts (§7.1) and the chat history with
files (§7.2) from E. Old messages that arrive this way don't notify.

**Why this is safe:** the relay passes bytes it can't read. A wrong guess of the code fails the
handshake and closes the slot (one try in 100 000 for 8 digits; none worth counting for the QR
code). A relay that plays both sides without the password gets two different keys, so the two
devices show different emoji, and the user says no. Only E sends the seed, and only after the
user's yes.

*Note:* the grant carries the root seed, so every linked device can link the next one. Revoking a
device (§2.3) stops others from trusting it. It cannot take back the seed: if a device is lost,
move to a new root (a future section).

The 64 emoji (vectors `link.emoji`):

| Index | Emoji (and the name screen readers say) |
|---|---|
| 0–7 | 🐶 dog 🐱 cat 🦁 lion 🐴 horse 🦄 unicorn 🐷 pig 🐘 elephant 🐰 rabbit |
| 8–15 | 🐼 panda 🐔 chicken 🐧 penguin 🐢 turtle 🐟 fish 🐙 octopus 🦋 butterfly 🐝 bee |
| 16–23 | 🦀 crab 🦉 owl 🐸 frog 🦊 fox 🐻 bear 🌷 tulip 🌳 tree 🌵 cactus |
| 24–31 | 🍄 mushroom 🌏 globe 🌙 moon ⭐ star 🔥 fire 🌈 rainbow 🍌 banana 🍎 apple |
| 32–39 | 🍓 strawberry 🍇 grapes 🍋 lemon 🥕 carrot 🌽 corn 🍕 pizza 🎂 cake 🤖 robot |
| 40–47 | 🎩 hat 👓 glasses 🔧 wrench 🔨 hammer 👍 thumbs up ⌛ hourglass ⏰ alarm clock 🎁 gift |
| 48–55 | 💡 light bulb 📕 book 📎 paperclip 🔒 lock 🔑 key 🏁 flag 🚂 train 🚲 bicycle |
| 56–63 | 🚀 rocket 🏆 trophy ⚽ ball 🎸 guitar 🎺 trumpet 🔔 bell ⚓ anchor 🎧 headphones |

Vectors: `link` (the check for a fixed key, the QR link and both passwords).

## 9. Offline mail on a relay

When a peer is offline, envelopes wait in a **secured mailbox** on a veasna-relay (relay list
feature `relay_mailbox`). The relay keeps them for the recipient, but it can't read them and it
can't tell who sent them. The wire messages are in veasna-relay's PROTOCOL.md ("Version 2");
this section covers how devices use them.

### 9.1 Contact passes

For each approved contact, an account makes a **pass**, an Ed25519 key whose seed is

```
pass_seed = HKDF-SHA256(salt = "imcloud-contact-pass-v1", ikm = own root seed, info = contact's root_pub)
```

so every device holding the root seed derives the same pass without syncing. It sends that seed
to the contact **alone**, in the contact's own copy of the `mailbox_helper` note (`pass_hex`). The
relay is given only the passes' public keys. So the relay knows "someone with a valid pass may
drop mail here", and never who the contacts are. To revoke a contact, stop registering its pass.
A sender signs each envelope it leaves with the pass it was given:

```
pass_sig = Ed25519(pass_seed, "imcloud-mailbox-pass-v1\0" ‖ envelope id (32 bytes))
```

Vector: `mailbox`.

### 9.2 Own mailbox

Each device registers on up to **2** relay mailboxes (the first relays in the list that offer
`relay_mailbox`, so all devices of an account pick the same ones). It reaches the relay's own
iroh endpoint (`endpoint` in the relay list, or `endpoint_id` from the caps, §10) through
that relay, with ALPN `imcloud/relay/1`, and opens one bidirectional stream. Frames are a 4-byte
big-endian length and a JSON object tagged by `t` (≤ 16 KiB, then ≤ 1 MiB once version 2 is
agreed):

```
→ hello {v: 2}
← welcome {v: 2, features: [.., "mailbox"], challenge: hex(32)}
→ register {cert: hex, sig: hex, passes: [pass_pub hex]}
      sig = Ed25519(device_sign, "imcloud-relay-register-v1\0" ‖ relay endpoint id ‖ challenge)
← registered {mailbox: tag hex, expires_after_ms}
→ wait {mailbox, since_seq, wait_ms ≤ 25000}   or   fetch {mailbox, since_seq, ack: [env id]}
← mail {mailbox, items: [{seq, envelope}], next_seq}
```

A `mail` answer carries at most 200 envelopes and at most 768 KiB of them (always at least one);
the rest comes with the next `fetch` or `wait` from `next_seq`. A client reads a `mail` frame of up
to the largest envelope a sender may leave (§2.7.1, relay file size, encoded) plus 64 KiB. A client
SHOULD keep the ids it imported but hasn't acknowledged yet, and send them with its next `fetch`
also after the session drops: its `since_seq` is already past them.

A device registers one more pass besides its contacts' (§9.1): its own root's,
`pass_seed(root_seed, own root)`. Its other devices leave own-device notes (§7) with it.

The owner opens each envelope like any other (§4.4) and acknowledges it in its next `fetch`
(`wait` carries no `ack`, so a device sends `fetch` with the acks first, then waits). The relay
then deletes it. Two kinds are **not** acknowledged, because the mailbox is shared by all devices of
the account: device announcements (§4.7), and what this device left there itself. A device registers again when its passes change, and once a day. The relay forgets a
registration after 30 days without use. A frame the relay doesn't know is answered with
`error {code: "unknown"}` and the session goes on.

#### 9.2.1 Delegations: a LAN agent watching the mailbox (optional)

A relay whose `welcome` lists `delegate` lets a device sign a **delegation** so that one other
endpoint may watch this mailbox: veasna-relay PROTOCOL.md § Delegations has the frames
(`delegate`, `watch`, `ready`), the token and its signature. Nokor IM devices use it to let their
Mini LAN Agent hold the relay session for them while they are on its LAN. Veasna Messenger has no
agent, signs no delegation and needs nothing of this: no frame it sends changes, and no answer to
its frames changes. Two things a Veasna device can see:

- A `fetched` stamp on mail a Nokor contact's agent picked up appears only once the contact's own
  device got it (the agent acknowledges it then), as before.
- `register` takes an optional `revoke_delegates: true`; a client that never sends it is
  unaffected.

### 9.3 Telling contacts

```
mailbox_helper {agent_pub_hex: "", node_id_hex: "", relay_url: "", updated_ms,
                relay_mailboxes: [{relay_url, endpoint_id_hex}] (≤ 2), pass_hex (only in that contact's copy)}
```

The note goes to each approved contact once it is approved, and again whenever the list changes.
The newest `updated_ms` wins. (Empty helper fields are used by other apps.)

### 9.4 Sending

When a contact's device can't be reached directly, a sender leaves the envelope in one of the
contact's relay mailboxes:

```
→ hello {v: 2}            ← welcome
→ put {envelopes: [envelope], passes: [{id, pass_pub_hex, sig_hex, slot?}]}
← put_result {items: [{id, ok, reason?}]}
```

Lite puts up to 16 envelopes per frame (relays take 64), each ≤ 256 KiB. No registration is
needed to `put`. Both `ok` and reason `duplicate` mean delivered: the envelope then waits for all of
that contact's devices, and the sender stops trying them directly.

**Replaceable slots (`slot`, optional).** A contact pass in `passes` may carry an optional 16-byte
opaque slot tag (32 lowercase hex chars) for latest-wins control notes:

```
slot = SHA-256("nokor-slot-v1" ‖ pass_seed (32 bytes) ‖ type)[..16]
```

Relays replace any held envelope in `(mailbox, pass_pub_hex, slot)` when `new.hlc_ms >= old.hlc_ms`
(and refuse strictly older puts as `duplicate`, keeping the newer envelope). Older relays ignore
`slot`. Unslotted mail (chat messages, own-device copies) omits `slot`.

**Files in mail.** Relays hold envelopes only, never blobs. When the envelope of a message with a
file goes to a relay mailbox, the sender keeps it queued for its direct pushes (and never puts it
in a mailbox again), until one of the contact's devices `ack`s a push of it, which happens only
after it took every blob it asked for (§6.2). Each such push repeats the envelope, which the
receiver already holds (a duplicate); its `need` then asks for the file's missing blobs. So the
file follows its message as soon as both devices are online, for as long as the sender keeps
outgoing envelopes (30 days). Lite tries such a message at least every 10 minutes (instead of every
hour), at once when the receiver's device shows up. Text-only envelopes stop at the mailbox, as
before.

### 9.5 How long mail waits

- A relay keeps unfetched mail for its `mail_ttl_days` setting, shortened by the envelope's
  `expires_at_ms` when set. The relays in the official list keep it for up to **30 days**;
  senders set per-type TTLs on control notes (e.g. **7 days** for `p2p_profile` and
  `key_directory`, **30 days** for `mailbox_helper` hints).
- After the owner fetches and acknowledges an envelope, the relay deletes it. It still remembers
  the envelope's `fetched` stamp for **7 days**, and a `put` of the same envelope in that time is
  answered `duplicate`.
- Late copies (a sender's retry, or a helper device passing on mail it couldn't deliver) are
  therefore neither stored nor fetched twice.
- A sender treats `duplicate` as delivered (§9.4).
- A mailbox holds at most **2,000** envelopes and **32 MiB**, and takes **300** an hour; a `put`
  beyond that is refused `full` or `rate_limited`.
- **Badge holders hold more.** A relay that keeps the reputation ledger (§2.7) gives the mailbox of
  a badge holder (any badge in the newest owner-signed badge certificate it holds for them, §2.6,
  checked against the issuer keys when an app handed it in with `rep_submit`, or an issuer key of
  their own) up to **20,000** envelopes and **128 MiB**. The relay checks this itself at each
  `register`; nothing new is sent. Storage only: the per-hour, per-pass and request-inbox limits are
  the same for everyone. A badge taken back takes the larger quota back at the next `register`.

**Anyone with a pass may hand mail on.** A `put` needs only a valid pass for the mailbox, not a
registration. So another device that holds mail for you may put it in your relay mailbox and
then forget it, as long as you gave that device a pass. One example is an always-on device on
your office network. The relay protocol is the same as for a contact.

### 9.6 Presence: where a contact is online

Relays that offer `presence` (veasna-relay PROTOCOL.md, "Presence", and "Presence mesh") tell a
contact which of your devices are online right now and through which relay. Messages never go
through this: it only finds a path to dial.

```
→ announce {mailbox: own tag, caps: [], home?: home relay URL}      (in a §9.2 mailbox session)
← announced {mailbox, online, ttl_ms}
→ lookup {mailbox: contact's tag, at_ms, pass_pub, sig}
      sig = Ed25519(pass_seed, "imcloud-presence-lookup-v1\0" ‖ mailbox tag (32) ‖ at_ms (8 BE))
← seen {mailbox, devices: [{device, endpoint, last_seen_ms, caps, home?, relay?}]}
```

- **Announce.** A device announces in every own mailbox session on a relay whose features list
  `presence`, right after `registered`. `home` is the relay its iroh endpoint is homed on now; it
  announces again in the same session when that changes. `caps` is empty in Lite (it doesn't
  pass mail on to the account's other devices). A device that doesn't want to be seen doesn't
  announce.
- **Lookup.** `pass_seed` is the pass the contact gave us (§9.1), `pass_pub` its public key in
  hex, `at_ms` now. Ask the own home relay first when its features list `presence_mesh` (it asks
  its peers and answers for the whole mesh), then the contact's relay mailboxes (§9.3, at most 2)
  that offer `presence`. A relay answers an unknown mailbox, a bad signature or a stranger with an
  empty `seen`, and too many lookups with `error {code: "rate_limited"}`; Lite asks at most once
  every 20 s per contact.
- **Dialing.** For each device in `seen` (`device` is its signing key), add `home` and `relay` as
  relay paths and dial at once. `home` and `relay` may be a relay's public URL ending in `/relay`
  or the base URL; iroh adds `/relay` itself, so cut a final `/relay` off before dialing (the same
  for every relay URL a device dials: hints, cards, mailboxes).

Vector: `presence_lookup`.

### 9.7 Relay admin

Whoever runs a veasna-relay can link this app to it and see its stats, each account's mail usage
and its audit log, and run its maintenance actions. The relay's side, every frame field and the
limits are in veasna-relay PROTOCOL.md, "Relay admin (`admin`)". A relay never shows an admin mail
content, senders or contact passes; usage rows give an account's root key, counts, sizes and ages.

- **Invite.** The relay's host runs `veasna-relay admin invite` and gets a one-time link (and QR
  code), valid 15 minutes:
  `veasna://relay-admin?relay=<percent-encoded relay URL>&id=<relay endpoint id, 64 hex>&code=<64 hex>`.
  `imcloud://relay-admin?…` reads the same.
- **Admin key.** Each device makes one random iroh key for relay admin, kept in its database and
  used for nothing else, so the relay never learns the device's messaging key. Admin calls dial
  the relay from an endpoint of their own under this key, over the relay URL only.
- **Link.** `→ admin_redeem {code, label}` `← admin_linked {admin, endpoint_id, public_url, version}`.
  The relay pins the admin key; access stays until it is revoked. The app keeps the relay URL and
  id (no secret).
- **Calls.** Each call is a short `imcloud/relay/1` session: `hello` at the mailbox version, any
  `welcome` (admin is never advertised), one request, one answer of up to 1 MiB. Requests:
  `admin_stats {history: none|day|month}`, `admin_usage {sort, offset, limit ≤ 200}`,
  `admin_audit {limit, before_ms?}`, `admin_admins {}`, `admin_action {action, target, label}`
  with actions `clear_mailbox`, `drop_mailbox`, `block_endpoint`, `unblock_endpoint`,
  `block_root`, `unblock_root`, `reload`, `prune`, `invite`, `revoke`.
- **Errors.** `forbidden`: this device is no longer an admin (or the invite was used or expired).
  An older relay answers `unknown`: it has no admin.
- **Unlink.** The app asks the relay to `revoke` its own admin key, then forgets the relay, even
  when the relay can't be reached.
- **Names.** A usage row's root is shown as "You", a contact's name, or an `@@name` from a
  certificate this device holds or fetched from the reputation relays (§2.7.5); otherwise the key.

#### 9.7.1 Every own device

Admin access reaches the account's other devices, each with an admin key of its own (so one
device can be removed without the others). Two own-device notes (§7), each alone in its note:

| Field | Body |
|---|---|
| `relay_admin_share` | `[{device: signing key hex, link: invite link}]`: an invite for that own device |
| `relay_admin_done` | `[relay URL]`: the sending device is now an admin of these relays |

- A device linked to a relay asks it for an `invite` (empty label) for each other own device not
  yet known to be an admin **that is online now** (it said hello or answered one in the last 10
  minutes; an invite lives 15 minutes, so one for a device that is off would only expire), and
  sends it in `relay_admin_share`. Of the relay's admin devices online now, only the one with the
  lowest signing key asks, so one device invites, not all. It asks again for a device until
  that device says it is done, backing off: 15 minutes after an ask the relay refused, then 1, 2,
  4, 8, 16 and at most 24 hours after each invite sent. An invite another own device sent for a
  device counts as one sent here too, so admin devices don't each invite it. (Relays limit admin
  invites; see veasna-relay PROTOCOL.md "Limits".)
- A device takes only the entries for its own signing key. It redeems each invite with its own
  admin key and its device name as label, then sends `relay_admin_done`. An invite for a relay it
  is already linked to is answered `relay_admin_done` at once. An invite the relay refuses (used
  or expired) is dropped; one it couldn't send is tried again for up to 1 hour.
- The sender of either note counts as an admin of the relays named, so nobody invites it back.
- At most 32 entries are read from one note. Unlinking a relay on one device leaves the others
  linked.

### 9.8 Online, away and last seen

Relays whose mailbox features list `presence_beat` and `presence_status` (veasna-relay
PROTOCOL.md, "Online status") show a contact as **online**, **away** or **last seen**, also when
the person's device holds no session. Presence (§9.6) finds a path to dial; this only shows how
someone is.

```
→ register {…, visibility: "public" | "contacts" | "none"}        (§9.2; empty keeps the last)
→ beat {beat: {mailbox, device, state, seq, at_ms, sig}}           (in an own mailbox session)
← beat_ok {results: ["ok" | "ignored" | "refused"]}
      sig = Ed25519(device signing key, "veasna-presence-beat-v1\0" ‖ mailbox tag (32) ‖ device (32)
                    ‖ state (1: active 1, away 2, offline 3) ‖ seq (8 BE) ‖ at_ms (8 BE))
→ status {items: [{mailbox, at_ms, pass_pub, sig}] (≤ 64)}          (sig as a presence lookup, §9.6)
← status_list {items: [{mailbox, state: online | away | offline | recently, last_seen_ms}]}
```

- **Beats.** In each own mailbox session on a relay that offers `presence_beat`, a device sends
  `active` while the app is in use and `away` while it is in the background: at once when that
  changes, else every 5 minutes (active) or 15 minutes (away). A relay counts an active beat
  6 minutes and an away beat 32; a held session counts as online unless a beat says away. `seq`
  only grows (Lite uses the time in ms, kept above its last `seq`): the highest wins.
- **Goodbye.** When the app stops its network, it sends `offline` to each such relay in a short
  session of its own (all at once, 2 s in all, then it stops anyway) and sends no beat for a
  minute after it. The contact then sees "last seen just now" at once.
- **Who sees it.** The setting *Last seen & online*: Everybody (`public`), My contacts
  (`contacts`, the default: the asker signs with the pass we gave them, §9.1) or Nobody (`none`),
  sent in every `register`. Reciprocity: with Nobody, the app asks nobody and shows everyone as
  "last seen recently".
- **Asking.** Only for people on screen, at most once a minute per person, from their relay
  mailboxes (§9.3, at most 2); the better answer wins (online, away, offline with the later last
  seen, recently). `recently` means unknown or hidden: the relay gives it for a mailbox it doesn't
  know or a person who doesn't show us, so nobody learns whether a mailbox exists.
- **Limits.** Relays take 4 beats a minute per device (`offline` always) and only from devices
  that registered the mailbox there in the last 14 days; 120 status questions a minute per asker.
  Nothing loops: beats go one way, and an answer never starts a question.

Vector: `presence_beat`.

### 9.9 Ephemeral shake matching (cross-network)

Relays with the `shake` config switch enabled (**off by default**; `shake_mesh` is out of scope for
v1) let people who shake at roughly the same time (±10 s) in the same coarse area discover each
other across different networks without exposing their account, long-term device key, or precise
location.

- **Throwaway identity.** Each shake creates a fresh X25519 `session_pub` and a fresh **temporary
  iroh endpoint key**. Both are dropped when the shake ends. The device's normal endpoint is never
  used or mentioned on this connection. Real contact cards are exchanged only when both people tap
  Add (§6.6.4).
- **Relay-only before accept.** Until both people accept, traffic travels only through the relay so
  strangers never learn each other's IP address.
- **Exact 5-char geohash area.** `area` is opt-in and **required for a match**. It must be exactly
  5 lowercase geohash characters (`0123456789bcdefghjkmnpqrstuvwxyz`, roughly 5 km × 5 km). Relays
  refuse anything else and return only peers in the exact same cell (no `same_area` field).
- **Ownership signature.** The relay reads the temporary endpoint ID from the iroh TLS handshake
  (there is no `endpoint` field in `shake`). The temporary endpoint key signs:

```text
msg = "veasna-shake-v1\0"
      ‖ challenge (32 bytes, from relay welcome)
      ‖ session_pub (32 bytes, raw X25519 public key)
      ‖ at_ms (8 bytes, i64 BE)
      ‖ area_len (1 byte, always 5)
      ‖ area (5 ASCII bytes, lowercase geohash)
sig = Ed25519(temp_endpoint_sk, msg)
```

One live entry per temporary endpoint. A request may replace only an entry made by the same
endpoint; a `session_pub` already held by another endpoint is refused.

```text
→ shake {
    v: 1,
    at_ms: <i64 unix ms>,
    session_pub: <32-byte hex>,
    name: <string, ≤ 40 chars>,
    emoji: <string, ≤ 16 chars>,
    area: <exact 5-char lowercase geohash>,
    sig: <64-byte hex Ed25519 signature>
  }
→ shake_wait { wait_ms: <0..=10000> }
← shake_matches {
    at_ms: <server unix ms>,
    ttl_ms: 15000,
    peers: [{
      session_pub: <32-byte hex>,
      endpoint: <temporary iroh endpoint>,
      name: <string>,
      emoji: <string>,
      delta_ms: <signed ms relative to requester>
    }]
  }
```

- **Waiting & settling.** One `shake` is answered immediately with `shake_matches` (with
  `peers: []` if nobody has matched yet). The client may then send one `shake_wait` (up to 10 s,
  like `rdv_wait`), which is answered with `shake_matches` as soon as a peer matches, or with
  `peers: []` when `wait_ms` expires or the entry ends. Each match is sent once to each side, and
  receiving a match never triggers another `shake`.
- **Challenge source.** Relay `welcome` frames carry `challenge` only from version 2. `shake`
  requires a session with a `challenge`; a relay whose mailbox is off either omits `shake` from
  its features (answering `unsupported`) or enables `v >= 2` with a `challenge` for `shake`.
- **Channel & key verification.** Temporary endpoints talk over iroh using ALPN
  `imcloud/shake/1`, `Noise_XX_25519_ChaChaPoly_SHA256` with prologue `"Veasna Shake v1"` (separate
  from LAN Nearby), and §6.6.2 framing.
  - The peer with the lexicographically lower `session_pub` (compared as raw bytes) dials and is
    the Noise initiator (`I`); the other only answers (`R`).
  - The dialler must verify the responder's static key equals the `session_pub` from its match.
  - The responder must verify the caller's static key is one it was matched with.
  - Both close the connection immediately if the check fails.
- **4-emoji SAS check (commit-then-reveal).** Right after `Noise_XX` finishes with handshake hash
  `h` (32 bytes) and ordered static keys `pk_I`, `pk_R`, both sides draw a fresh 32-byte nonce
  (`r_I`, `r_R`) and exchange these JSON messages (§6.6.2 framing):

| Message | JSON |
|---|---|
| Commitment | `{"t":"shake_commit","c":"<32-byte hex>"}` |
| Reveal | `{"t":"shake_reveal","r":"<32-byte hex>"}` |
| Confirm | `{"t":"shake_ok"}` |

  1. Exchange `shake_commit` before revealing:
     `c_I = SHA-256("veasna-shake-commit-v1\0" ‖ "I" ‖ h ‖ pk_I ‖ pk_R ‖ r_I)`
     `c_R = SHA-256("veasna-shake-commit-v1\0" ‖ "R" ‖ h ‖ pk_I ‖ pk_R ‖ r_R)`
  2. Wait for the peer's `shake_commit`, then exchange `shake_reveal` and verify in constant time.
  3. Derive 4 emoji indices from §8's shared 64-emoji table:
     `sas = SHA-256("veasna-shake-sas-v1\0" ‖ h ‖ pk_I ‖ pk_R ‖ r_I ‖ r_R)[0..4]`, each byte mod 64.
  4. Each side displays the 4 emoji and sends `shake_ok` only when its user confirms.
  - **One attempt per connection.** On mismatch, timeout, or "no", close the connection and drop the
    match; retrying requires a new shake with new keys.
  - **No waves, messages, or cards** may be sent before both sides have sent and received
    `shake_ok`; anything received earlier must be refused.
- **Limits & hygiene.** Entries live 15 s in memory only and are never logged or written to disk.
  Proof of work is not used in v1. Relays enforce per-IP limits first, then per-connection and
  total caps; refused requests never consume a slot. When full, evict the oldest entries from the
  IPs holding the most. Strip control and Unicode bidi characters on both relay and client.
- **What this doesn't solve:**
  - Two people standing across a 5-char geohash grid line will not match in v1 (apps should suggest
    a contact link or pairing code when nobody is found).
  - A stranger in the same area shaking at the same moment can still appear in the list.
  - The relay briefly sees the IP address and rough area, and could correlate the temporary endpoint
    with a device's normal session by IP.
  - Relays with an allowlist refuse temporary endpoints, so this works only on open relays.
- **Compatibility.** Additive: new relay feature flag and frames. Older relays answer `unknown`,
  and older apps never send them.

Vector: `shake`.

## 10. Relays and the relay list

A relay is a **veasna-relay**: an iroh relay that keeps full iroh compatibility and adds extra
features. Lite uses relays from the signed list, plus relays the user adds. It comes with the newest
signed list built in, checked by the rules below like any other. Plain public iroh relays are the
**last resort**: Lite uses them only while it has no relay at all, or none of its relays works, and
goes back once one does. They keep no offline mail and serve no pairing slots.

**Signed relay list:**

```json
{ "v": 1, "key": "ed25519 pub hex", "list": "<JSON string, exactly as signed>", "sig": "hex" }
list = {"seq", "issued_at_ms", "expires_at_ms" (0 = never), "relays": [ {url, name, features?, endpoint?, dns?, rdv_slots?} ]}
sig  = Ed25519(key, "imcloud-relay-list-v1\0" ‖ list)
```

**Who signs it.** Only the project owner holds the signing key, and only the owner can add,
remove or reorder relays in the list. Official builds have the owner's public key built in. A fork
may build in its own key, but then it no longer follows the official list.

Accept a list only if **all** of these hold:
- `key` is built into the app
- the signature verifies
- `seq` is higher than the list in use
- it has not expired
- it is not dated more than a day ahead

Pass it on to every peer in `hello` and `hello_ok`. Fetch it from `https://<relay host>/relays.json`
every 6 hours. Vector: `relay_list`.

A relay's `url` may end in the iroh relay path, `/relay`. iroh adds that path itself, so a client
takes it off and connects to the base URL (`https://relay.example.org/relay` → `https://relay.example.org/`).
The first two relays with `relay_mailbox` and an `endpoint` are a device's own mailboxes (§9.2);
a pairing code's slot is served by the relay whose `rdv_slots` range (`"450-899"`) holds it.

| Feature | Meaning |
|---|---|
| `relay_mailbox` + `endpoint` | Secured mailbox on (§9) |
| `rendezvous` + `rdv_slots` | Pairing slots (§3.2, §8) |
| `dns` + `dns` URL | pkarr address lookup (§6.4) |
| `qad` | QUIC address discovery on UDP 7842 |

A relay advertises what it supports at `GET /imcloud/v1/caps`. The old path, `/imcloud/v1/caps`,
stays.

## 11. Limits

| Item | Limit |
|---|---|
| Envelope (serialized) | 64 KiB |
| Blob | 64 MiB (direct: 100 MiB frame) |
| Envelopes per `push` | 500 |
| Blobs per `push` | 64 |
| Contact request note | 200 characters |
| Certificates per card | 8 |
| Display name | 64 bytes |
| Relay mailboxes per account | 2 |
| Envelopes per mailbox `put` | 16, each ≤ 256 KiB |
| Endorsement reason | 80 characters, 240 bytes |
| `@@username` | 32 characters |
| Directory thumbnail | 128×128 WebP, 16 KiB |
| Relay file, open intros, request inbox | by level (§2.7.1) |
| Quick Drop control message | 32 MiB |
| Quick Drop offer | 100 000 items, 64 path levels |
| Nearby name / wave / message | 40 / 300 / 1 000 characters; JSON 16 KiB |
| Message text | 4 096 characters per envelope; longer texts are split (§4.5) |
| Media preview thumbnail (`thumb_b64`) | JPEG, long side 96 px, 4 096 bytes before base64 (§5.4) |
| Sticker file | static WebP, one side 512 px, 256 KiB (§5.6) |
| `group_invite` | one waiting per group; expires after 7 days (§4.8.8) |
| `device_caps` | 16 names, 32 characters each (§4.8.10) |
| Items per `own_pins` note | 200, and the envelope under 64 KiB (§7.4) |
| Items per `own_pins` snapshot answer | 2,000 (§7.4) |
| Pins shown per conversation | 100, the newest by `(clock, dev)` (§7.4) |

## 12. Time

Clocks drift. Cards dated more than **10 minutes** ahead are refused, and the beacon allows one
day either way. The
HLC (§4.1) keeps a device's own envelopes in order even when its clock steps back.

## 13. Changing this protocol

1. Open an issue labelled `protocol` that describes the change and the compatibility story.
2. Change this document and `test-vectors/` **first**, in the same pull request as the code.
3. Additive changes need an optional field, the one-field rule (§4.5), and must be ignored when
   unknown. They need no version bump.
4. Breaking changes need a new ALPN or a new `v`. Devices MUST keep speaking the old one for at
   least 12 months.
5. Add a line to the changelog below.

## Changelog

| Date | Change |
|---|---|
| 2026-12-21 | §2.6: badge bit 5 Early Bird (nokor-im/nokor, owner request), display only: it doesn't count as a badge for endorsing, points, `@@name` keeping; relays give it the badge mailbox limits. No new field. |
| 2026-12-21 | §4.8.7 admins and the owner (nokor-im/nokor #323, owner decisions 2026-12-21; replaces the same day's any-admin demote and takeover): one owner per managed group (`owner_hex`, else the earliest admin by `order_hex`); only the owner removes admins or takes them out; admins and the owner remove other members, make admins, rename; admins step down; the owner hands ownership to another admin; the owner leaving passes it to the successor, the last admin leaving to the earliest member. §4.8.7.1: an owner gone 30 days is replaced by the successor with signed votes from 2/3 of the other members, asked and voted by the apps themselves (`group_succession_ask`, `group_succession_vote`, `votes`); the replaced owner can claim the group back within 6 months, during which the new owner can't hand ownership on (`prev_owner_hex`, `succeeded_ms`). `displaced_hex` and take over / take back are gone. §4.8.7.2 unchanged in spirit (now over members, order, admins, owner and title). Optional fields only; no version bump. |
| 2026-12-21 | §4.8.7 admins v2 (nokor-im/nokor #323): any admin may demote another admin or step down as long as one admin is left; an admin may take another admin out of the group; a member may take over a managed group (the app waits 30 days of silence from every admin), and the displaced admins stay in charge until they take it back; every pair of events for one epoch is settled the same way everywhere (a change beats a plain rekey, then the lower sender root), judged against the state before the epoch, and the loser's device heals with one plain rekey (§4.8.7.2, generalising the claim tie); healing after a refusal only for an epoch above the one held, at most 3 healing rekeys per group in 24 h. §4.8.2 step 6 for the same epoch. §4.8.2 optional `displaced_hex`, read only by a device joining. §4.8.10 cap `group_admin_v2` and the gate for the new tools (admins count as supporting; members silent for 30 days are left out). One optional field, ignored by older apps; no version bump. Vector `groups_admins` (new `judge` cases and format). |
| 2026-12-20 | §4.8.7 (new) group admins and the rules for changing a group, with healing after a refusal; §4.8.8 invites; §4.8.9 leaving and removal (`group_removed`, in a kind-7 envelope like `group_devices`); §4.8.10 `device_caps`; §4.8.2 `admins_hex` in `group_event` and the receiving steps; §4.8.5 who may rotate; §4.8.6 apps with admins send `group_devices`; §11 rows. Optional fields that travel alone; no version bump. Vector `groups_admins` (veasna-core #71). |
| 2026-12-20 | §7.4 (new): personal pins on all of an account's devices. An `own_pins` own-device note (§7.1 sealing) carries items keyed by `(conv, author, target_id)` with `pinned`, `clock` and `dev`; the larger `(clock, dev)` wins, unpins stay as tombstones, items over 10 minutes ahead are ignored. Pins made on a device leave within about 3 s, one note per conversation; applying a note marks nothing. A device asks for a snapshot (`ask`) at most once a day, and answers an asking device at most once per 30 minutes (`snapshot`, `as_of`, ≤ 2,000 items); a snapshot is never answered. Local pins of older Lite builds convert once. §4.5 row, §11 rows, vector `own_pins`. Optional field that travels alone; no version bump (veasna-core#71). |
| 2026-12-20 | §5.6.3 (new): P2P sticker packs. The app makes any picture into a 512 px static WebP under 256 KiB; one of the creator's devices signs the pack document (`veasna-stpack-v1`, at most 64 KiB, 1–100 stickers, `version` going up) and hands it and its files to up to two of the person's mailbox relays that offer `stickers` (`stk_put`, `stk_file`); anyone reads `/stickers/p/<root>/<pack>` and `/stickers/f/<sha256>` over HTTPS. Relays sign a first-seen claim per file (`veasna-stclaim-v1`), so a copied picture shows its first publisher. Packs stay 30 days after their last use. `p2p:` stickers can now be sent (nokor-im/nokor #335). |
| 2026-12-20 | §5.6 (new): stickers. A `message` with `text` = the emoji and a `sticker` reference `{src, pack, id, sha256, size, w, h, emoji, kind}`; no bytes travel. Sources `builtin` (the shared `veasna-im/stickers` packs), `server:<host>` (a Nokor IM Main Server's public `/stickers/` files and packs, §5.6.2) and `p2p:<root>` (reserved, §5.6.3). The receiver checks every file against `size` and `sha256` wherever it came from, shows a fixed 160 pt box with the emoji until then, never in an album. §11 row. Older apps show the emoji as text (nokor-im/nokor #335). |
| 2026-12-20 | §5.4 (new): one media profile for every app (photos JPEG 85 at most 2048 px; video faststart MP4, H.264, short side at most 720 px, 30 fps, about 2 Mbit/s, keyframes every 2 s, AAC 96 kbit/s; voice AAC-LC mono about 32 kbit/s), the same numbers as Nokor IM; files sent as files keep their bytes and open in the system's app. Optional preview fields in `blob`: `width`, `height`, `duration_ms`, `thumb_b64` (JPEG, long side 96 px, 4 KiB), each ignored on its own when out of range; §11 row. §5.5 (new): play while downloading: chunks may be opened before the blob's hash is checked, parts are asked for in order, a seek may move a part to the front of the next `need`. No new frame; older apps show the file without a preview (veasna-desktop #44). |
| 2026-12-15 | §5.3 (new): files over 32 MiB go as 32 MiB parts, each under `HKDF(file_key, "imcloud-blob-part-v1" ‖ u32(i))`, listed in `blob.parts` (Nokor IM's protocol 79 format), so files have no size limit; parts resume. §6.2: `need` up to 4096 blobs, a 60 s stall timeout instead of a fixed total, `ack` only after every blob asked for. §9.4: a file's envelope that went to a relay mailbox stays queued for direct pushes until a push of it is acked, so the file follows. §4.5: a file message is reported delivered only with its whole file. No new frame or field; older Lite builds show a parted file as unavailable. |
| 2026-12-15 | §3.3: an unanswered request goes again: at once when the sender can be reached anew (it asked while offline), else after 1, 2, 4, 8, 16 h, then daily, for 30 days; a repeated request asks the receiver nothing new. No new field. |
| 2026-12-15 | §4.5: replies, edits, deletes and reactions name their message by its `random_id` (the three `*_target_id` fields as a decimal string), as Nokor IM sends them; receivers still accept an envelope id in `*_target_id` from earlier Lite builds. Found in a live Lite ↔ Nokor IM test (issue #58). No new field. |
| 2026-12-14 | §6.3: in the background a device sends no timed LAN or Quick Drop beacons and runs its round every 2 min, and beacons at once on coming back (battery). No wire change. |
| 2026-12-14 | §5.2 (new): albums, worked out by every app from the messages it has (image or video, same sender, ≤ 60 s apart, no caption or reply after the first, ≤ 10 items), as in Nokor IM. No wire change. |
| 2026-12-14 | §4.5: a text over 4,096 characters goes as several messages in order, cut at line breaks, as in Nokor IM; §11 row. §6.3: one LAN address per device, held 25 s (receiving only). §6.6.1: every Nearby beacon heard is answered by unicast, at most every 5 s per address, so devices that can't hear multicast (iOS without the entitlement) find each other. No new frame. |
| 2026-12-14 | §9.7.1: own-device relay admin invites back off (15 min after a refused ask, then 1, 2, 4 … at most 24 h) and an invite another own device sent counts, and only while the invited device is online, from the online admin device with the lowest key, instead of every admin device asking hourly for good. |
| 2026-12-13 | §3.6 (new): the Add box reads contact cards, relay admin invites and device links by prefix, never bare codes. §9.7.1 (new): relay admin access on every own device: `relay_admin_share` and `relay_admin_done` own notes, one admin key per device, retried hourly. |
| 2026-12-13 | §9.2: a relay's `mail` answer carries at most 768 KiB of envelopes, clients read up to the largest envelope plus 64 KiB and keep unacknowledged ids across sessions. §9.5: mailbox limits, and badge holders' larger quota (20,000 envelopes, 128 MiB; storage only). No new frame. |
| 2026-12-13 | §6.6 (new): Nearby chat on the LAN, the wire of Nokor IM's Nearby: beacon `INB1` on `239.255.73.77:49739`, Noise XX with a per-run session key and prologue `"Nokor Nearby v1"`, JSON cards and commands (`hi`, `wave`, `accept`, `msg`, `contact`, `bye`; answers `ok`, `busy`, `refused`), waves need accepting, Ignore / Block, spam limits, Add as contact by both. §11 limits. |
| 2026-12-13 | §6.5: Quick Drop is only between one account's own devices, as in Nokor IM: anyone else's offer is answered `accept:false` with the reason "Quick Drop only works between your own devices."; a failed check for a network reason is retried after 15 s. No wire change. |
| 2026-12-13 | §6.5: Lite has Quick Drop, and checks the Noise static key against the hello's certificate. |
| 2026-12-13 | §2.4.1: what Lite does: it attests itself with v2 and signs every envelope from its first start, never holds its own devices' mail, and pins the relay-list operator's ML-DSA key. |
| 2026-12-13 | §6.5 Quick Drop, as ImCloud / Nokor IM speaks it: the `IQD1` beacon and `IQDP` probe, LAN-only TCP, `len(u16)` Noise framing, the XX handshake on the device encryption key, the hybrid XXpsk3 + ML-KEM-768 variant and how a responder says it speaks it (`IMPQNX2-capable`), `hello` with its signature over the handshake hash, the control messages and how file bytes are framed. §2.4.1 ML-DSA-65: the root, device and operator keys, `pq_cert` v1/v2, `pq_device_claim`, `sender_pq_sig`, the relay list's `pq_key` / `pq_sig`, and ImCloud's pinning and hold rules. §1: ImCloud's calls need its server, so there is no P2P call format yet. Vectors `quick_drop` and `mldsa`, checked against ImCloud's own code. |
| 2026-12-13 | §4.8 P2P groups, as ImCloud / Nokor IM speak them: `group_uid` and the group mailbox tag, the `group_event` key hand-out (kind 7) and how it is received, group messages sealed once with the epoch key (`group_epoch`, `msg_key` HKDF, `\0ge` in the AAD and id), delivery without agents, members and rotation. Vector `groups`, opened by ImCloud's own code (the init event's body bytes match ImCloud's encoding). |
| 2026-12-13 | §4.8.6 `group_devices` (Lite): members' certificates and relays after each key hand-out, so members who aren't contacts reach each other. Lite groups: create (approved contacts, 50 at most), rotate for members and title, leave with a rotation without us, messages kept until their key arrives. The `groups` vector is now checked by `veasna-proto`. |
| 2026-12-13 | §2.4 post-quantum key wraps: the ML-KEM-768 key derived from each X25519 key, the 1 368-byte key record in `pq_key` notes, pinning, and the hybrid wrap of §4.3 (`ephemeral_pub` = X25519 key ‖ ML-KEM ciphertext). Vector `pq_wrap`. Checked live: ImCloud's loopback account switched to hybrid wraps once Lite published its record, and opened Lite's. ML-DSA signatures stay later. |
| 2026-12-13 | §5.1 voice messages: `voice_note` (length and 5-bit waveform) next to an audio blob, `voice_played` notes; `waveform` vector. Field names are Lite's own: ImCloud's public spec names none for P2P, so ImCloud apps show these as audio files. |
| 2026-12-12 | §9.6 dial relay URLs by their base: cut a final `/relay` (found live on n0/n1). |
| 2026-12-12 | §2.7.5 Lite now keeps name certs and witnesses, witnesses contacts' names (Verified and issuer keys), searches the member directory, hands in its directory profile, holds the task lease and recalculates. Vectors `witness_bob`, `dir_profile` checked from Rust. |
| 2026-12-12 | §9.6 presence: announce in own mailbox sessions (with `home`), look a contact up with their pass, own home relay first when it offers `presence_mesh`; §6.2 `hint.relays` and §3.1 card tag `0x03` carry two relays (home + second); §6.4 a failed dial asks presence. From veasna-relay's "Presence mesh" (ImCloud nokor #36, #37). Vector `presence_lookup`. |
| 2026-12-12 | §7.1 how an unblock reaches the other own devices: an all-false entry for 30 days; older blocking entries are ignored. |
| 2026-12-11 | §2.7.5 what Lite does for its holder: standing, endorsing (after the relay takes it, then the `endorsement` note) and picking a `@@name`, with `rep_pow` when asked. Endorsement and name records checked against the `reputation` vectors. |
| 2026-12-11 | §8 linking a new device: no longer a proposal. Two code forms (8 digits, QR link), the `link_request` / `link_grant` messages with `t`, the 4-emoji check and its table, no contact snapshot in the grant (it comes by §7.1), decline closes with `cancel`. Vectors `link`. |
| 2026-12-11 | §4.7 device announcements (plaintext `cert` / `revocation` envelopes, `conv_uid` = root); §7.1 written out: own conversation, account-sync key, merge rules; §9.2 the own-root pass and what isn't acknowledged. §7.2 which chats and when. Checked against an ImCloud device restored from the same 24 words (it got the whole history from Lite). Vectors `cert_announcement`, `account_sync_x25519_pub`. |
| 2026-12-11 | §4.5 read marks (`read_up_to_ms` compares with `hlc_ms`) and the notes new contacts send each other; §2.7.5 what Lite reads from the relays. |
| 2026-12-11 | §6.4 pkarr publishes the home relay only; it finds contacts whose card has no device hint. |
| 2026-12-11 | §3.2 pairing through relay slots step by step; §10 `/relay` URL path, mailbox and slot choice from the list. |
| 2026-12-11 | §9 written out from veasna-relay's protocol: passes are HKDF-derived from the root seed (not random), the session and frame fields, `ack` rides on `fetch`; `mailbox` vector. |
| 2026-12-11 | §6.4 close the old connections of a device that dials in from a new address (it restarted). Found while sending the first file from Lite to ImCloud. |
| 2026-12-11 | §3.3 a request from an approved root is answered with a fresh accept; §6.4 dial back the address a device dialed in from; §4.5 `delivery_report` fields explained. Found by the first Lite ↔ ImCloud P2P test. |
| 2026-12-11 | §3.1 card vectors (`cards`). |
| 2026-12-11 | §6.2 / §7.2 frame fields written out exactly: the blob frame carries the hash as 64 hex characters (not 32 bytes), `relay_list` is a JSON string, `ack.accepted` is a count, the dialer pipelines `hello` + `push`; `frames` vector. §2.6: removed a leftover sentence (the newest certificate decides, not the OR of all). |
| 2026-12-10 | §7.3 same-LAN direct path between own devices (`net_hint`), and the privacy rule for private addresses in cards and hints. |
| 2026-12-10 | §4.6 profile: name, picture (≤ 512 KB, metadata stripped), reserved `username`; `parts` noted in §5. |
| 2026-12-10 | §2.7 reputation, `@@usernames` and member directory (locked; ImCloud Issue #444) with vectors; §2.6 also trusts the owner's backup issuer key. |
| 2026-12-10 | §9.5 how long relay mail waits: 30 days unfetched; late copies of collected mail answered `duplicate` for 7 days. |
| 2026-12-10 | §2.6 badge bits 3–4 (Verified and Official checks), display order, monthly re-announce, second vector. |
| 2026-12-10 | §2.6 honour badges (`veasna-honour-v1`) with a test vector. |
| 2026-12-10 | Draft 0.2: full card layouts, pairing, vectors, link proposal (§8), PQ deferred (§2.4). |
| 2026-12-10 | Draft 0.1: first outline. |
