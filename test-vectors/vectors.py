"""Test vectors for the Veasna P2P protocol, computed from PROTOCOL.md alone.

Run: python vectors.py > vectors.json
Needs: cryptography (pip install cryptography)
"""
import hashlib, hmac, json, struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization

RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw
H = lambda *parts: hashlib.sha256(b"".join(parts)).digest()
be8 = lambda v: struct.pack(">q", v)
ube8 = lambda v: struct.pack(">Q", v)


def ed_pub(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(*RAW)


def ed_sign(seed, msg):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def x_pub(sk):
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(*RAW)


def x_dh(sk, pub):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pub))


def hkdf(salt, ikm, info, n=32):
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)


def groups(b):
    h = b.hex().upper()
    return "-".join(h[i:i + 4] for i in range(0, len(h), 4))


# §2.2 / §2.3
def cert(root_seed, sign_pub, enc_pub, seq, issued, expires):
    body = b"imcloud-dcert-v1" + ed_pub(root_seed) + sign_pub + enc_pub + ube8(seq) + be8(issued) + be8(expires)
    return body + ed_sign(root_seed, body)


def revocation(root_seed, revoked_sign_pub, seq, at):
    body = b"imcloud-drevk-v1" + ed_pub(root_seed) + revoked_sign_pub + ube8(seq) + be8(at)
    return body + ed_sign(root_seed, body)


# §2.5
def dm_uid(a, b):
    lo, hi = sorted([a, b])
    return H(b"imcloud-dm-v1\0", lo, hi)


def mailbox(root):
    return H(b"imcloud-mailbox-v1\0", root)


def chat_id(conv):
    d = H(b"imcloud-p2p-dm-v1\0", conv)
    return 1_200_000_000_000_000 + struct.unpack(">Q", d[:8])[0] % 100_000_000_000_000


# §4
KIND = {"message": 1, "edit": 2, "delete": 3, "reaction": 4, "group_event": 7}


def seal(kind, conv, mbox, hlc, rid, exp, sign_seed, cert_raw, body_json, cek, pnonce, wraps):
    tag = bytes([KIND[kind]])
    sig_input = b"imcloud-env-sig-v1\0" + tag + conv + mbox + be8(hlc) + be8(rid) + body_json
    sig = ed_sign(sign_seed, sig_input)
    inner = ('{"sender_cert":"%s","sender_sig":"%s","body":' % (cert_raw.hex(), sig.hex())).encode() + body_json + b"}"
    aad = b"imcloud-env-v1\0" + tag + conv + mbox + be8(hlc) + be8(rid) + be8(exp)
    ct = ChaCha20Poly1305(cek).encrypt(pnonce, inner, aad)
    recipients = []
    for enc_pub, eph_sk, wnonce in wraps:
        eph_pub = x_pub(eph_sk)
        kek = hkdf(b"imcloud-env-wrap-v1", x_dh(eph_sk, enc_pub), eph_pub + enc_pub)
        enc_id = H(enc_pub)[:8]
        wrapped = ChaCha20Poly1305(kek).encrypt(wnonce, cek, conv + mbox + enc_id)
        recipients.append({"device_enc_id": enc_id.hex(), "ephemeral_pub": eph_pub.hex(),
                           "nonce": wnonce.hex(), "wrapped_cek": wrapped.hex()})
    env = {"v": 1, "id": "", "kind": kind, "conv_uid": conv.hex(), "mailbox_tag": mbox.hex(),
           "hlc_ms": hlc, "random_id": rid, "expires_at_ms": exp, "recipients": recipients,
           "payload_nonce": pnonce.hex(), "ciphertext": ct.hex()}
    env["id"] = H(b"imcloud-env-id-v1\0", bytes([1]), tag, env["conv_uid"].encode(), b"\0",
                  env["mailbox_tag"].encode(), b"\0", be8(hlc), be8(rid), be8(exp),
                  env["payload_nonce"].encode(), b"\0", env["ciphertext"].encode()).hex()
    return env, sig_input, sig



# §4.8: groups
def group_mailbox(group_uid):
    return H(b"imcloud-group-mbox-v1\0", group_uid)


def group_msg_key(group_key, group_uid, epoch, pnonce):
    return hkdf(pnonce, group_key, b"imcloud-grp-msg-v1\0" + group_uid + ube8(epoch))


def seal_group(kind, group_uid, epoch, group_key, hlc, rid, exp, sign_seed, cert_raw, body_json, pnonce):
    tag = bytes([KIND[kind]])
    mbox = group_mailbox(group_uid)
    sig_input = b"imcloud-env-sig-v1\0" + tag + group_uid + mbox + be8(hlc) + be8(rid) + body_json
    sig = ed_sign(sign_seed, sig_input)
    inner = ('{"sender_cert":"%s","sender_sig":"%s","body":' % (cert_raw.hex(), sig.hex())).encode() + body_json + b"}"
    ge = b"\0ge" + ube8(epoch)
    aad = b"imcloud-env-v1\0" + tag + group_uid + mbox + be8(hlc) + be8(rid) + be8(exp) + ge
    key = group_msg_key(group_key, group_uid, epoch, pnonce)
    ct = ChaCha20Poly1305(key).encrypt(pnonce, inner, aad)
    env = {"v": 1, "id": "", "kind": kind, "conv_uid": group_uid.hex(), "mailbox_tag": mbox.hex(),
           "hlc_ms": hlc, "random_id": rid, "expires_at_ms": exp, "group_epoch": epoch,
           "payload_nonce": pnonce.hex(), "ciphertext": ct.hex()}
    env["id"] = H(b"imcloud-env-id-v1\0", bytes([1]), tag, env["conv_uid"].encode(), b"\0",
                  env["mailbox_tag"].encode(), b"\0", be8(hlc), be8(rid), be8(exp),
                  env["payload_nonce"].encode(), b"\0", env["ciphertext"].encode(), ge).hex()
    return env, key, aad

LINK_EMOJI = [
    ("🐶", "dog"),
    ("🐱", "cat"),
    ("🦁", "lion"),
    ("🐴", "horse"),
    ("🦄", "unicorn"),
    ("🐷", "pig"),
    ("🐘", "elephant"),
    ("🐰", "rabbit"),
    ("🐼", "panda"),
    ("🐔", "chicken"),
    ("🐧", "penguin"),
    ("🐢", "turtle"),
    ("🐟", "fish"),
    ("🐙", "octopus"),
    ("🦋", "butterfly"),
    ("🐝", "bee"),
    ("🦀", "crab"),
    ("🦉", "owl"),
    ("🐸", "frog"),
    ("🦊", "fox"),
    ("🐻", "bear"),
    ("🌷", "tulip"),
    ("🌳", "tree"),
    ("🌵", "cactus"),
    ("🍄", "mushroom"),
    ("🌏", "globe"),
    ("🌙", "moon"),
    ("⭐", "star"),
    ("🔥", "fire"),
    ("🌈", "rainbow"),
    ("🍌", "banana"),
    ("🍎", "apple"),
    ("🍓", "strawberry"),
    ("🍇", "grapes"),
    ("🍋", "lemon"),
    ("🥕", "carrot"),
    ("🌽", "corn"),
    ("🍕", "pizza"),
    ("🎂", "cake"),
    ("🤖", "robot"),
    ("🎩", "hat"),
    ("👓", "glasses"),
    ("🔧", "wrench"),
    ("🔨", "hammer"),
    ("👍", "thumbs up"),
    ("⌛", "hourglass"),
    ("⏰", "alarm clock"),
    ("🎁", "gift"),
    ("💡", "light bulb"),
    ("📕", "book"),
    ("📎", "paperclip"),
    ("🔒", "lock"),
    ("🔑", "key"),
    ("🏁", "flag"),
    ("🚂", "train"),
    ("🚲", "bicycle"),
    ("🚀", "rocket"),
    ("🏆", "trophy"),
    ("⚽", "ball"),
    ("🎸", "guitar"),
    ("🎺", "trumpet"),
    ("🔔", "bell"),
    ("⚓", "anchor"),
    ("🎧", "headphones"),
]


# §8: linking a new device
def link_vectors():
    import base64
    k = bytes([0x5a]) * 32
    d = H(b"veasna-link-v1 sas", k)
    sas = [b % 64 for b in d[:4]]
    slot, secret, relay = 482, bytes([0x11]) * 32, bytes([0x22]) * 32
    qr = bytes([1]) + slot.to_bytes(2, "big") + secret + relay
    return {
        "input": "SPAKE2 key 0x5a x 32; QR: slot 482, secret 0x11 x 32, relay endpoint 0x22 x 32",
        "sas_indexes": sas,
        "sas_emoji": " ".join(LINK_EMOJI[i][0] for i in sas),
        "qr_link": "veasna://link/" + base64.urlsafe_b64encode(qr).decode().rstrip("="),
        "qr_password": secret.hex(),
        "digits_password": "51973 (for the code 482 51973)",
        "emoji": [[e, n] for e, n in LINK_EMOJI],
    }


# §4.7: a plaintext device announcement (no recipients, no nonce, conv_uid = root)
def cert_announcement(root, cert_raw, t0):
    conv, mbox, hlc = root.hex(), mailbox(root).hex(), t0
    ct = cert_raw.hex()
    env_id = H(b"imcloud-env-id-v1\0", bytes([1, 5]), conv.encode(), b"\0", mbox.encode(), b"\0",
               be8(hlc), be8(0), be8(0), b"", b"\0", ct.encode()).hex()
    env = {"v": 1, "id": env_id, "kind": "cert", "conv_uid": conv, "mailbox_tag": mbox, "hlc_ms": hlc,
           "random_id": 0, "expires_at_ms": 0, "ciphertext": ct}
    return {"_note": "PROTOCOL 4.7: Alice's device certificate announced to her own mailbox at T0", "id": env_id,
            "json": json.dumps(env, separators=(",", ":"))}


# §3.1
def card_v1(name, certs, hints, signer_seed, issued):
    ext = b""
    for dev, relay, addrs in hints:
        v = dev + bytes([len(relay)]) + relay.encode() + bytes([len(addrs)])
        for a in addrs:
            v += bytes([len(a)]) + a.encode()
        ext += b"\x02" + struct.pack(">H", len(v)) + v
    root = certs[0][16:48]
    b = (b"ICC1" + root + be8(issued) + bytes([len(name.encode())]) + name.encode() + bytes([len(certs)])
         + b"".join(certs) + struct.pack(">H", len(ext)) + ext + ed_pub(signer_seed))
    return b + ed_sign(signer_seed, b"ImCloud-ContactCard-v1\0" + b)


def varint(v):
    out = b""
    while True:
        byte, v = v & 0x7F, v >> 7
        if v == 0:
            return out + bytes([byte])
        out += bytes([byte | 0x80])


def card_v2(name, cert_raw, sign_seed, card_s, relay, addrs, relays=()):
    issued = struct.unpack(">q", cert_raw[120:128])[0]
    expires = struct.unpack(">q", cert_raw[128:136])[0]
    d = expires - issued
    e = 0 if expires == 0 else ((d << 1) ^ (d >> 63)) + 1
    b = (b"\x02" + cert_raw[16:112] + varint(struct.unpack(">Q", cert_raw[112:120])[0]) + varint(issued)
         + varint(e) + cert_raw[136:200] + varint(card_s) + bytes([len(name.encode())]) + name.encode())
    flags, rest = 0, relay
    if rest.startswith("https://"):
        flags, rest = flags | 1, rest[8:]
    elif rest.startswith("http://"):
        flags, rest = flags | 2, rest[7:]
    if rest.endswith("/"):
        flags, rest = flags | 4, rest[:-1]
    v = bytes([flags, len(rest)]) + rest.encode() + bytes([len(addrs)])
    for ip, port in addrs:
        v += (b"\x04" if len(ip) == 4 else b"\x06") + ip + struct.pack(">H", port)
    ext = b"\x02" + varint(len(v)) + v
    if relays:  # tag 0x03, device relays (§3.1)
        r = cert_raw[48:80] + bytes([len(relays)])
        for u in relays:
            r += bytes([len(u.encode())]) + u.encode()
        ext += b"\x03" + varint(len(r)) + r
    b += varint(len(ext)) + ext
    return b + ed_sign(sign_seed, b"ImCloud-ContactCard-v2\0" + b)


# §6.2
def frame(ftype, payload):
    return bytes([ftype]) + struct.pack(">I", len(payload)) + payload


def json_frame(obj):
    return frame(1, json.dumps(obj, separators=(",", ":")).encode())


def blob_frame(blob_bytes):
    return frame(2, hashlib.sha256(blob_bytes).hexdigest().encode() + blob_bytes)


# §5
def blob(plain, key):
    c = ChaCha20Poly1305(key)
    total = len(plain)
    chunks = [plain[i:i + 65536] for i in range(0, total, 65536)] or [b""]
    out = b"ICBL" + ube8(total)
    for i, ch in enumerate(chunks):
        nonce = b"\0" * 4 + ube8(i)
        aad = b"imcloud-blob-v1\0" + ube8(total) + ube8(i) + bytes([1 if i == len(chunks) - 1 else 0])
        out += c.encrypt(nonce, ch, aad)
    return out


def reputation():
    """§2.7: every reputation record, built from the layouts alone."""
    owner, alice_s, relay, bob_s = b"\x55" * 32, b"\x22" * 32, b"\x33" * 32, b"\x44" * 32
    alice, bob = ed_pub(alice_s), ed_pub(bob_s)
    t, ttl = 1765000000000, 30 * 86400000
    text = lambda s: bytes([len(s.encode())]) + s.encode()
    signed = lambda seed, body: body + ed_sign(seed, body)
    u16, u32 = (lambda v: struct.pack(">H", v)), (lambda v: struct.pack(">I", v))
    req = ed_sign(alice_s, b"veasna-name-req-v1" + alice + text("sok77") + u16(1) + b"\x01")
    nc = signed(relay, b"veasna-name-v1" + alice + text("sok77") + u16(1) + b"\x01" + b"\x01" + ube8(t) + req + ed_pub(relay))
    letters, digits = b"abcdefghjkmnpqrstuvwxyz", b"23456789"
    rnd = [7, 1, 2, 3, 4, 5, 6, 7, 8, 9]
    at = 1 + rnd[0] % 9
    auto = bytes(letters[r % 23] if i == 0 else digits[r % 8] if i == at else (letters + digits)[r % 31]
                 for i, r in enumerate(rnd)).decode()
    fold = lambda n: "".join({"0": "o", "1": "l", "i": "l", "5": "s"}.get(c, c)
                             for c in n.lower().replace("_", "").replace("rn", "m"))
    return {
        "input": "seeds: owner 55 x 32, alice 22 x 32, relay 33 x 32, bob 44 x 32; t = 1765000000000",
        "owner_pub": ed_pub(owner).hex(), "alice_pub": alice.hex(), "relay_pub": ed_pub(relay).hex(), "bob_pub": bob.hex(),
        "endorsement_bob_to_alice": signed(bob_s, b"veasna-endorse-v1" + bob + alice + ube8(t) + text("met in person")).hex(),
        "points_250": signed(owner, b"veasna-points-v1" + alice + u32(250) + ube8(7) + ube8(t) + ed_pub(owner)).hex(),
        "flag_set": signed(owner, b"veasna-flag-v1" + alice + b"\x01" + ube8(8) + ube8(t) + ed_pub(owner)).hex(),
        "name_request_sig": req.hex(),
        "name_cert_sok77": nc.hex(),
        "name_cert_sha256": H(nc).hex(),
        "auto_name_from_bytes_07_01_to_09": auto,
        "name_cert_auto": signed(relay, b"veasna-name-v1" + alice + text(auto) + u16(0) + b"\x00\x00" + ube8(t) + bytes(64) + ed_pub(relay)).hex(),
        "witness_bob": signed(bob_s, b"veasna-name-witness-v1" + H(nc) + bob + ube8(t)).hex(),
        "name_revoke": signed(owner, b"veasna-name-revoke-v1" + alice + text("sok77") + ube8(t) + ed_pub(owner)).hex(),
        "identity_move": signed(owner, b"veasna-identity-move-v1" + alice + bob + ube8(t) + ed_pub(owner)).hex(),
        "score_stamp": signed(relay, b"veasna-score-v1" + alice + u32(105) + b"\x01" + u32(0) + u32(3) + text("sok77") + ube8(t) + ube8(t + ttl) + ed_pub(relay)).hex(),
        "dir_profile": signed(alice_s, b"veasna-dirprofile-v1" + alice + b"\x01" + text("Sokha") + b"\x09" * 32 + ube8(t)).hex(),
        "fold_s0k_77": fold("s0k_77"),
        "scores": {f"B={b},N={n}": score(0, b, n) for b, n in [(0, 80), (0, 500), (25, 80), (25, 200), (25, 1000), (10, 1000), (400, 1000), (900, 0)]},
    }


def score(base, b, n, grants=0, flagged=False):
    """§2.7.1 score formula."""
    earned = 0 if flagged else (b + min(n, 80) if b + min(n, 80) < 100 else max(b, min(b + n, 300)))
    return base + min(500, earned) + grants


def pq_vectors():
    """Hybrid key wrap (§2.4, §4.3). The ML-KEM ciphertext is fixed bytes, not a real
    encapsulation: ML-KEM's implicit rejection still gives a fixed shared secret, so the
    vector checks the key derivation, decapsulation, KEK and wrap without a random step."""
    from cryptography.hazmat.primitives.asymmetric import mlkem
    rx_sk = bytes([0x21] * 32)
    rx_pub = x_pub(rx_sk)
    seed = hkdf(b"imcloud-mlkem-seed-v1", rx_sk, rx_pub, 64)
    dk = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
    ek = dk.public_key().public_bytes_raw()
    ct = b"".join(H(b"veasna-pq-vector-ct", bytes([i])) for i in range(34))[:1088]
    ss_pq = dk.decapsulate(ct)
    eph_sk = bytes([0x22] * 32)
    eph_pub = x_pub(eph_sk)
    ss_ec = x_dh(eph_sk, rx_pub)
    kek = hkdf(H(b"imcloud-wrap-pq-v1", eph_pub, rx_pub, ct), ss_pq + ss_ec, b"imcloud-wrap-pq-v1")
    conv, mbox = bytes([0x31] * 32), bytes([0x32] * 32)
    enc_id = H(rx_pub)[:8]
    cek, nonce = bytes([0x33] * 32), bytes([0x34] * 12)
    wrapped = ChaCha20Poly1305(kek).encrypt(nonce, cek, conv + mbox + enc_id)
    return {
        "input": {
            "recipient_x25519_sk": rx_sk.hex(),
            "ephemeral_sk": eph_sk.hex(),
            "conv_uid": conv.hex(),
            "mailbox_tag": mbox.hex(),
            "cek": cek.hex(),
            "nonce": nonce.hex(),
        },
        "mlkem_ek_sha256": H(ek).hex(),
        "ss_pq": ss_pq.hex(),
        "kek": kek.hex(),
        "recipient": {
            "device_enc_id": enc_id.hex(),
            "ephemeral_pub": (eph_pub + ct).hex(),
            "nonce": nonce.hex(),
            "wrapped_cek": wrapped.hex(),
        },
    }


def pack_waveform(samples):
    v = 0
    for i, x in enumerate(samples[:100]):
        v |= (min(x, 31) & 31) << (5 * i)
    return v.to_bytes(63, "little")


def media_preview_vectors():
    """§5.4 preview fields in `blob`, and §5.5 where a byte of a file is."""
    import base64
    thumb = bytes([0xFF, 0xD8, 0xFF, 0xE0]) + b"\x42" * 28
    good = {"sha256_hex": "ab" * 32, "size": 3_000_000, "mime_type": "video/mp4",
            "file_name": "video.mp4", "file_key_hex": "01" * 32,
            "width": 1280, "height": 720, "duration_ms": 12345,
            "thumb_b64": base64.b64encode(thumb).decode()}
    bad = dict(good, width=0, height=16385, duration_ms="long",
               thumb_b64=base64.b64encode(b"\x89PNG\r\n\x1a\n").decode())
    part, chunk = 32 * 1024 * 1024, 65536
    size = 3 * part + 10
    spots = []
    for off in [0, 65537, 2 * part + 3 * chunk + 5, size - 1]:
        p, q = (0, off) if size <= part else (off // part, off % part)
        k = q // chunk
        spots.append({"offset": off, "part": p, "chunk": k, "within": q % chunk,
                      "sealed_at": 12 + k * (chunk + 16)})
    return {
        "blob_good": good,
        "expect_good": {"width": 1280, "height": 720, "duration_ms": 12345, "thumb_hex": thumb.hex()},
        "blob_bad": bad,
        "expect_bad": {},
        "file_size": size,
        "spots": spots,
    }


def sticker_vectors():
    """§5.6 a sticker reference: a good one with its file, and references a receiver refuses."""
    import struct
    w, h = 512, 512
    bits = (w - 1) | ((h - 1) << 14) | (1 << 28)
    vp8l = bytes([0x2F]) + struct.pack("<I", bits) + b"\x00" * 5
    file = b"RIFF" + struct.pack("<I", 4 + 8 + len(vp8l)) + b"WEBPVP8L" + struct.pack("<I", len(vp8l)) + vp8l
    good = {"src": "builtin", "pack": "fluent3d", "id": "fire", "sha256": hashlib.sha256(file).hexdigest(),
            "size": len(file), "w": w, "h": h, "emoji": "\U0001F525", "kind": "webp"}
    body = {"text": good["emoji"], "p2p_only": True, "sticker": good}
    bad = [dict(good, src="ftp:x"), dict(good, pack="../x"), dict(good, sha256="AB" * 32),
           dict(good, size=256 * 1024 + 1), dict(good, w=256, h=256), dict(good, kind="tgs"),
           dict(good, emoji=""), dict(good, src="server:a/b"), dict(good, relays=["https://r.example.org"])]
    server = dict(good, src="server:im.example.org")
    return {
        "file_hex": file.hex(),
        "body_json": json.dumps(body, ensure_ascii=False, separators=(",", ":")),
        "good": good,
        "server": server,
        "server_url": "https://im.example.org/stickers/f/" + good["sha256"],
        "bad": bad,
    }


def groups_vectors(T0, a_root, a_sign, a_cert, b_root, b_enc):
    DAY = 86_400_000
    A, B = ed_pub(a_root), ed_pub(b_root)
    guid, gkey = b"\x61" * 32, b"\x62" * 32
    members = sorted([A.hex(), B.hex()])
    ev_body = ('{"text":"","group_event":{"action":"init","group_uid_hex":"%s","title":"Spec group","epoch":1,'
               '"group_key_hex":"%s","member_root_pubs_hex":["%s","%s"]},"sender_name":"Alice"}'
               % (guid.hex(), gkey.hex(), members[0], members[1])).encode()
    ev, ev_sig_input, _ = seal("group_event", guid, mailbox(B), T0 + 200, 0, 0, a_sign, a_cert, ev_body,
                               b"\x64" * 32, b"\x65" * 12, [(x_pub(b_enc), b"\x66" * 32, b"\x67" * 12)])
    msg_body = b'{"text":"Hello group","p2p_only":true,"sender_name":"Alice"}'
    hlc = T0 + 300
    env, key, aad = seal_group("message", guid, 1, gkey, hlc, 77, hlc + 30 * DAY, a_sign, a_cert, msg_body, b"\x63" * 12)
    return {
        "input": "group_uid 61 x 32, epoch 1 key 62 x 32; alice creates the group with bob, then sends a message (payload_nonce 63 x 12); the init event to bob uses CEK 64 x 32, nonce 65 x 12, ephemeral key 66 x 32, wrap nonce 67 x 12",
        "group_mailbox_tag": group_mailbox(guid).hex(),
        "init_event": {"body_json": ev_body.decode(), "envelope": ev},
        "message": {"body_json": msg_body.decode(), "msg_key": key.hex(), "aad_hex": aad.hex(), "envelope": env},
    }


# ---------------------------------------------------------------- group admins (§4.8.7–§4.8.10)

WINDOW = 183 * 86_400_000   # §4.8.7.1: claim back / hand on, 6 months
VOTE_AGE = 14 * 86_400_000


def tidy(st):
    m = sorted(set(st["members"]))
    order = []
    for x in st.get("order", []) + m:
        if x in m and x not in order:
            order.append(x)
    a = [x for x in sorted(set(st["admins"])) if x in m]
    owner = st.get("owner")
    if owner not in a:
        owner = next((x for x in order if x in a), None)
    sc = st.get("succession")
    if sc and (sc["prev_owner"] not in m or sc["prev_owner"] == owner):
        sc = None
    return {"members": m, "order": order, "admins": a, "owner": owner, "title": st["title"], "succession": sc}


def earliest(st, among, but=None):
    return next((x for x in st["order"] if x in among and x != but), None)


def successor(st):
    o = st["owner"]
    return earliest(st, st["admins"], o) or earliest(st, st["members"], o)


def rules(h, ev):
    """§4.8.7, the rows, written from the text: (state, kind) or None (refused)."""
    h = tidy(h)
    hlc = ev["hlc_ms"]
    if h["succession"] and hlc - h["succession"]["at_ms"] >= WINDOW:
        h = dict(h, succession=None)
    s = ev["sender"]
    if s not in h["members"]:
        return None
    members = sorted(set(ev["members"]))
    kept = [x for x in h["order"] if x in members]
    if ev.get("order") is not None:
        g = [x for x in ev["order"] if x in members]
        if [x for x in g if x in h["members"]] != kept:
            return None
        order = kept + [x for x in g if x not in h["members"]]
    else:
        order = kept + [x for x in members if x not in h["members"]]
    given = None if ev.get("admins") is None else [a for a in sorted(set(ev["admins"])) if a in members]
    same_m = members == h["members"]
    same_t = ev["title"] == "" or ev["title"] == h["title"]
    title = h["title"] if ev["title"] == "" else ev["title"]
    base = {"members": members, "order": order, "admins": [], "owner": None, "title": title, "succession": None}

    def changed(st):
        st = tidy(st)
        return st, ("rekey" if st == h else "change")

    if not h["admins"]:
        if same_m and same_t and given == [s]:
            return tidy(dict(h, admins=[s], owner=s)), "claim"
        return changed(base)
    owner = h["owner"]
    if ev.get("owner") is not None and ev["owner"] not in members:
        return None
    minus = lambda l: [x for x in l if x != s]
    # Leaving.
    if same_t and members == minus(h["members"]):
        if not members:
            st = tidy(base)
        elif s == owner:
            succ = successor(h)
            st = tidy(dict(base, admins=sorted(set(minus(h["admins"]) + [succ])), owner=succ, succession=h["succession"]))
        else:
            st = tidy(dict(base, admins=minus(h["admins"]), owner=owner, succession=h["succession"]))
        if (given is not None and given != st["admins"]) or (ev.get("owner") is not None and ev["owner"] != st["owner"]):
            return None
        return changed(st)
    admins = given if given is not None else [a for a in h["admins"] if a in members]
    nowner = ev.get("owner") if ev.get("owner") in admins else (owner if owner in admins else None)
    nxt = tidy(dict(base, admins=admins, owner=nowner, succession=h["succession"]))
    if ev.get("owner") is not None and ev["owner"] not in nxt["admins"]:
        return None
    # The members replace an owner who is gone (§4.8.7.1).
    v = ev.get("votes")
    if v is not None and s != owner and ev.get("owner") is not None:
        succ = successor(h)
        need = -(-2 * (len(h["members"]) - 1) // 3)
        ok = (s == succ and v["owner"] == owner and v["successor"] == succ and ev["owner"] == succ and same_m
              and same_t and nxt["admins"] == sorted(set(h["admins"] + [succ])) and nxt["order"] == h["order"]
              and all(r in h["members"] and r != owner for r in v["voters"]) and len(set(v["voters"])) >= need
              and v["at_ms"] <= hlc and hlc - v["at_ms"] <= VOTE_AGE)
        if not ok:
            return None
        return dict(nxt, succession={"prev_owner": owner, "at_ms": hlc}), "succession"
    sc = h["succession"]
    if sc and s == sc["prev_owner"] and ev.get("owner") == s:
        ok = (same_m and same_t and nxt["admins"] == sorted(set(h["admins"] + [s])) and nxt["order"] == h["order"]
              and nxt["owner"] == s)
        return (tidy(dict(nxt, succession=None)), "claim_back") if ok else None
    if s == owner:
        hands = nxt["owner"] != owner
        if hands and (ev.get("owner") is None or sc):
            return None
        if not hands and owner not in nxt["admins"]:
            return None
        if sc and sc["prev_owner"] not in nxt["admins"]:
            return None
        return changed(nxt)
    if s in h["admins"]:
        keeps = all(a == s or (a in nxt["admins"] and a in nxt["members"]) for a in h["admins"])
        if nxt["owner"] == owner and keeps and s in nxt["members"]:
            return changed(nxt)
        return None
    if nxt == h:
        return h, "rekey"
    return None


def judge(held, ev):
    """§4.8.7 and §4.8.7.2: "refuse", "key_only", "lost" or {"accept": {state, kind, replaces}}."""
    if held is None:
        st = tidy({"members": ev["members"], "order": ev.get("order") or [], "admins": ev.get("admins") or [],
                   "owner": ev.get("owner"), "title": ev["title"], "succession": None})
        return {"accept": {"state": st, "kind": "change", "replaces": False}}
    if ev["epoch"] < held["epoch"]:
        return "key_only"
    if ev["epoch"] > held["epoch"]:
        r = rules(held["state"], ev)
        return {"accept": {"state": r[0], "kind": r[1], "replaces": False}} if r else "refuse"
    before, by = held.get("before"), held.get("by")
    if before is None or by is None:
        return "key_only"
    if ev["sender"] == by:
        return "key_only"
    r = rules(before, ev)
    if r is None:
        return "lost"
    held_kind = "rekey" if tidy(held["state"]) == tidy(before) else "change"
    a_ch, b_ch = r[1] != "rekey", held_kind != "rekey"
    win = a_ch if a_ch != b_ch else ev["sender"] < by
    if win:
        return {"accept": {"state": r[0], "kind": r[1], "replaces": True}}
    return "key_only" if r[1] == "rekey" else "lost"


def group_admin_vectors():
    A, B, C, D, X = "a1" * 32, "b2" * 32, "c3" * 32, "d4" * 32, "e9" * 32
    T = 1_800_000_000_000
    abcd = [A, B, C, D]
    def st(admins, owner=None, order=abcd, title="Trip", succession=None):
        return tidy({"members": order, "order": order, "admins": admins, "owner": owner, "title": title,
                     "succession": succession})
    def held(admins, owner=None, epoch=3, by=None, before=None, order=abcd, title="Trip", succession=None):
        return {"epoch": epoch, "state": st(admins, owner, order, title, succession), "by": by, "before": before}
    def ev(sender, members=abcd, title="", admins=None, owner=None, votes=None, epoch=4, hlc=T, order=None):
        e = {"sender": sender, "epoch": epoch, "hlc_ms": hlc, "members": members, "title": title, "admins": admins}
        for k, v in (("owner", owner), ("votes", votes), ("order", order)):
            if v is not None:
                e[k] = v
        return e
    vote = lambda voters, owner=A, succ=B, at=T - 1000: {"owner": owner, "successor": succ, "at_ms": at, "voters": voters}
    took = {"prev_owner": A, "at_ms": T}
    cases = [
        ("init with alice as admin and owner", None, ev(A, title="Trip", admins=[A], owner=A, epoch=1)),
        ("no owner named: the earliest admin", held([C, B], order=[D, C, B, A]), ev(A)),
        ("bob (admin) renames", held([A, B], A), ev(B, title="Beach")),
        ("chan (member) renames", held([A, B], A), ev(C, title="Beach")),
        ("chan rekeys with the same state", held([A, B], A), ev(C)),
        ("chan leaves", held([A, B], A), ev(C, members=[A, B, D])),
        ("bob (admin) takes chan out", held([A, B], A), ev(B, members=[A, B, D])),
        ("bob (admin) makes dara admin", held([A, B], A), ev(B, admins=[A, B, D])),
        ("bob (admin) steps down", held([A, B], A), ev(B, admins=[A])),
        ("bob (admin) removes alice (owner) as admin", held([A, B], A), ev(B, admins=[B])),
        ("bob (admin) takes alice out", held([A, B], A), ev(B, members=[B, C, D])),
        ("bob (admin) names himself owner", held([A, B], A), ev(B, owner=B)),
        ("alice (owner) removes bob as admin", held([A, B], A), ev(A, admins=[A])),
        ("alice (owner) takes bob out", held([A, B], A), ev(A, members=[A, C, D])),
        ("alice (owner) steps down without handing over", held([A, B], A), ev(A, admins=[B])),
        ("alice (owner) hands ownership to bob", held([A, B], A), ev(A, owner=B)),
        ("alice (owner) hands ownership to chan, not an admin", held([A, B], A), ev(A, owner=C)),
        ("alice (owner) leaves: bob is owner", held([A, B], A), ev(A, members=[B, C, D])),
        ("alice (last admin) leaves from an older app: bob is admin and owner", held([A], A), ev(A, members=[B, C, D])),
        ("alice (last admin) leaves naming dara", held([A], A), ev(A, members=[B, C, D], admins=[D], owner=D)),
        ("the last member leaves", held([A], A, order=[A]), ev(A, members=[])),
        ("a claim in an unmanaged group", held([]), ev(B, admins=[B])),
        ("an older app changes an unmanaged group", held([]), ev(C, members=[A, B], title="X")),
        ("a claim below the newest epoch held", held([A], A, epoch=5), ev(B, admins=[B], epoch=4)),
        ("admins_hex names a root that isn't a member", held([A], A), ev(A, admins=[A, X])),
        ("a new member joins last", held([A], A, order=[C, A, B, D]), ev(A, members=abcd + [X])),
        ("an order that moves members", held([A], A), ev(A, order=[B, A, C, D])),
        ("bob replaced alice with 2 of 3 votes", held([A, B], A), ev(B, owner=B, votes=vote([B, C]))),
        ("bob with 1 vote", held([A, B], A), ev(B, owner=B, votes=vote([B]))),
        ("bob with alice's own vote", held([A, B], A), ev(B, owner=B, votes=vote([A, B]))),
        ("chan, not the successor, with votes", held([A, B], A), ev(C, owner=C, votes=vote([B, C, D], succ=C))),
        ("votes older than 14 days", held([A, B], A), ev(B, owner=B, votes=vote([B, C], at=T - VOTE_AGE - 1))),
        ("bob (owner by vote) hands ownership to dara", held([A, B], B, succession=took), ev(B, admins=[A, B, D], owner=D, epoch=4, hlc=T + 1)),
        ("bob (owner by vote) removes alice as admin", held([A, B], B, succession=took), ev(B, admins=[B], hlc=T + 1)),
        ("alice claims the group back", held([A, B], B, succession=took), ev(A, owner=A, hlc=T + 10 * 86_400_000)),
        ("alice claims back after 6 months", held([A, B], B, succession=took), ev(A, owner=A, hlc=T + WINDOW)),
        ("bob hands on after 6 months", held([A, B], B, succession=took), ev(B, admins=[A, B, D], owner=D, hlc=T + WINDOW)),
        ("alice removed bob as admin; bob's rename (higher) arrives",
         held([A], A, epoch=4, by=A, before=st([A, B], A)), ev(B, title="Beach")),
        ("bob's rename held; alice's removal of bob (lower) arrives",
         held([A, B], A, epoch=4, by=B, before=st([A, B], A), title="Beach"), ev(A, admins=[A])),
        ("chan's plain rekey held, bob's rename arrives (a change wins)",
         held([A, B], A, epoch=4, by=C, before=st([A, B], A)), ev(B, title="Beach")),
        ("bob's rename held, chan's plain rekey arrives",
         held([A, B], A, epoch=4, by=B, before=st([A, B], A), title="Beach"), ev(C)),
        ("two plain rekeys: chan's held, bob's (lower) arrives",
         held([A, B], A, epoch=4, by=C, before=st([A, B], A)), ev(B)),
        ("same epoch, refused against the state before",
         held([A, B], A, epoch=4, by=B, before=st([A, B], A), title="Beach"), ev(C, title="X")),
        ("same epoch, the state before not known", held([A, B], A, epoch=4, by=B), ev(C, title="X")),
    ]
    out = [{"case": n, "held": h, "event": e, "expect": judge(h, e)} for n, h, e in cases]
    inv_id = "5e" * 32
    guid = "61" * 32
    compact = lambda o: json.dumps(o, separators=(",", ":"), ensure_ascii=False)
    return {
        "input": "roots a1 x 32 (alice), b2 x 32 (bob), c3 x 32 (chan), d4 x 32 (dara), e9 x 32 (not a member), joined in that order unless 'order' says otherwise; title Trip; 'held' is the newest epoch a receiver holds with its state (members, order, admins, owner, title, succession), 'by' (the sender of the event held for that epoch) and 'before' (the state before it); 'votes' stands for votes already checked one by one (owner, successor, at_ms, voters); 'expect' is refuse, key_only, lost, or the state from then on, the row that took it and whether it replaces the event held for that epoch",
        "judge": out,
        "group_event_with_admins": compact({"text": "", "group_event": {"action": "rotate_key", "group_uid_hex": guid,
            "title": "", "epoch": 4, "group_key_hex": "62" * 32, "member_root_pubs_hex": abcd[:3], "admins_hex": [A, B],
            "owner_hex": A, "order_hex": [C, A, B]}, "sender_name": "Alice"}),
        "group_invite": compact({"p2p_only": True, "group_invite": {"v": 1, "invite_id": inv_id, "group_uid_hex": guid,
            "title": "Trip", "epoch": 3, "members_hex": abcd[:3], "admins_hex": [A]}}),
        "group_invite_reply": compact({"p2p_only": True, "group_invite_reply": {"v": 1, "invite_id": inv_id,
            "group_uid_hex": guid, "accept": True}}),
        "group_removed": compact({"group_removed": {"v": 1, "group_uid_hex": guid, "epoch": 5, "left": False}}),
        "device_caps": compact({"p2p_only": True, "device_caps": {"v": 1, "caps": ["group_admin", "group_admin_v2"]}}),
        "group_succession_ask": compact({"p2p_only": True, "group_succession_ask": {"v": 1, "group_uid_hex": guid,
            "owner_hex": A, "successor_hex": B, "at_ms": T}}),
        "heal_delay_ms": [{"rank": r, "place": p, "ms": r * 120_000 + p * 60_000} for r, p in [(0, 0), (0, 1), (1, 0), (2, 3)]],
    }


# §7.4: own-device pins
def own_pins_vectors(T0, a_root, a_sign, a_cert, b_root, b_sign, b_cert):
    """Notes from alice's device 1 to her device 2 (sign 04 x 32, enc 05 x 32), applied in order."""
    DAY = 86_400_000
    A, B = ed_pub(a_root), ed_pub(b_root)
    a2_sign, a2_enc = b"\x04" * 32, b"\x05" * 32
    sync_pub = x_pub(hkdf(None, a_root, b"ImCloud-AccountSync-X25519-v1\0"))
    own_conv, own_mbox = dm_uid(A, A), mailbox(A)
    chat = dm_uid(A, B).hex()
    d1, d2 = ed_pub(a_sign).hex(), ed_pub(a2_sign).hex()
    now = T0 + 3_600_000  # the receiver's clock

    def item(author, target, pinned, clock, dev):
        return {"conv": chat, "author": author.hex(), "target_id": target, "pinned": pinned,
                "clock": clock, "dev": dev}

    def note(n, own_pins, sign=a_sign, cert_raw=a_cert):
        body = json.dumps({"p2p_only": True, "own_pins": own_pins}, separators=(",", ":")).encode()
        hlc = T0 + 1000 + n
        env, _, _ = seal("edit", own_conv, own_mbox, hlc, 500 + n, hlc + 30 * DAY, sign, cert_raw, body,
                         bytes([0x70 + n]) * 32, bytes([0x80 + n]) * 12,
                         [(x_pub(a2_enc), bytes([0x90 + n]) * 32, bytes([0xa0 + n]) * 12),
                          (sync_pub, bytes([0xb0 + n]) * 32, bytes([0xc0 + n]) * 12)])
        return {"body_json": body.decode(), "envelope": env}

    tie_hi = max(d1, d2)
    cases = [
        dict(note(0, {"v": 1, "items": [item(B, "42", True, T0 + 100, d1)]}), name="delta", expect="merged"),
        dict(note(1, {"v": 1, "snapshot": True, "as_of": T0 + 200, "items": [
            item(B, "42", False, T0 + 150, d1),
            item(A, "-4611686018427387903", True, T0 + 120, d1)]}), name="snapshot_with_tombstone", expect="merged"),
        dict(note(2, {"v": 1, "ask": True}), name="ask", expect="answered"),
        dict(note(3, {"v": 1, "items": [item(A, "7", True, now + 11 * 60_000, d1)]}), name="eleven_minutes_ahead",
             expect="ignored"),
        dict(note(4, {"v": 1, "items": [item(A, "8", True, T0 + 300, d1), item(A, "8", False, T0 + 300, d2)]}),
             name="one_clock_two_devs", expect="higher dev wins"),
        dict(note(5, {"v": 1, "items": [item(A, "9", True, T0 + 400, ed_pub(b_sign).hex())]}, b_sign, b_cert),
             name="sealed_by_another_root", expect="ignored"),
    ]
    return {
        "input": ("alice's device 1 (the alice keys) seals own-device notes (§7.1) to her device 2 (sign seed 04 x 32, "
                  "enc sk 05 x 32) and the account-sync key; note n has hlc T0+1000+n, random_id 500+n, CEK (70+n) x 32, "
                  "payload nonce (80+n) x 12, wraps ((90+n) x 32, (a0+n) x 12) and ((b0+n) x 32, (c0+n) x 12). The last "
                  "one is sealed by bob's device into alice's own conversation. Device 2 applies them in order at now_ms."),
        "now_ms": now,
        "device2": {"device_sign_seed": a2_sign.hex(), "device_sign_pub": d2, "device_enc_sk": a2_enc.hex()},
        "cases": cases,
        "final": [
            {"conv": chat, "author": A.hex(), "target_id": "-4611686018427387903", "pinned": True, "clock": T0 + 120, "dev": d1},
            {"conv": chat, "author": A.hex(), "target_id": "8", "pinned": tie_hi == d1, "clock": T0 + 300, "dev": tie_hi},
            {"conv": chat, "author": B.hex(), "target_id": "42", "pinned": False, "clock": T0 + 150, "dev": d1},
        ],
    }

# ---------------------------------------------------------------- Noise (§6.5.3)

def noise_hkdf(ck, ikm, n):
    temp = hmac.new(ck, ikm, hashlib.sha256).digest()
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac.new(temp, prev + bytes([i]), hashlib.sha256).digest()
        out.append(prev)
    return out


def noise_nonce(n):
    return b"\0" * 4 + n.to_bytes(8, "little")


class NoiseState:
    """The Noise symmetric state (Noise spec §5.2), enough for XX and XXpsk3."""

    def __init__(self, name, prologue):
        n = name.encode()
        self.h = n.ljust(32, b"\0") if len(n) <= 32 else H(n)
        self.ck, self.k, self.n = self.h, None, 0
        self.mix_hash(prologue)

    def mix_hash(self, data):
        self.h = H(self.h, data)

    def mix_key(self, ikm):
        self.ck, self.k = noise_hkdf(self.ck, ikm, 2)
        self.n = 0

    def mix_key_and_hash(self, ikm):
        self.ck, th, self.k = noise_hkdf(self.ck, ikm, 3)
        self.mix_hash(th)
        self.n = 0

    def encrypt_and_hash(self, plain):
        if self.k is None:
            c = plain
        else:
            c = ChaCha20Poly1305(self.k).encrypt(noise_nonce(self.n), plain, self.h)
            self.n += 1
        self.mix_hash(c)
        return c


def noise_xx(i_s, r_s, i_e, r_e, prologue, p1, p2, p3, psk=None):
    """One XX (or XXpsk3 when psk is given) handshake with fixed keys: (m1, m2, m3, hash, k_i2r, k_r2i)."""
    st = NoiseState("Noise_XXpsk3_25519_ChaChaPoly_SHA256" if psk else "Noise_XX_25519_ChaChaPoly_SHA256", prologue)
    ie, re, rs = x_pub(i_e), x_pub(r_e), x_pub(r_s)
    st.mix_hash(ie)
    if psk:
        st.mix_key(ie)
    m1 = ie + st.encrypt_and_hash(p1)
    st.mix_hash(re)
    if psk:
        st.mix_key(re)
    st.mix_key(x_dh(i_e, re))
    m2 = re + st.encrypt_and_hash(rs)
    st.mix_key(x_dh(i_e, rs))
    m2 += st.encrypt_and_hash(p2)
    m3 = st.encrypt_and_hash(x_pub(i_s))
    st.mix_key(x_dh(i_s, re))
    if psk:
        st.mix_key_and_hash(psk)
    m3 += st.encrypt_and_hash(p3)
    k1, k2 = noise_hkdf(st.ck, b"", 2)
    return m1, m2, m3, st.h, k1, k2


class NoiseSender:
    def __init__(self, k):
        self.k, self.n = k, 0

    def frame(self, plain):
        """One Noise transport message on the TCP stream: u16 BE length ‖ ciphertext."""
        c = ChaCha20Poly1305(self.k).encrypt(noise_nonce(self.n), plain, b"")
        self.n += 1
        return struct.pack(">H", len(c)) + c

    def control(self, obj):
        """A Quick Drop control message: a frame with its u32 BE length, then the JSON in frames."""
        data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
        out = self.frame(struct.pack(">I", len(data)))
        for i in range(0, len(data), 65519):
            out += self.frame(data[i:i + 65519])
        return out


def qd_tag(sign_pub, day):
    return H(b"ImCloud-QuickDrop-v1\0", sign_pub, be8(day))[:16]


def quick_drop_vectors(T0, a_sign, a_enc, a_cert, b_sign, b_enc, b_cert):
    """Quick Drop (§6.5): beacon, a classic and a hybrid handshake, and a whole one-file drop."""
    import base64
    b64 = lambda b: base64.b64encode(b).decode()
    DAY = 86_400_000
    prologue = b"ImCloud Quick Drop v1"
    a_e, b_e = b"\x61" * 32, b"\x62" * 32
    capable = b"IMPQNX2-capable"
    m1, m2, m3, hh, k1, k2 = noise_xx(a_enc, b_enc, a_e, b_e, prologue, b"", capable, b"")

    def hello(sign_seed, cert_raw, role, name, hh=hh):
        sig = ed_sign(sign_seed, b"ImCloud Quick Drop v1 hello\0" + role + hh)
        return {"t": "hello", "v": 1, "cert": b64(cert_raw), "sig": b64(sig), "device": name}

    a_out, b_out = NoiseSender(k1), NoiseSender(k2)
    content = b"hello"
    offer = {"t": "offer", "id": "0102030405060708090a0b0c",
             "items": [{"p": "Photos/hello.txt", "s": len(content)}, {"p": "Photos/empty", "s": 0, "d": True}]}
    a_hello, b_hello = hello(a_sign, a_cert, b"I", "Alice's Mac"), hello(b_sign, b_cert, b"R", "Bob's phone")
    drop = [
        ("alice", "hello", a_out.control(a_hello)),
        ("bob", "hello", b_out.control(b_hello)),
        ("alice", "offer", a_out.control(offer)),
        ("bob", "answer", b_out.control({"t": "answer", "accept": True, "reason": ""})),
        ("alice", "file bytes", a_out.frame(content)),
        ("alice", "fileEnd", a_out.control({"t": "fileEnd", "sha256": H(content).hex()})),
        ("bob", "done", b_out.control({"t": "done"})),
    ]
    # Hybrid (v2): the initiator's one-off ML-KEM key, a fixed ciphertext (implicit rejection still
    # gives a fixed shared secret, as in pq_wrap), the shared secret as the psk.
    from cryptography.hazmat.primitives.asymmetric import mlkem
    kem_secret = b"\x63" * 32
    dk = mlkem.MLKEM768PrivateKey.from_seed_bytes(hkdf(b"imcloud-mlkem-seed-v1", kem_secret, x_pub(kem_secret), 64))
    ek = dk.public_key().public_bytes_raw()
    ct = b"".join(H(b"veasna-qd-vector-ct", bytes([i])) for i in range(34))[:1088]
    ss = dk.decapsulate(ct)
    q1, q2, q3, qh, qk1, _ = noise_xx(a_enc, b_enc, a_e, b_e, prologue, b"IMPQNX2\0" + ek, ct, b"", psk=ss)
    day = T0 // DAY
    return {
        "input": "alice dials bob on the LAN at T0. Noise static keys = device_enc_sk (alice 03 x 32, bob 13 x 32); "
                 "ephemeral keys alice 61 x 32, bob 62 x 32. Hybrid: ML-KEM key from secret 63 x 32, fixed ciphertext.",
        "beacon": {"device_sign_pub": ed_pub(a_sign).hex(), "utc_day": day, "tcp_port": 50000,
                   "tag": qd_tag(ed_pub(a_sign), day).hex(),
                   "datagram": (b"IQD1" + qd_tag(ed_pub(a_sign), day) + struct.pack(">H", 50000)).hex()},
        "classic": {"msg1": m1.hex(), "msg2": m2.hex(), "msg3": m3.hex(), "handshake_hash": hh.hex(),
                    "hello_alice_json": json.dumps(a_hello, separators=(",", ":"), ensure_ascii=False),
                    "drop": [{"from": f, "what": w, "wire": b.hex()} for f, w, b in drop]},
        "hybrid": {"mlkem_secret": kem_secret.hex(), "mlkem_ek_sha256": H(ek).hex(), "ciphertext_sha256": H(ct).hex(),
                   "psk": ss.hex(), "msg1_len": len(q1), "msg1": q1.hex(), "msg2": q2.hex(), "msg3": q3.hex(),
                   "handshake_hash": qh.hex(),
                   "hello_alice_wire": NoiseSender(qk1).control(hello(a_sign, a_cert, b"I", "Alice's Mac", qh)).hex()},
    }


# ---------------------------------------------------------------- ML-DSA-65 (§2.4.1)

def mldsa_key(salt, seed, info):
    from cryptography.hazmat.primitives.asymmetric import mldsa
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(hkdf(salt, seed, info))


def mldsa_vectors(T0, a_root, a_sign, a_cert, env_sig_input, rl_seed, rl_msg):
    """ML-DSA-65 records (§2.4.1). The public keys and every signed byte are rebuilt here; the
    records themselves were made by ImCloud's own code (`mldsa_records.json`, deterministic ML-DSA
    signing), because `cryptography` signs with fresh randomness. Each signature is verified here."""
    import base64, os
    recs = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "mldsa_records.json")))
    root_k = mldsa_key(b"imcloud-mldsa-root-v1", a_root, ed_pub(a_root))
    dev_k = mldsa_key(b"imcloud-mldsa-device-v1", a_sign, ed_pub(a_sign))
    op_k = mldsa_key(b"imcloud-mldsa-operator-v1", rl_seed, ed_pub(rl_seed))
    root_pk, dev_pk, op_pk = (k.public_key().public_bytes_raw() for k in (root_k, dev_k, op_k))
    bind = ed_sign(a_root, b"imcloud-pqroot-v1\0" + ed_pub(a_root) + root_pk)
    issued = T0 + 5000
    signed = {
        "pq_cert_v1": (b"imcloud-pqcert-1" + a_cert + root_pk + be8(issued) + bind, root_pk, b"imcloud-pqcert-v1"),
        "pq_cert_v2": (b"imcloud-pqcert-2" + a_cert + root_pk + dev_pk + be8(issued) + bind, root_pk, b"imcloud-pqcert-v1"),
        "pq_device_claim": (b"imcloud-pqdev-1\0" + ed_pub(a_sign) + dev_pk, dev_pk, b"imcloud-pqdev-v1"),
    }
    out = {}
    for name, (body, pk, ctx) in signed.items():
        raw = bytes.fromhex(recs[name])
        assert raw[:len(body)] == body and len(raw) == len(body) + 3309, name
        mldsa_verify(pk, raw[len(body):], body, ctx)
        out[name] = {"length": len(raw), "signed_length": len(body), "signed_sha256": H(body).hex(), "sha256": H(raw).hex()}
    env_sig = base64.b64decode(recs["sender_pq_sig"])
    mldsa_verify(dev_pk, env_sig, env_sig_input, b"imcloud-env-sig-pq-v1")
    assert bytes.fromhex(recs["relay_list_pq_key"]) == op_pk
    rl_sig = base64.b64decode(recs["relay_list_pq_sig"])
    mldsa_verify(op_pk, rl_sig, rl_msg, b"imcloud-operator-pq-v1")
    out.update({
        "input": "alice's root and device (§2.1 test keys), records issued at T0 + 5000; sender_pq_sig over the "
                 "envelope vector's signature input; the relay list vector signed with its operator seed (55 x 32)",
        "root_mldsa_pub_sha256": H(root_pk).hex(),
        "device_mldsa_pub_sha256": H(dev_pk).hex(),
        "operator_mldsa_pub_sha256": H(op_pk).hex(),
        "root_bind_sig": bind.hex(),
        "sender_pq_sig_sha256": H(env_sig).hex(),
        "relay_list_pq_sig_sha256": H(rl_sig).hex(),
        "verified": True,
    })
    return out


def mldsa_verify(pk, sig, msg, ctx):
    from cryptography.hazmat.primitives.asymmetric import mldsa
    mldsa.MLDSA65PublicKey.from_public_bytes(pk).verify(sig, msg, ctx)


def main():
    T0 = 1767225600000  # 2026-01-01T00:00:00Z
    DAY = 86_400_000
    a_root, a_sign, a_enc = b"\x01" * 32, b"\x02" * 32, b"\x03" * 32
    b_root, b_sign, b_enc = b"\x11" * 32, b"\x12" * 32, b"\x13" * 32
    a_cert = cert(a_root, ed_pub(a_sign), x_pub(a_enc), 1, T0, T0 + 365 * DAY)
    b_cert = cert(b_root, ed_pub(b_sign), x_pub(b_enc), 1, T0, T0 + 365 * DAY)
    rev = revocation(a_root, ed_pub(a_sign), 1, T0 + 1000)
    A, B = ed_pub(a_root), ed_pub(b_root)
    conv = dm_uid(A, B)
    body = b'{"text":"Hello from the spec","p2p_only":true}'
    hlc, rid = T0 + 123, 42
    env, sig_input, sig = seal("message", conv, mailbox(B), hlc, rid, hlc + 30 * DAY, a_sign, a_cert, body,
                               b"\x21" * 32, b"\x22" * 12,
                               [(x_pub(b_enc), b"\x31" * 32, b"\x32" * 12),
                                (x_pub(a_enc), b"\x33" * 32, b"\x34" * 12)])
    plain = bytes(i % 251 for i in range(150_000))
    bl = blob(plain, b"\x44" * 32)
    empty = blob(b"", b"\x44" * 32)
    list_str = '{"seq":1,"issued_at_ms":%d,"expires_at_ms":0,"relays":[{"url":"https://relay.example.org/relay","name":"Example"}]}' % T0
    rl_seed = b"\x55" * 32
    rl = {"v": 1, "key": ed_pub(rl_seed).hex(), "list": list_str,
          "sig": ed_sign(rl_seed, b"imcloud-relay-list-v1\0" + list_str.encode()).hex()}
    day = T0 // DAY
    hb_issuer = b"\x11" * 32
    hb_body = (b"veasna-honour-v1" + b"\x22" * 32 + struct.pack(">I", 5) + ube8(0x0102030405060708)
               + ube8(1765000000000) + ed_pub(hb_issuer))
    honour = hb_body + ed_sign(hb_issuer, hb_body)
    hb_body16 = (b"veasna-honour-v1" + b"\x22" * 32 + struct.pack(">I", 16) + ube8(0x0102030405060708)
                 + ube8(1765000000000) + ed_pub(hb_issuer))
    honour16 = hb_body16 + ed_sign(hb_issuer, hb_body16)
    hb_body33 = (b"veasna-honour-v1" + b"\x22" * 32 + struct.pack(">I", 33) + ube8(0x0102030405060708)
                 + ube8(1765000000000) + ed_pub(hb_issuer))
    honour33 = hb_body33 + ed_sign(hb_issuer, hb_body33)
    out = {
        "_note": "Inputs are fixed test keys. Never use them for anything else.",
        "keys": {
            "alice": {"root_seed": a_root.hex(), "root_pub": A.hex(), "device_sign_seed": a_sign.hex(),
                      "device_sign_pub": ed_pub(a_sign).hex(), "device_enc_sk": a_enc.hex(), "device_enc_pub": x_pub(a_enc).hex(),
                      "account_sync_x25519_pub": x_pub(hkdf(None, a_root, b"ImCloud-AccountSync-X25519-v1\0")).hex()},
            "bob": {"root_seed": b_root.hex(), "root_pub": B.hex(), "device_sign_seed": b_sign.hex(),
                    "device_sign_pub": ed_pub(b_sign).hex(), "device_enc_sk": b_enc.hex(), "device_enc_pub": x_pub(b_enc).hex()},
        },
        "device_certificate": {"input": "alice root signs alice device, seq 1, issued 2026-01-01, 365 days",
                               "issued_at_ms": T0, "expires_at_ms": T0 + 365 * DAY, "hex": a_cert.hex()},
        "bob_device_certificate": {"hex": b_cert.hex()},
        "device_revocation": {"input": "alice root revokes alice device, rev_seq 1", "revoked_at_ms": T0 + 1000, "hex": rev.hex()},
        "derived_ids": {
            "dm_conv_uid": conv.hex(), "mailbox_tag_bob": mailbox(B).hex(),
            "identity_fingerprint_alice": groups(H(A)[:12]),
            "safety_number": groups(H(b"imcloud-safety-v1\0", *sorted([A, B]))[:16]),
            "local_dm_chat_id": chat_id(conv),
            "device_enc_id_bob": H(x_pub(b_enc))[:8].hex(),
        },
        "envelope": {
            "input": {"body_json": body.decode(), "cek": "21" * 32, "payload_nonce": "22" * 12,
                      "wraps": [{"to": "bob device", "ephemeral_sk": "31" * 32, "nonce": "32" * 12},
                                {"to": "alice device (own copy)", "ephemeral_sk": "33" * 32, "nonce": "34" * 12}]},
            "signature_input_hex": sig_input.hex(), "sender_sig": sig.hex(), "envelope": env,
        },
        "blob": {"input": "plaintext byte i = i mod 251, 150000 bytes (3 chunks), key 44 x 32",
                 "length": len(bl), "sha256": H(bl).hex(), "first_64_hex": bl[:64].hex(),
                 "empty_file_hex": empty.hex()},
        "blob_part_key": {"input": "file key 44 x 32; part_key(i) = HKDF-SHA256(file_key, no salt, \"imcloud-blob-part-v1\" || u32 BE i)",
                          "file_key_hex": "44" * 32,
                          "parts": {str(i): hkdf(None, bytes([0x44]) * 32, b"imcloud-blob-part-v1" + i.to_bytes(4, "big")).hex() for i in (0, 1, 4095)}},
        "beacon": {"device_sign_pub": ed_pub(a_sign).hex(), "now_ms": T0, "utc_day": day,
                   "tag": H(b"ImCloud-P2PBeacon-v1\0", ed_pub(a_sign), be8(day))[:16].hex()},
        "relay_list": {"signing_seed": rl_seed.hex(), "document": rl},
        "honour_badge": {"input": "test issuer seed 11 x 32, subject key 22 x 32, badges 5 (Tester + Contributor), serial 0x0102030405060708, issued_at_ms 1765000000000",
                         "issuer_pub": ed_pub(hb_issuer).hex(), "hex": honour.hex()},
        "honour_badge_official": {"input": "as honour_badge, but badges 16 (Official check)", "hex": honour16.hex()},
        "honour_badge_early_bird": {"input": "as honour_badge, but badges 33 (Tester + Early Bird)", "hex": honour33.hex()},
        "reputation": reputation(),
        "cards": {
            "input": "alice's device; relay https://relay.example.org/ and 203.0.113.7:4242; card time T0",
            "v1_hex": card_v1("Alice", [a_cert], [(ed_pub(a_sign), "https://relay.example.org/", ["203.0.113.7:4242"])], a_sign, T0).hex(),
            "v2_hex": card_v2("Alice", a_cert, a_sign, T0 // 1000, "https://relay.example.org/", [(bytes([203, 0, 113, 7]), 4242)]).hex(),
        },
        "mailbox": {
            "input": "alice root seed (a_root) gives bob (root seed b_root) a pass; envelope id 0x5a x 32; relay endpoint id 0x7e x 32, challenge 0xc3 x 32, signed by alice's device",
            "pass_seed": hkdf(b"imcloud-contact-pass-v1", a_root, ed_pub(b_root)).hex(),
            "pass_pub": ed_pub(hkdf(b"imcloud-contact-pass-v1", a_root, ed_pub(b_root))).hex(),
            "pass_sig": ed_sign(hkdf(b"imcloud-contact-pass-v1", a_root, ed_pub(b_root)), b"imcloud-mailbox-pass-v1\0" + bytes([0x5a]) * 32).hex(),
            "register_sig": ed_sign(a_sign, b"imcloud-relay-register-v1\0" + bytes([0x7e]) * 32 + bytes([0xc3]) * 32).hex(),
            "hello_v2_frame": (lambda b: (len(b).to_bytes(4, "big") + b).hex())(json.dumps({"t": "hello", "v": 2}, separators=(",", ":")).encode()),
        },
        "presence_lookup": {
            "input": "bob looks up alice's mailbox with the pass she gave him (mailbox.pass_seed); at_ms T0",
            "mailbox": mailbox(A).hex(),
            "at_ms": T0,
            "sig": ed_sign(hkdf(b"imcloud-contact-pass-v1", a_root, ed_pub(b_root)), b"imcloud-presence-lookup-v1\0" + mailbox(A) + be8(T0)).hex(),
            "card_v2_relays_hex": card_v2("Alice", a_cert, a_sign, T0 // 1000, "https://relay.example.org/", [], ["https://relay.example.org/", "https://relay2.example.org/"]).hex(),
        },
        "presence_beat": {
            "input": "alice's device beats active (1) then offline (3) on her mailbox; seq T0, at_ms T0; then bob asks her status with her pass (as presence_lookup)",
            "mailbox": mailbox(A).hex(),
            "device": ed_pub(a_sign).hex(),
            "seq": T0,
            "at_ms": T0,
            "sig_active": ed_sign(a_sign, b"veasna-presence-beat-v1\0" + mailbox(A) + ed_pub(a_sign) + bytes([1]) + be8(T0) + be8(T0)).hex(),
            "sig_offline": ed_sign(a_sign, b"veasna-presence-beat-v1\0" + mailbox(A) + ed_pub(a_sign) + bytes([3]) + be8(T0) + be8(T0)).hex(),
            "beat_frame_note": "a mailbox frame: 4-byte big-endian length, then compact JSON (§9.2)",
            "beat_frame": (lambda b: (len(b).to_bytes(4, "big") + b).hex())(json.dumps({"t": "beat", "beat": {"mailbox": mailbox(A).hex(), "device": ed_pub(a_sign).hex(), "state": "active", "seq": T0, "at_ms": T0,
                "sig": ed_sign(a_sign, b"veasna-presence-beat-v1\0" + mailbox(A) + ed_pub(a_sign) + bytes([1]) + be8(T0) + be8(T0)).hex()}}, separators=(",", ":")).encode()),
        },
        "groups": groups_vectors(T0, a_root, a_sign, a_cert, b_root, b_enc),
        "groups_admins": group_admin_vectors(),
        "frames": {
            "input": "compact JSON; the blob frame carries the empty-file blob above",
            "blobs_done": json_frame({"t": "blobs_done"}).hex(),
            "ack_1": json_frame({"t": "ack", "accepted": 1}).hex(),
            "need": json_frame({"t": "need", "blobs": [H(empty).hex()]}).hex(),
            "blob_empty_file": blob_frame(empty).hex(),
        },
        "media_preview": media_preview_vectors(),
        "sticker": sticker_vectors(),
        "waveform": {
            "input": "samples i % 32 for i in 0..100, packed 5 bits each LSB first (§5.1)",
            "packed_hex": pack_waveform([i % 32 for i in range(100)]).hex(),
        },
        "pq_wrap": pq_vectors(),
        "cert_announcement": cert_announcement(A, a_cert, T0),
        "link": link_vectors(),
        "quick_drop": quick_drop_vectors(T0, a_sign, a_enc, a_cert, b_sign, b_enc, b_cert),
        "own_pins": own_pins_vectors(T0, a_root, a_sign, a_cert, b_root, b_sign, b_cert),
        "mldsa": mldsa_vectors(T0, a_root, a_sign, a_cert, sig_input, rl_seed,
                               b"imcloud-relay-list-v1\0" + list_str.encode()),
        "shake": (lambda ep_sk, ch, pk_i, pk_r, h, r_i, r_r, area: {
            "ep_seed": ep_sk.hex(),
            "ep_pub": ed_pub(ep_sk).hex(),
            "challenge": ch.hex(),
            "pk_i": pk_i.hex(),
            "pk_r": pk_r.hex(),
            "at_ms": T0,
            "area": area,
            "sig": ed_sign(ep_sk, b"veasna-shake-v1\0" + ch + pk_i + be8(T0) + bytes([len(area)]) + area.encode()).hex(),
            "handshake_hash": h.hex(),
            "r_i": r_i.hex(),
            "r_r": r_r.hex(),
            "c_i": H(b"veasna-shake-commit-v1\0I" + h + pk_i + pk_r + r_i).hex(),
            "c_r": H(b"veasna-shake-commit-v1\0R" + h + pk_i + pk_r + r_r).hex(),
            "sas_indices": [b % 64 for b in H(b"veasna-shake-sas-v1\0" + h + pk_i + pk_r + r_i + r_r)[:4]],
        })(bytes([0x11]) * 32, bytes([0x22]) * 32, bytes([0x33]) * 32, bytes([0x44]) * 32,
           bytes([0x55]) * 32, bytes([0x66]) * 32, bytes([0x77]) * 32, "w281z"),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
