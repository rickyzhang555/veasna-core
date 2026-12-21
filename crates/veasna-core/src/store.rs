//! The encrypted SQLite (SQLCipher) store. Internal: no PROTOCOL section.
//!
//! Migrations only move forward. Every table is keyed so that the same envelope arriving by two
//! routes is stored once (ARCHITECTURE.md §4).

use crate::Result;
use rusqlite::{Connection, OptionalExtension, params};

pub(crate) const MIGRATIONS: &[&str] = &[
    // 1: account, devices, contacts, envelopes, messages, outbox
    r#"
    CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
    CREATE TABLE devices (
        device_sign BLOB PRIMARY KEY,
        root BLOB NOT NULL,
        cert BLOB NOT NULL,
        seq INTEGER NOT NULL
    );
    CREATE INDEX devices_root ON devices(root);
    CREATE TABLE revocations (
        root BLOB NOT NULL, device_sign BLOB NOT NULL, raw BLOB NOT NULL,
        PRIMARY KEY (root, device_sign)
    );
    CREATE TABLE contacts (
        root BLOB PRIMARY KEY,
        conv BLOB NOT NULL UNIQUE,
        name TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        hints TEXT NOT NULL DEFAULT '[]',
        updated_ms INTEGER NOT NULL
    );
    CREATE TABLE envelopes (
        env_id TEXT PRIMARY KEY,
        conv BLOB NOT NULL,
        hlc_ms INTEGER NOT NULL,
        json TEXT NOT NULL
    );
    CREATE TABLE messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        conv BLOB NOT NULL,
        sender_root BLOB NOT NULL,
        random_id INTEGER NOT NULL,
        env_id TEXT NOT NULL UNIQUE,
        outgoing INTEGER NOT NULL,
        hlc_ms INTEGER NOT NULL,
        text TEXT NOT NULL DEFAULT '',
        body TEXT NOT NULL,
        edited INTEGER NOT NULL DEFAULT 0,
        deleted INTEGER NOT NULL DEFAULT 0,
        delivered INTEGER NOT NULL DEFAULT 0,
        UNIQUE (sender_root, conv, random_id)
    );
    CREATE INDEX messages_conv ON messages(conv, hlc_ms);
    CREATE TABLE reactions (
        target_env_id TEXT NOT NULL, sender_root BLOB NOT NULL, emoji TEXT NOT NULL, hlc_ms INTEGER NOT NULL,
        PRIMARY KEY (target_env_id, sender_root)
    );
    CREATE TABLE outbox (
        env_id TEXT NOT NULL,
        device_sign BLOB NOT NULL,
        root BLOB NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_at_ms INTEGER NOT NULL DEFAULT 0,
        expires_at_ms INTEGER NOT NULL,
        PRIMARY KEY (env_id, device_sign)
    );
    "#,
    // 2: encrypted file blobs (PROTOCOL §5), addressed by sha256 of the blob
    r#"
    CREATE TABLE blobs (
        sha256 TEXT PRIMARY KEY,
        data BLOB NOT NULL,
        stored_ms INTEGER NOT NULL
    );
    "#,
    // 3: contacts' relay mailboxes and the passes they gave us (PROTOCOL §9.3)
    r#"
    CREATE TABLE contact_mailboxes (
        root BLOB PRIMARY KEY,
        mailboxes TEXT NOT NULL,
        pass_seed BLOB NOT NULL,
        updated_ms INTEGER NOT NULL
    );
    "#,
    // 4: read marks (PROTOCOL §4.5), profiles (§4.6), honour badges (§2.6), score stamps (§2.7)
    r#"
    ALTER TABLE messages ADD COLUMN read INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE contacts ADD COLUMN their_read_ms INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE contacts ADD COLUMN my_read_ms INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE profiles (
        root BLOB PRIMARY KEY,
        display_name TEXT NOT NULL,
        avatar TEXT,
        updated_ms INTEGER NOT NULL
    );
    CREATE TABLE avatar_envs (env_id TEXT PRIMARY KEY, sha256 TEXT NOT NULL);
    CREATE TABLE honour (raw BLOB PRIMARY KEY, subject BLOB NOT NULL, issued_ms INTEGER NOT NULL);
    CREATE INDEX honour_subject ON honour(subject);
    CREATE TABLE stamps (subject BLOB PRIMARY KEY, raw BLOB NOT NULL, issued_ms INTEGER NOT NULL);
    "#,
    // 5: own devices (PROTOCOL §7): what this device left in its own relay mailbox, and when a
    // contact entry last changed for own-device sync
    r#"
    CREATE TABLE own_mail (env_id TEXT PRIMARY KEY, put_ms INTEGER NOT NULL DEFAULT 0);
    ALTER TABLE contacts ADD COLUMN sync_ms INTEGER NOT NULL DEFAULT 0;
    "#,
    // 6: endorsements (PROTOCOL §2.7): given and received, and since when a contact is approved
    r#"
    ALTER TABLE contacts ADD COLUMN approved_ms INTEGER NOT NULL DEFAULT 0;
    UPDATE contacts SET approved_ms = updated_ms WHERE state = 'approved';
    CREATE TABLE endorsements (
        endorser BLOB NOT NULL,
        subject BLOB NOT NULL,
        raw BLOB NOT NULL,
        issued_ms INTEGER NOT NULL,
        PRIMARY KEY (endorser, subject)
    );
    "#,
    // 7: people unblocked here, so the other own devices unblock them too (PROTOCOL §7.1)
    r#"
    CREATE TABLE unblocked (root BLOB PRIMARY KEY, at_ms INTEGER NOT NULL);
    "#,
    // 8: name certificates with witnesses, names we witnessed, records for the relays (§2.7.3)
    r#"
    CREATE TABLE name_certs (
        holder BLOB PRIMARY KEY,
        cert BLOB NOT NULL,
        witnesses TEXT NOT NULL DEFAULT '[]',
        updated_ms INTEGER NOT NULL
    );
    CREATE TABLE witnessed (
        holder BLOB NOT NULL,
        cert_sha BLOB NOT NULL,
        at_ms INTEGER NOT NULL,
        PRIMARY KEY (holder, cert_sha)
    );
    CREATE TABLE rep_pending (rec BLOB PRIMARY KEY, extra BLOB NOT NULL, added_ms INTEGER NOT NULL);
    "#,
    // 9: voice messages someone played (§5.1)
    r#"
    ALTER TABLE messages ADD COLUMN listened INTEGER NOT NULL DEFAULT 0;
    "#,
    // 10: devices' ML-KEM key records (§2.4). Rows are never dropped: a device that once had one
    // keeps getting hybrid wraps (pinning).
    r#"
    CREATE TABLE pq_keys (
        device_sign BLOB PRIMARY KEY,
        root BLOB NOT NULL,
        enc_pub BLOB NOT NULL,
        record BLOB NOT NULL,
        issued_at_ms INTEGER NOT NULL
    );
    CREATE INDEX pq_keys_enc ON pq_keys (enc_pub);
    "#,
    // 11: P2P groups (§4.8): the group, every epoch's key, envelopes waiting for their key, and
    // the names members put on their group messages.
    r#"
    CREATE TABLE groups (
        uid BLOB PRIMARY KEY,
        title TEXT NOT NULL DEFAULT '',
        epoch INTEGER NOT NULL,
        members TEXT NOT NULL,
        left INTEGER NOT NULL DEFAULT 0,
        my_read_ms INTEGER NOT NULL DEFAULT 0,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
    );
    CREATE TABLE group_keys (uid BLOB NOT NULL, epoch INTEGER NOT NULL, key BLOB NOT NULL, PRIMARY KEY (uid, epoch));
    CREATE TABLE group_waiting (
        env_id TEXT PRIMARY KEY, uid BLOB NOT NULL, epoch INTEGER NOT NULL, json TEXT NOT NULL, stored_ms INTEGER NOT NULL
    );
    CREATE TABLE group_names (root BLOB PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE group_relays (device_sign BLOB PRIMARY KEY, relays TEXT NOT NULL);
    "#,
    // 12: ML-DSA signatures (§2.4.1): pinned root keys (with the last device row known at the
    // pin), device attestations, pinned device keys, own devices' claims, and envelopes held
    // until their device's attestation arrives.
    r#"
    CREATE TABLE pq_roots (root BLOB PRIMARY KEY, mldsa BLOB NOT NULL, devices_upto INTEGER NOT NULL);
    CREATE TABLE pq_certs (
        device_sign BLOB PRIMARY KEY, root BLOB NOT NULL, record BLOB NOT NULL, issued_at_ms INTEGER NOT NULL
    );
    CREATE TABLE pq_dev_keys (
        device_sign BLOB PRIMARY KEY, root BLOB NOT NULL, mldsa BLOB NOT NULL, since_ms INTEGER NOT NULL
    );
    CREATE TABLE pq_claims (device_sign BLOB PRIMARY KEY, claim BLOB NOT NULL);
    CREATE TABLE pq_held (
        env_id TEXT PRIMARY KEY, device_sign BLOB NOT NULL, json TEXT NOT NULL, stored_ms INTEGER NOT NULL
    );
    "#,
    // 13: relays this device is an admin of (§9.7). No secret is kept: the device's endpoint key
    // is the credential.
    r#"
    CREATE TABLE relay_admin (
        relay_url TEXT PRIMARY KEY,
        relay_id BLOB NOT NULL,
        label TEXT NOT NULL,
        added_ms INTEGER NOT NULL,
        version TEXT NOT NULL DEFAULT ''
    );
    "#,
    // 14: relay admin access on every own device (§9.7.1): which own device was invited to
    // which relay, and invites waiting for this device to redeem them.
    r#"
    CREATE TABLE relay_admin_share (
        relay_url TEXT NOT NULL,
        device BLOB NOT NULL,
        invited_ms INTEGER NOT NULL DEFAULT 0,
        done INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (relay_url, device)
    );
    CREATE TABLE relay_admin_inbox (
        link TEXT PRIMARY KEY,
        relay_url TEXT NOT NULL,
        received_ms INTEGER NOT NULL
    );
    "#,
    // 15: back-off for own-device relay admin invites (§9.7.1): invites sent so far.
    r#"
    ALTER TABLE relay_admin_share ADD COLUMN tries INTEGER NOT NULL DEFAULT 0;
    "#,
    // 16: a message with a file that went to a relay mailbox stays queued for direct pushes (§9.4).
    r#"
    ALTER TABLE outbox ADD COLUMN mailed INTEGER NOT NULL DEFAULT 0;
    "#,
    // 17: local pinned messages per chat (not on the wire).
    r#"
    CREATE TABLE IF NOT EXISTS pinned_messages (
        conv BLOB NOT NULL,
        message_id INTEGER NOT NULL,
        pinned_ms INTEGER NOT NULL,
        PRIMARY KEY (conv, message_id)
    );
    CREATE INDEX IF NOT EXISTS pinned_conv ON pinned_messages(conv, pinned_ms);
    "#,
    // 18: pins that follow the account's devices (§7.4): keyed by conversation, author root and
    // the message's random_id, with the (clock, dev) that set them; an unpin stays as a tombstone.
    // The local pins of 17 are converted once (dev = this device's signing key, read from its
    // certificate: bytes 48..80, §2.2) and marked to send; rows whose message is gone or deleted
    // are dropped and counted. The old table is kept, empty.
    r#"
    CREATE TABLE IF NOT EXISTS own_pins (
        conv BLOB NOT NULL,
        author BLOB NOT NULL,
        random_id INTEGER NOT NULL,
        pinned INTEGER NOT NULL,
        clock INTEGER NOT NULL,
        dev BLOB NOT NULL,
        to_send INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (conv, author, random_id)
    );
    CREATE INDEX IF NOT EXISTS own_pins_shown ON own_pins(conv, pinned, clock);
    CREATE TABLE IF NOT EXISTS own_pins_answered (device BLOB PRIMARY KEY, at_ms INTEGER NOT NULL);
    INSERT INTO meta (k, v) SELECT 'own_pins_dropped', CAST(CAST(count(*) AS TEXT) AS BLOB) FROM pinned_messages p
        WHERE NOT EXISTS (SELECT 1 FROM messages m WHERE m.id = p.message_id AND m.conv = p.conv AND m.deleted = 0)
        ON CONFLICT(k) DO UPDATE
        SET v = CAST(CAST(CAST(v AS TEXT) + CAST(excluded.v AS TEXT) AS TEXT) AS BLOB);
    INSERT OR IGNORE INTO own_pins (conv, author, random_id, pinned, clock, dev, to_send)
        SELECT p.conv, m.sender_root, m.random_id, 1, p.pinned_ms,
               coalesce((SELECT substr(v, 49, 32) FROM meta WHERE k = 'cert'), zeroblob(32)), 1
        FROM pinned_messages p JOIN messages m ON m.id = p.message_id AND m.conv = p.conv
        WHERE m.deleted = 0;
    DELETE FROM pinned_messages;
    "#,
    // 19: group admins (§4.8.7), invites (§4.8.8), removal (§4.8.9) and device capabilities
    // (§4.8.10): the admins of the newest epoch and who claimed it, invites sent and received,
    // healing rekeys waiting to go, and what each device's app supports.
    r#"
    ALTER TABLE groups ADD COLUMN admins TEXT NOT NULL DEFAULT '[]';
    ALTER TABLE groups ADD COLUMN claim_by BLOB;
    ALTER TABLE groups ADD COLUMN removed INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE groups ADD COLUMN notice TEXT NOT NULL DEFAULT '';
    CREATE TABLE group_invites_out (
        invite_id BLOB PRIMARY KEY, uid BLOB NOT NULL, root BLOB NOT NULL, dev BLOB NOT NULL,
        sent_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 1,
        next_ms INTEGER NOT NULL, answered INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE group_invites_in (
        uid BLOB PRIMARY KEY, invite_id BLOB NOT NULL, from_root BLOB NOT NULL, title TEXT NOT NULL,
        members TEXT NOT NULL, admins TEXT NOT NULL, received_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL
    );
    CREATE TABLE group_invites_closed (invite_id BLOB PRIMARY KEY, closed_ms INTEGER NOT NULL);
    CREATE TABLE group_heals (
        uid BLOB NOT NULL, epoch INTEGER NOT NULL, due_ms INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (uid, epoch)
    );
    CREATE TABLE device_caps (device_sign BLOB PRIMARY KEY, root BLOB NOT NULL, caps TEXT NOT NULL, hlc_ms INTEGER NOT NULL);
    CREATE TABLE caps_sent_group (uid BLOB PRIMARY KEY, epoch INTEGER NOT NULL, at_ms INTEGER NOT NULL);
    CREATE TABLE caps_sent_contact (root BLOB PRIMARY KEY, devices INTEGER NOT NULL, caps TEXT NOT NULL);
    "#,
    // 20: admins v2 (§4.8.7, §4.8.7.1, §4.8.7.2): who set the state held for the newest epoch and the
    // state before it, the admins a takeover put aside, when each healing rekey went (3 per group a
    // day), and when each root was last heard from (signed time), for the takeover wait.
    r#"
    ALTER TABLE groups ADD COLUMN by_root BLOB;
    ALTER TABLE groups ADD COLUMN before TEXT NOT NULL DEFAULT '';
    ALTER TABLE groups ADD COLUMN displaced TEXT NOT NULL DEFAULT '[]';
    UPDATE groups SET by_root = claim_by;
    ALTER TABLE group_heals ADD COLUMN sent_ms INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE heard (root BLOB PRIMARY KEY, hlc_ms INTEGER NOT NULL);
    "#,
    // 21: the owner (§4.8.7, §4.8.7.1) replaces takeovers: the owner, the order of joining, an owner
    // the members replaced and when, this device's asks as successor (one per group a day), and the
    // signed votes for an ask. `displaced` is no longer read.
    r#"
    ALTER TABLE groups ADD COLUMN owner BLOB;
    ALTER TABLE groups ADD COLUMN ord TEXT NOT NULL DEFAULT '[]';
    ALTER TABLE groups ADD COLUMN prev_owner BLOB;
    ALTER TABLE groups ADD COLUMN succeeded_ms INTEGER NOT NULL DEFAULT 0;
    UPDATE groups SET displaced = '[]';
    CREATE TABLE group_asks (uid BLOB PRIMARY KEY, owner BLOB NOT NULL, at_ms INTEGER NOT NULL);
    CREATE TABLE group_votes (
        uid BLOB NOT NULL, at_ms INTEGER NOT NULL, root BLOB NOT NULL, owner BLOB NOT NULL,
        successor BLOB NOT NULL, json TEXT NOT NULL, stored_ms INTEGER NOT NULL,
        PRIMARY KEY (uid, at_ms, root)
    );
    "#,
    // 22: chat notification mutes (§7.1.2), per chat id of §7.1.1; `here`: changed on this device
    // (not taken from another one).
    r#"
    CREATE TABLE mutes (
        chat_id INTEGER PRIMARY KEY, until_ms INTEGER NOT NULL, updated_ms INTEGER NOT NULL,
        here INTEGER NOT NULL DEFAULT 1
    );
    "#,
];

/// An open store.
pub struct Store {
    pub(crate) db: Connection,
}

impl Store {
    /// Opens (or creates) the database at `path`, encrypted with the 32-byte `key`, and runs any
    /// pending migrations. `":memory:"` opens a throwaway database for tests.
    pub fn open(path: &str, key: &[u8; 32]) -> Result<Self> {
        let db = Connection::open(path)?;
        let k = zeroize::Zeroizing::new(format!("x'{}'", hex::encode(key)));
        db.pragma_update(None, "key", k.as_str())?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        // Fails here, not later, when the key is wrong.
        db.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS schema (version INTEGER NOT NULL)")?;
        let version: i64 =
            db.query_row("SELECT version FROM schema", [], |r| r.get(0)).optional()?.unwrap_or(0);
        if version == 0 {
            db.execute("INSERT INTO schema (version) VALUES (0)", [])?;
        }
        for (i, m) in MIGRATIONS.iter().enumerate().skip(version as usize) {
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(m)?;
            tx.execute("UPDATE schema SET version = ?1", params![i as i64 + 1])?;
            tx.commit()?;
        }
        Ok(Self { db })
    }

    pub(crate) fn meta(&self, k: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.db.query_row("SELECT v FROM meta WHERE k = ?1", params![k], |r| r.get(0)).optional()?)
    }

    pub(crate) fn set_meta(&self, k: &str, v: &[u8]) -> Result<()> {
        self.db.execute(
            "INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = ?2",
            params![k, v],
        )?;
        Ok(())
    }
}
