//! History between own devices (PROTOCOL §7.2): each side offers the envelope ids it holds per
//! chat, and gets what it lacks, rewrapped for it.

use crate::{Core, Event, Result, key32};
use rusqlite::params;
use veasna_proto::body::Body;
use veasna_proto::envelope::Envelope;
use veasna_proto::frames::{BlobWant, MAX_FETCH_BLOBS, SyncChat};
use veasna_proto::identity::{DeviceCert, dm_conv_uid, local_dm_chat_id};

/// What one answer carries at most, in serialized envelope bytes. The rest comes next round.
const MAX_REPLY_BYTES: usize = 12 * 1024 * 1024;

impl Core {
    /// The conversations history sync covers: every approved contact's, by local chat id.
    fn sync_chats(&self) -> Result<Vec<(i64, [u8; 32])>> {
        let me = self.root();
        Ok(self
            .approved_roots()?
            .iter()
            .map(|r| {
                let conv = dm_conv_uid(&me, r);
                (local_dm_chat_id(&conv) as i64, conv)
            })
            .collect())
    }

    /// Envelope ids and times held for one conversation, from `since_ms` on.
    fn held(&self, conv: &[u8; 32], since_ms: i64) -> Result<Vec<(String, i64, usize)>> {
        let mut st = self.store.db.prepare(
            "SELECT env_id, hlc_ms, length(json) FROM envelopes WHERE conv = ?1 AND hlc_ms >= ?2 ORDER BY hlc_ms",
        )?;
        let rows = st.query_map(params![&conv[..], since_ms], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)? as usize))
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    /// The offer this device opens a history sync with.
    pub fn sync_offer(&self, since_ms: i64) -> Result<Vec<SyncChat>> {
        let mut out = Vec::new();
        for (chat_id, conv) in self.sync_chats()? {
            let held = self.held(&conv, since_ms)?;
            out.push(SyncChat {
                chat_id,
                ids: held.iter().map(|h| h.0.clone()).collect(),
                hlcs: held.iter().map(|h| h.1).collect(),
            });
        }
        Ok(out)
    }

    /// One stored envelope, rewrapped so `to` (another device of ours) can open it.
    fn envelope_for(&self, env_id: &str, to: &DeviceCert) -> Result<Option<Envelope>> {
        let json: Option<String> = rusqlite::OptionalExtension::optional(self.store.db.query_row(
            "SELECT json FROM envelopes WHERE env_id = ?1",
            params![env_id],
            |r| r.get(0),
        ))?;
        let Some(json) = json else { return Ok(None) };
        let mut env = Envelope::from_json(&json)?;
        if env.recipients.is_empty() {
            return Ok(Some(env));
        }
        let ek = self.pq_ek_of_device(&to.device_sign_pub, &to.device_enc_pub)?;
        if env.rewrap(&self.dev, &to.device_enc_pub, ek.as_deref()).is_err() {
            env.rewrap(&self.sync_keys(), &to.device_enc_pub, ek.as_deref())?;
        }
        Ok(Some(env))
    }

    /// Answers another own device's offer: what it lacks (rewrapped for it, oldest first, up to
    /// about 12 MiB) and the ids it holds that this device lacks.
    pub fn sync_answer(
        &self,
        offer: &[SyncChat],
        since_ms: i64,
        to: &DeviceCert,
    ) -> Result<(Vec<Envelope>, Vec<String>)> {
        if to.user_root_pub != self.root() {
            return Err(crate::Error::NotAllowed);
        }
        let mut give = Vec::new();
        let mut want = Vec::new();
        let mut bytes = 0usize;
        for (chat_id, conv) in self.sync_chats()? {
            let theirs: std::collections::HashSet<&str> = offer
                .iter()
                .filter(|c| c.chat_id == chat_id)
                .flat_map(|c| c.ids.iter().map(String::as_str))
                .collect();
            let held = self.held(&conv, since_ms)?;
            let mine: std::collections::HashSet<&str> = held.iter().map(|h| h.0.as_str()).collect();
            for (id, _, len) in &held {
                if !theirs.contains(id.as_str()) && bytes + len <= MAX_REPLY_BYTES {
                    if let Some(env) = self.envelope_for(id, to)? {
                        bytes += len + 200;
                        give.push(env);
                    }
                }
            }
            want.extend(theirs.iter().filter(|id| !mine.contains(**id)).map(|id| id.to_string()));
        }
        Ok((give, want))
    }

    /// The envelopes another own device asked for, rewrapped for it.
    pub fn sync_give(&self, want: &[String], to: &DeviceCert) -> Result<Vec<Envelope>> {
        if to.user_root_pub != self.root() {
            return Err(crate::Error::NotAllowed);
        }
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for id in want {
            if let Some(env) = self.envelope_for(id, to)? {
                bytes += env.ciphertext.len() + 600;
                if bytes > MAX_REPLY_BYTES {
                    break;
                }
                out.push(env);
            }
        }
        Ok(out)
    }

    /// Takes history from another own device. Returns how many were new, and their events.
    pub fn take_history(&mut self, envelopes: &[Envelope], now_ms: i64) -> (u32, Vec<Event>) {
        let mut sorted: Vec<&Envelope> = envelopes.iter().collect();
        // Messages before the edits, deletes and reactions that point at them.
        sorted.sort_by_key(|e| e.hlc_ms);
        let mut n = 0;
        let mut events = Vec::new();
        for e in sorted {
            match self.receive(e, now_ms) {
                Ok(Event::Duplicate) => {}
                Ok(ev) => {
                    n += 1;
                    events.push(ev);
                }
                Err(err) => tracing::debug!("history {}: {err}", e.id),
            }
        }
        (n, events)
    }

    /// Files of stored messages this device doesn't hold yet, to ask an own device for.
    pub fn missing_blobs(&self) -> Result<Vec<BlobWant>> {
        let rows: Vec<String> = {
            let mut st =
                self.store.db.prepare("SELECT body FROM messages WHERE deleted = 0 ORDER BY hlc_ms DESC")?;
            st.query_map([], |r| r.get(0))?.filter_map(|r| r.ok()).collect()
        };
        let mut out: Vec<BlobWant> = Vec::new();
        for body in rows {
            let body = Body::parse(&body);
            // Own devices hand over one-blob files only; a file in parts comes from its sender.
            if crate::file_parts(&body).is_none_or(|p| p.len() != 1) {
                continue;
            }
            let Some(b) = body.blob else { continue };
            if self.has_blob(&b.sha256_hex) || out.iter().any(|w| w.sha256_hex == b.sha256_hex) {
                continue;
            }
            out.push(BlobWant {
                sha256_hex: b.sha256_hex,
                file_key_hex: b.file_key_hex,
                file_name: b.file_name,
            });
            if out.len() >= MAX_FETCH_BLOBS {
                break;
            }
        }
        Ok(out)
    }

    /// True when `device` is another device of this account that we know.
    pub fn is_own_device(&self, device: &[u8; 32], now_ms: i64) -> Result<bool> {
        Ok(self.known_device(&key32(device)?, now_ms)?.is_some_and(|c| {
            c.user_root_pub == self.root() && c.device_sign_pub != self.cert().device_sign_pub
        }))
    }
}
