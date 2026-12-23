//! Private wallpaper preferences, PROTOCOL §7.1.1.
use crate::{Core, Error, Result};
use sha2::{Digest, Sha256};
use veasna_proto::{
    body::{Body, Wallpaper},
    identity::{PublicKey, local_dm_chat_id},
};

fn valid(v: &str) -> bool {
    matches!(v, "none" | "default" | "doodle" | "dawn" | "ocean" | "forest")
        || v.strip_prefix("jpeg:").is_some_and(|s| {
            s.len() <= 32768
                && s.len() % 2 == 0
                && s.starts_with("ffd8ff")
                && s.ends_with("ffd9")
                && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
}
impl Core {
    /// The chat id of §7.1.1 for a contact's root or a group's id.
    pub(crate) fn sync_chat_id(&self, chat: &PublicKey) -> Result<u64> {
        if !self.knows_group(chat)? {
            return Ok(local_dm_chat_id(&self.conv_of(chat)?));
        }
        let mut digest = Sha256::new();
        digest.update(b"imcloud-p2p-group-v1\0");
        digest.update(chat);
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest.finalize()[..8]);
        Ok(1_400_000_000_000_000 + u64::from_be_bytes(first) % 100_000_000_000_000)
    }
    fn wall_record(&self, id: u64) -> Result<Option<Wallpaper>> {
        Ok(self.store.meta(&format!("wallpaper/{id}"))?.and_then(|b| serde_json::from_slice(&b).ok()))
    }
    /// Returns the synced override, or "default" to use this device's background.
    pub fn wallpaper(&self, chat: &PublicKey) -> Result<String> {
        Ok(self.wall_record(self.sync_chat_id(chat)?)?.map_or_else(|| "default".into(), |w| w.value))
    }
    /// Queues an encrypted own-account note only for an explicit edit.
    pub fn set_wallpaper(&mut self, chat: &PublicKey, value: &str, now_ms: i64) -> Result<()> {
        if !valid(value) || now_ms <= 0 {
            return Err(Error::Invalid("wallpaper"));
        }
        let chat_id = self.sync_chat_id(chat)?;
        let mut updated_ms = now_ms;
        if let Some(old) = self.wall_record(chat_id)? {
            if old.value == value {
                return Ok(());
            }
            updated_ms = updated_ms.max(old.updated_ms.saturating_add(1));
        }
        if updated_ms > now_ms.saturating_add(600_000) {
            return Err(Error::Invalid("wallpaper clock"));
        }
        let w = Wallpaper { chat_id, updated_ms, value: value.into() };
        self.send_own(&Body::note(|b| b.wallpaper = Some(w.clone())), now_ms)?;
        self.merge_wallpaper(&w, now_ms)?;
        Ok(())
    }
    pub(crate) fn merge_wallpaper(&self, w: &Wallpaper, now: i64) -> Result<bool> {
        if !(1_200_000_000_000_000..1_300_000_000_000_000).contains(&w.chat_id)
            && !(1_400_000_000_000_000..1_500_000_000_000_000).contains(&w.chat_id)
        {
            return Ok(false);
        }
        if !valid(&w.value) || w.updated_ms <= 0 || w.updated_ms > now.saturating_add(600_000) {
            return Ok(false);
        }
        if self
            .wall_record(w.chat_id)?
            .is_some_and(|old| (old.updated_ms, &old.value) >= (w.updated_ms, &w.value))
        {
            return Ok(false);
        }
        self.store.set_meta(
            &format!("wallpaper/{}", w.chat_id),
            &serde_json::to_vec(w).map_err(|_| Error::Invalid("wallpaper"))?,
        )?;
        Ok(true)
    }
}
