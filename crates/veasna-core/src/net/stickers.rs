//! Publishing one's own P2P sticker packs to relays (PROTOCOL §5.6.3): register our mailbox in a
//! session with a relay that offers `stickers`, put the signed pack, then the files it misses.

use super::{NetError, NetResult, Node, mailbox, now_ms, relay_url};
use crate::stickers::{NewSticker, OwnPack};

/// Relays a pack is published to.
const PUBLISH_RELAYS: usize = 2;

impl Node {
    /// A session with one of our own mailbox relays that keeps stickers, our mailbox registered
    /// in it. Returns the session and the relay's base URL.
    async fn sticker_sessions(&self) -> Vec<(super::RelaySessionV2, String)> {
        let own = self.core().own_mailboxes().unwrap_or_default();
        let mut out = Vec::new();
        for m in own {
            if out.len() >= PUBLISH_RELAYS {
                break;
            }
            let (Some(url), Ok(id)) = (relay_url(&m.relay_url), hex::decode(&m.endpoint_id_hex)) else {
                continue;
            };
            let Ok(id) = <[u8; 32]>::try_from(id.as_slice()) else { continue };
            let Ok(mut s) = self.relay_session_for(&url, &id, mailbox::MAILBOX_VERSION, "stickers").await
            else {
                continue;
            };
            let (cert, sig, passes) = {
                let c = self.core();
                (
                    hex::encode(c.cert().to_bytes()),
                    hex::encode(c.register_sig(&id, &s.challenge)),
                    c.own_passes().unwrap_or_default(),
                )
            };
            if s.write(&mailbox::Frame::Register { cert, sig, passes, visibility: String::new() })
                .await
                .is_err()
            {
                continue;
            }
            if let Ok(mailbox::Frame::Registered { .. }) = s.read().await {
                out.push((s, crate::relays::base_url(&m.relay_url)));
            }
        }
        out
    }

    /// Publishes (or updates) one of our P2P packs: signs a new version, hands it and its files
    /// to up to two of our mailbox relays that keep stickers, and keeps it on this device.
    /// Returns the pack as apps read it (`crate::stickers::p2p_pack_json`).
    pub async fn publish_sticker_pack(
        &self,
        pack: &str,
        title: &str,
        icon: &str,
        stickers: Vec<NewSticker>,
    ) -> NetResult<serde_json::Value> {
        let (doc, cert, sig) = self
            .core()
            .sign_sticker_pack(pack, title, icon, &stickers, now_ms())
            .map_err(|e| NetError::Refused(e.to_string()))?;
        let relays = self.put_sticker_pack(&doc, &cert, &sig).await?;
        let own = OwnPack { doc, cert, sig, relays };
        self.core().keep_own_sticker_pack(own.clone()).map_err(|e| NetError::Protocol(e.to_string()))?;
        own.json().ok_or_else(|| NetError::Protocol("pack".into()))
    }

    /// Hands every pack we published to our relays again (same version, so nothing changes but
    /// how long they keep it) and re-sends files they lost. Returns how many packs a relay took.
    pub async fn renew_sticker_packs(&self) -> usize {
        let packs = self.core().own_sticker_packs().unwrap_or_default();
        let mut n = 0;
        for p in packs {
            if let Ok(relays) = self.put_sticker_pack(&p.doc, &p.cert, &p.sig).await {
                n += 1;
                if relays != p.relays {
                    let _ = self.core().keep_own_sticker_pack(OwnPack { relays, ..p });
                }
            }
        }
        n
    }

    async fn put_sticker_pack(&self, doc: &str, cert: &str, sig: &str) -> NetResult<Vec<String>> {
        let sessions = self.sticker_sessions().await;
        if sessions.is_empty() {
            return Err(NetError::Refused("None of your relays keeps sticker packs right now.".into()));
        }
        let mut took = Vec::new();
        let mut last = NetError::Refused("No relay took the pack.".into());
        for (mut s, base) in sessions {
            let r: NetResult<()> = async {
                s.write(&mailbox::Frame::StkPut { doc: doc.into(), cert: cert.into(), sig: sig.into() })
                    .await?;
                let missing = match s.read().await? {
                    mailbox::Frame::StkPutOk { missing, .. } => missing,
                    mailbox::Frame::Error { code, message } => {
                        return Err(NetError::Refused(format!("{code}: {message}")));
                    }
                    other => return Err(NetError::Protocol(format!("expected stk_put_ok, got {other:?}"))),
                };
                for sha in missing {
                    let data = self.core().own_sticker_file(&sha).ok().flatten().ok_or_else(|| {
                        NetError::Refused("A sticker's file is missing on this device.".into())
                    })?;
                    s.write(&mailbox::Frame::StkFile { sha256: sha, data: hex::encode(data) }).await?;
                    match s.read().await? {
                        mailbox::Frame::StkOk {} => {}
                        mailbox::Frame::Error { code, message } => {
                            return Err(NetError::Refused(format!("{code}: {message}")));
                        }
                        other => return Err(NetError::Protocol(format!("expected stk_ok, got {other:?}"))),
                    }
                }
                Ok(())
            }
            .await;
            s.close();
            match r {
                Ok(()) => took.push(base),
                Err(e) => last = e,
            }
        }
        if took.is_empty() { Err(last) } else { Ok(took) }
    }

    /// Takes one of our packs down from our relays and forgets it here. Stickers already sent
    /// keep showing for whoever has the files.
    pub async fn remove_sticker_pack(&self, pack: &str) -> NetResult<()> {
        for (mut s, _) in self.sticker_sessions().await {
            let _ = s.write(&mailbox::Frame::StkRemove { root: String::new(), pack: pack.into() }).await;
            let _ = s.read().await;
            s.close();
        }
        self.core().forget_own_sticker_pack(pack).map_err(|e| NetError::Protocol(e.to_string()))
    }
}
