//! Relay admin over the relay protocol (PROTOCOL §9.7): redeem a host's invite, then ask a linked
//! relay for its stats, each account's mail usage, its audit log and admins, and run its
//! maintenance actions. Each call opens a short session of its own.

use super::{
    DIAL_TIMEOUT, NetError, NetResult, Node, RelaySession, endpoint_id, io, mailbox, now_ms, relay_url,
};
use crate::relay_admin::LinkedRelay;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr};
use std::sync::Arc;
use std::time::Duration;
use veasna_proto::identity::PublicKey;
use veasna_proto::mailbox::Frame;
use veasna_proto::relay_admin::{
    self as ra, AdminInfo, AdminStats, AuditEntry, Blocks, StatsSample, UsageRow, parse_admin_link,
};

/// What an action did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminActionDone {
    /// Items affected (envelopes cleared, registrations dropped, entries changed).
    pub changed: u64,
    /// Bytes freed.
    pub bytes: u64,
    /// `invite`: the one-time link for another admin.
    pub invite: String,
}

const NOT_ADMIN: &str = "This device is no longer an admin of this relay. Link it again with a new invite.";

impl Node {
    /// This device's admin identity (the relay pins it).
    fn admin_secret(&self) -> NetResult<SecretKey> {
        let k = self.core().relay_admin_key().map_err(|e| NetError::Protocol(e.to_string()))?;
        Ok(SecretKey::from_bytes(&k))
    }

    /// A session for admin frames, from an endpoint of its own under this device's admin key
    /// (so any relay works, listed or not). Admin isn't advertised, so any `welcome` will do;
    /// answers may be up to 1 MiB whatever version the relay picked.
    async fn admin_session(
        &self,
        url: &RelayUrl,
        relay_id: &PublicKey,
    ) -> NetResult<(Endpoint, RelaySession)> {
        let map = RelayMap::empty();
        map.insert(url.clone(), Arc::new(iroh::RelayConfig::new(url.clone(), None)));
        let ep = Endpoint::builder(presets::Minimal)
            .secret_key(self.admin_secret()?)
            .relay_mode(RelayMode::Custom(map))
            .clear_ip_transports()
            .bind()
            .await
            .map_err(|e| NetError::Bind(e.to_string()))?;
        let target =
            EndpointAddr { id: endpoint_id(relay_id)?, addrs: [TransportAddr::Relay(url.clone())].into() };
        let conn = tokio::time::timeout(DIAL_TIMEOUT, ep.connect(target, mailbox::RELAY_ALPN))
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Connect(e.to_string()))?;
        let (send, recv) = conn.open_bi().await.map_err(io)?;
        let mut s = RelaySession { conn, send, recv, v2: false };
        s.write(&Frame::Hello { v: mailbox::MAILBOX_VERSION }).await?;
        match s.read().await? {
            Frame::Welcome { .. } => {
                s.v2 = true;
                Ok((ep, s))
            }
            Frame::Error { code, message } => Err(NetError::Refused(format!("{code}: {message}"))),
            _ => Err(NetError::Protocol("expected welcome".into())),
        }
    }

    /// One request to a relay; `error` frames become errors (`forbidden`: no longer an admin).
    async fn admin_ask(&self, url: &RelayUrl, relay_id: &PublicKey, f: Frame) -> NetResult<Frame> {
        let (ep, mut s) = self.admin_session(url, relay_id).await?;
        let r = match s.write(&f).await {
            Ok(()) => s.read().await,
            Err(e) => Err(e),
        };
        let _ = s.send.finish();
        s.conn.close(0u32.into(), b"done");
        ep.close().await;
        match r? {
            Frame::Error { code, .. } if code == "forbidden" => Err(NetError::Refused(NOT_ADMIN.into())),
            Frame::Error { code, .. } if code == "unknown" => {
                Err(NetError::Refused("This relay doesn't offer admin access. Update it.".into()))
            }
            Frame::Error { code, message } => Err(NetError::Refused(format!("{code}: {message}"))),
            Frame::Unknown => Err(NetError::Protocol("unexpected answer".into())),
            other => Ok(other),
        }
    }

    fn linked(&self, relay: &str) -> NetResult<(RelayUrl, LinkedRelay)> {
        let r = self
            .core()
            .linked_relay(relay)
            .map_err(|e| NetError::Protocol(e.to_string()))?
            .ok_or_else(|| NetError::Refused("This relay isn't linked on this device.".into()))?;
        let url = relay_url(&r.relay_url).ok_or_else(|| NetError::Protocol("bad relay URL".into()))?;
        Ok((url, r))
    }

    async fn linked_ask(&self, relay: &str, f: Frame) -> NetResult<Frame> {
        let (url, r) = self.linked(relay)?;
        self.admin_ask(&url, &r.relay_id, f).await
    }

    /// Redeems a host's invite link: this device becomes an admin of that relay.
    pub async fn relay_admin_link(&self, link: &str, label: &str) -> NetResult<LinkedRelay> {
        let l =
            parse_admin_link(link).map_err(|_| NetError::Refused("That isn't a relay admin link.".into()))?;
        let url = relay_url(&l.relay_url)
            .ok_or_else(|| NetError::Refused("The link's relay URL is bad.".into()))?;
        let label: String = label.trim().chars().take(64).collect();
        let f = Frame::AdminRedeem { code: hex::encode(l.code), label: label.clone() };
        match self.admin_ask(&url, &l.relay_id, f).await {
            Ok(Frame::AdminLinked { admin, version, .. }) => {
                let r = LinkedRelay {
                    relay_url: l.relay_url,
                    relay_id: l.relay_id,
                    label: if admin.label.is_empty() { label } else { admin.label },
                    added_ms: now_ms(),
                    version,
                };
                self.core().link_relay(&r).map_err(|e| NetError::Protocol(e.to_string()))?;
                Ok(r)
            }
            Ok(_) => Err(NetError::Protocol("unexpected answer".into())),
            Err(NetError::Refused(m)) if m == NOT_ADMIN => Err(NetError::Refused(
                "This invite was already used or has expired. Make a new one on the relay.".into(),
            )),
            Err(e) => Err(e),
        }
    }

    /// Relays this device is an admin of.
    pub fn relay_admin_relays(&self) -> Vec<LinkedRelay> {
        self.core().linked_relays().unwrap_or_default()
    }

    /// Stats now, with history (`none`, `day` or `month`).
    pub async fn relay_admin_stats(
        &self,
        relay: &str,
        history: &str,
    ) -> NetResult<(AdminStats, Vec<StatsSample>)> {
        let history = if ra::HISTORIES.contains(&history) { history } else { "none" };
        match self.linked_ask(relay, Frame::AdminStats { history: history.into() }).await? {
            Frame::AdminStatsOk { stats, history } => {
                let _ = self.core().set_linked_relay_version(relay, &stats.version);
                Ok((*stats, history))
            }
            _ => Err(NetError::Protocol("unexpected answer".into())),
        }
    }

    /// One page of mail usage per account: (total accounts, rows).
    pub async fn relay_admin_usage(
        &self,
        relay: &str,
        sort: &str,
        offset: u32,
        limit: u32,
    ) -> NetResult<(u64, Vec<UsageRow>)> {
        let sort = if ra::USAGE_SORTS.contains(&sort) { sort } else { "bytes" };
        let f = Frame::AdminUsage { sort: sort.into(), offset, limit: limit.clamp(1, ra::MAX_USAGE_PAGE) };
        match self.linked_ask(relay, f).await? {
            Frame::AdminUsageOk { total, items, .. } => Ok((total, items)),
            _ => Err(NetError::Protocol("unexpected answer".into())),
        }
    }

    /// The newest audit entries, older than `before_ms` when set.
    pub async fn relay_admin_audit(
        &self,
        relay: &str,
        limit: u32,
        before_ms: Option<i64>,
    ) -> NetResult<Vec<AuditEntry>> {
        match self.linked_ask(relay, Frame::AdminAudit { limit: limit.clamp(1, 500), before_ms }).await? {
            Frame::AdminAuditOk { entries } => Ok(entries),
            _ => Err(NetError::Protocol("unexpected answer".into())),
        }
    }

    /// The relay's admins and what they blocked.
    pub async fn relay_admin_admins(&self, relay: &str) -> NetResult<(Vec<AdminInfo>, Blocks)> {
        match self.linked_ask(relay, Frame::AdminAdmins {}).await? {
            Frame::AdminAdminsOk { admins, blocks } => Ok((admins, blocks)),
            _ => Err(NetError::Protocol("unexpected answer".into())),
        }
    }

    /// Runs a maintenance action (`relay_admin::action`).
    pub async fn relay_admin_action(
        &self,
        relay: &str,
        action: &str,
        target: &str,
        label: &str,
    ) -> NetResult<AdminActionDone> {
        if !ra::action::ALL.contains(&action) {
            return Err(NetError::Refused(format!("unknown action {action}")));
        }
        let f = Frame::AdminAction {
            action: action.into(),
            target: target.trim().into(),
            label: label.trim().into(),
        };
        match self.linked_ask(relay, f).await? {
            Frame::AdminActionOk { changed, bytes, invite, .. } => {
                Ok(AdminActionDone { changed, bytes, invite })
            }
            _ => Err(NetError::Protocol("unexpected answer".into())),
        }
    }

    /// Unlinks a relay: asks it to revoke this device (when it still can), then forgets it.
    pub async fn relay_admin_unlink(&self, relay: &str) -> NetResult<()> {
        let me = hex::encode(self.admin_secret()?.public().as_bytes());
        if let Err(e) = self.relay_admin_action(relay, ra::action::REVOKE, &me, "").await {
            tracing::debug!("revoke on unlink: {e}");
        }
        self.core().unlink_relay(relay).map_err(|e| NetError::Protocol(e.to_string()))?;
        Ok(())
    }

    /// Keeps relay admin access the same on every own device (§9.7.1), every 20 s.
    pub(super) async fn relay_admin_loop(self: Arc<Self>) {
        tokio::time::sleep(Duration::from_secs(10)).await;
        loop {
            self.relay_admin_sync().await;
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    }

    /// One round: redeem the invites other own devices passed to this one, then invite the own
    /// devices that aren't admins of this device's relays yet. Each device gets an admin key of
    /// its own, so one can be removed without the others.
    pub async fn relay_admin_sync(&self) {
        let now = now_ms();
        let inbox = self.core().relay_admin_inbox(now).unwrap_or_default();
        let mut done = Vec::new();
        let mut linked = false;
        for (link, relay_url) in inbox {
            if matches!(self.core().linked_relay(&relay_url), Ok(Some(_))) {
                done.push(relay_url);
                let _ = self.core().relay_admin_inbox_remove(&link);
                continue;
            }
            match self.relay_admin_link(&link, &self.device_name()).await {
                Ok(r) => {
                    done.push(r.relay_url);
                    linked = true;
                    let _ = self.core().relay_admin_inbox_remove(&link);
                }
                // Used, expired or not offered: the other device sends a new one later.
                Err(NetError::Refused(why)) => {
                    tracing::debug!("relay admin invite from an own device: {why}");
                    let _ = self.core().relay_admin_inbox_remove(&link);
                }
                Err(e) => tracing::debug!("relay admin invite from an own device, later: {e}"),
            }
        }
        if !done.is_empty() {
            if let Err(e) = self.core().send_relay_admin_done(done, now) {
                tracing::debug!("relay admin done note: {e}");
            }
            self.kick();
        }
        if linked {
            let _ = self.events.send(crate::Event::RelayAdminLinked);
        }
        let due = self.core().relay_admin_shares_due(now).unwrap_or_default();
        let me = self.core().cert().device_sign_pub;
        let mut shares = Vec::new();
        for (r, device) in due {
            // Only for a device that is online now (it talked to us lately): an invite lives 15
            // minutes, so one for a device that is off would only expire. And of the relay's
            // admin devices online now, only the one with the lowest signing key asks.
            if !self.heard_within(&device, now, ONLINE_MS) {
                continue;
            }
            let admins = self.core().relay_admin_known_admins(&r.relay_url).unwrap_or_default();
            if admins.iter().any(|a| *a < me && self.heard_within(a, now, ONLINE_MS)) {
                continue;
            }
            // Asked or not, wait before asking this relay for this device again: longer after
            // each invite sent (share_wait), the shortest wait after a refused ask.
            match self.relay_admin_action(&r.relay_url, ra::action::INVITE, "", "").await {
                Ok(d) if !d.invite.is_empty() => {
                    let _ = self.core().relay_admin_invited(&r.relay_url, &device, now);
                    shares.push(ra::AdminShare { device: hex::encode(device), link: d.invite });
                }
                Ok(_) => {
                    let _ = self.core().relay_admin_ask_failed(&r.relay_url, &device, now);
                }
                Err(e) => {
                    let _ = self.core().relay_admin_ask_failed(&r.relay_url, &device, now);
                    tracing::debug!("relay admin invite for an own device: {e}");
                }
            }
        }
        if !shares.is_empty() {
            if let Err(e) = self.core().send_relay_admin_shares(shares, now) {
                tracing::debug!("relay admin shares note: {e}");
            }
            self.kick();
        }
    }

    /// A public `@@name` for an account root: the one on this device, else asked of the relays
    /// that keep names (and kept when its certificate checks out).
    pub async fn relay_admin_name(&self, root: &PublicKey) -> Option<String> {
        if let Ok(Some(v)) = self.core().name_view(root) {
            return Some(v.cert.name);
        }
        for (url, id) in self.rep_relays() {
            if let Ok(Some((cert, witnesses))) = self.ask_name_cert(&url, &id, root).await {
                if self.core().keep_name(root, &cert, &witnesses, now_ms()).is_ok()
                    && let Ok(Some(v)) = self.core().name_view(root)
                {
                    return Some(v.cert.name);
                }
                break;
            }
        }
        None
    }
}

/// A device that talked to us this recently counts as online for relay admin invites.
const ONLINE_MS: i64 = 10 * 60_000;
