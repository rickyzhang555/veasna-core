//! Relay admin for the phone apps (PROTOCOL §9.7): link a relay you run with the invite its host
//! printed, then read its stats and each account's mail usage and run its maintenance actions.
//! Relays never show mail content, senders or contact passes.

use crate::{Messenger, Res, fail};
use veasna_core::net::NetError;
use veasna_core::relay_admin::LinkedRelay;
use veasna_proto::relay_admin as ra;

fn admin_error(e: NetError) -> crate::VeasnaError {
    fail(match e {
        NetError::Timeout | NetError::Connect(_) | NetError::Io(_) | NetError::Bind(_) => {
            "Couldn't reach the relay. Check the internet connection and that the relay is running.".into()
        }
        NetError::Refused(words) | NetError::Pairing(words) => words,
        NetError::Protocol(_) => {
            "The relay answered something this app can't read. Update the app or the relay.".into()
        }
        NetError::Cancelled => "Transfer cancelled.".into(),
    })
}

/// What a pasted or scanned link is, for the Add box (PROTOCOL §3.6). Nothing happens until the
/// person confirms in the sheet this describes.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LinkInfoView {
    /// "contact", "relay_admin", "device_link", "invalid" (looks like one but can't be read)
    /// or "unknown" (not a link this app reads; pairing codes have their own screen).
    pub kind: String,
    /// The person's name (contact) or the relay's host (relay admin).
    pub name: String,
    /// The person's identity fingerprint, to compare.
    pub fingerprint: String,
    /// The relay's URL (relay admin), to open it when it is already linked.
    pub target: String,
    /// Already a contact / relay already linked on this device.
    pub known: bool,
    /// The card is this account's own.
    pub is_self: bool,
    /// Why an "invalid" link can't be used.
    pub error: String,
}

/// A relay this device is an admin of.
#[derive(Debug, Clone, uniffi::Record)]
pub struct LinkedRelayView {
    pub relay_url: String,
    pub relay_id_hex: String,
    /// How the relay names this device.
    pub label: String,
    pub added_ms: i64,
    /// The relay's version when last asked (may be empty).
    pub version: String,
}

impl From<LinkedRelay> for LinkedRelayView {
    fn from(r: LinkedRelay) -> Self {
        Self {
            relay_url: r.relay_url,
            relay_id_hex: hex::encode(r.relay_id),
            label: r.label,
            added_ms: r.added_ms,
            version: r.version,
        }
    }
}

/// A relay's stats now. Counters count since the relay started.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RelayStatsView {
    pub version: String,
    pub uptime_secs: u64,
    pub features: Vec<String>,
    pub tls: bool,
    /// 0 when unknown.
    pub cert_expires_ms: i64,
    pub access_mode: String,
    pub connections: u64,
    pub endpoints: u64,
    pub peak_connections: u64,
    pub sessions: u64,
    pub max_sessions: u64,
    pub denied_total: u64,
    pub over_capacity_total: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub bytes_rate_limited: u64,
    pub conns_rate_limited: u64,
    pub has_mailbox: bool,
    pub mailboxes: u64,
    pub max_mailboxes: u64,
    pub mail: u64,
    pub mail_bytes: u64,
    pub max_mail_bytes: u64,
    /// Accounts with a device online now.
    pub online: u64,
    /// Devices online now, and the most at once in the last day and month (0: older relay).
    pub online_devices: u64,
    pub peak_online_devices_day: u64,
    pub peak_online_devices_month: u64,
    pub put: u64,
    pub fetched: u64,
    pub lookups_rate_limited: u64,
    /// Refusals by reason, largest first.
    pub refused: Vec<CountView>,
    pub history: Vec<StatsSampleView>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CountView {
    pub name: String,
    pub count: u64,
}

/// One history point (counters are per minute or per hour).
#[derive(Debug, Clone, uniffi::Record)]
pub struct StatsSampleView {
    pub at_ms: i64,
    pub connections: u64,
    pub mailboxes: u64,
    pub mail: u64,
    pub mail_bytes: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Mail put in during the interval.
    pub put: u64,
    pub refused: u64,
    pub over_capacity: u64,
    /// Devices online (an hour's highest in hour samples; 0 from older relays).
    pub online_devices: u64,
}

/// One account's mail on a relay.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MailUsageView {
    pub mailbox_hex: String,
    pub root_hex: String,
    /// This account.
    pub me: bool,
    /// A contact's name, or empty.
    pub contact_name: String,
    /// Their `@@name` (without `@@`) when this device knows it, or empty.
    pub at_name: String,
    pub mail: u64,
    pub bytes: u64,
    /// 0 when no mail is held.
    pub oldest_ms: i64,
    pub last_seen_ms: i64,
    pub registered_ms: i64,
    pub expires_ms: i64,
    pub max_mail: u64,
    pub max_bytes: u64,
    pub secured: bool,
    pub passes: u64,
    pub visitor: bool,
    pub badge: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MailUsagePage {
    pub total: u64,
    pub rows: Vec<MailUsageView>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AuditEntryView {
    pub at_ms: i64,
    /// An admin's id, or `cli` for the relay's host.
    pub admin: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RelayAdminView {
    pub id_hex: String,
    pub label: String,
    pub added_ms: i64,
    /// 0 when unknown.
    pub last_used_ms: i64,
    pub you: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BlockView {
    pub id_hex: String,
    pub at_ms: i64,
    /// "endpoint" or "account".
    pub kind: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RelayAdminsView {
    pub admins: Vec<RelayAdminView>,
    pub blocks: Vec<BlockView>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AdminActionView {
    pub changed: u64,
    pub bytes: u64,
    /// For "invite": the one-time link.
    pub invite: String,
}

fn stats_view(s: ra::AdminStats, history: Vec<ra::StatsSample>) -> RelayStatsView {
    let m = s.mailbox.clone().unwrap_or_default();
    let mut refused: Vec<CountView> =
        m.refused.iter().map(|(k, v)| CountView { name: k.clone(), count: *v }).collect();
    refused.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    RelayStatsView {
        version: s.version,
        uptime_secs: s.uptime_secs,
        features: s.features,
        tls: s.tls,
        cert_expires_ms: s.cert_expires_ms.unwrap_or(0),
        access_mode: s.access.mode,
        connections: s.access.connections,
        endpoints: s.access.endpoints,
        peak_connections: s.peak_connections,
        sessions: s.sessions,
        max_sessions: s.max_sessions,
        denied_total: s.access.denied_total,
        over_capacity_total: s.access.over_capacity_total,
        bytes_in: s.traffic.bytes_in,
        bytes_out: s.traffic.bytes_out,
        bytes_rate_limited: s.traffic.bytes_rate_limited,
        conns_rate_limited: s.traffic.conns_rate_limited,
        has_mailbox: s.mailbox.is_some(),
        mailboxes: m.mailboxes,
        max_mailboxes: m.max_mailboxes,
        mail: m.mail,
        mail_bytes: m.bytes,
        max_mail_bytes: m.max_bytes,
        online: m.online,
        online_devices: m.online_devices,
        peak_online_devices_day: m.peak_online_devices_day,
        peak_online_devices_month: m.peak_online_devices_month,
        put: m.put,
        fetched: m.fetched,
        lookups_rate_limited: m.lookups_rate_limited,
        refused,
        history: history
            .into_iter()
            .map(|h| StatsSampleView {
                at_ms: h.at_ms,
                connections: h.connections,
                mailboxes: h.mailboxes,
                mail: h.mail,
                mail_bytes: h.mail_bytes,
                bytes_in: h.bytes_in,
                bytes_out: h.bytes_out,
                put: h.put,
                refused: h.refused,
                over_capacity: h.over_capacity,
                online_devices: h.online_devices,
            })
            .collect(),
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Messenger {
    /// Links a relay you run: `link` is what `veasna-relay admin invite` printed (or its QR code).
    pub async fn relay_admin_link(&self, link: String) -> Res<LinkedRelayView> {
        let node = self.node().await?;
        let label = node.device_name();
        Ok(node.relay_admin_link(&link, &label).await.map_err(admin_error)?.into())
    }

    /// Describes a pasted or scanned link for the Add box. Never acts on it.
    pub async fn describe_link(&self, text: String) -> Res<LinkInfoView> {
        use veasna_proto::links::{LinkKind, link_kind};
        let t = text.trim();
        let view = |kind: &str| LinkInfoView {
            kind: kind.into(),
            name: String::new(),
            fingerprint: String::new(),
            target: String::new(),
            known: false,
            is_self: false,
            error: String::new(),
        };
        Ok(match link_kind(t) {
            LinkKind::Unknown => view("unknown"),
            LinkKind::DeviceLink => view("device_link"),
            LinkKind::Contact => match veasna_proto::card::parse_link(t, crate::now()) {
                Ok(card) => {
                    let node = self.node().await?;
                    let c = node.core();
                    let known = c
                        .contacts()
                        .unwrap_or_default()
                        .iter()
                        .any(|x| x.root_hex == hex::encode(card.root_pub));
                    LinkInfoView {
                        name: card.name.clone(),
                        fingerprint: veasna_proto::identity::identity_fingerprint(&card.root_pub),
                        known,
                        is_self: card.root_pub == c.root(),
                        ..view("contact")
                    }
                }
                Err(_) => LinkInfoView {
                    error:
                        "This contact link can't be read. It may be cut off or too old. Ask for a new one."
                            .into(),
                    ..view("invalid")
                },
            },
            LinkKind::RelayAdmin => match ra::parse_admin_link(t) {
                Ok(l) => {
                    let node = self.node().await?;
                    let known = matches!(node.core().linked_relay(&l.relay_url), Ok(Some(_)));
                    let host = l
                        .relay_url
                        .split("://")
                        .nth(1)
                        .and_then(|r| r.split('/').next())
                        .unwrap_or(&l.relay_url)
                        .to_string();
                    LinkInfoView { name: host, target: l.relay_url.clone(), known, ..view("relay_admin") }
                }
                Err(_) => LinkInfoView {
                    error: "This relay invite can't be read. Make a new one on the relay.".into(),
                    ..view("invalid")
                },
            },
        })
    }

    /// Relays this device is an admin of.
    pub async fn relay_admin_relays(&self) -> Res<Vec<LinkedRelayView>> {
        let node = self.node().await?;
        Ok(node.relay_admin_relays().into_iter().map(Into::into).collect())
    }

    /// Stats now; `history` is "none", "day" (per minute) or "month" (per hour).
    pub async fn relay_admin_stats(&self, relay_url: String, history: String) -> Res<RelayStatsView> {
        let node = self.node().await?;
        let (s, h) = node.relay_admin_stats(&relay_url, &history).await.map_err(admin_error)?;
        Ok(stats_view(s, h))
    }

    /// One page of mail usage per account; `sort`: "bytes", "mail", "oldest", "last_seen",
    /// "registered".
    pub async fn relay_admin_usage(
        &self,
        relay_url: String,
        sort: String,
        offset: u32,
        limit: u32,
    ) -> Res<MailUsagePage> {
        let node = self.node().await?;
        let (total, rows) =
            node.relay_admin_usage(&relay_url, &sort, offset, limit).await.map_err(admin_error)?;
        let roots: Vec<String> = rows.iter().map(|r| r.root.clone()).collect();
        let known = node.core().known_as(&roots);
        Ok(MailUsagePage {
            total,
            rows: rows
                .into_iter()
                .zip(known)
                .map(|(r, k)| MailUsageView {
                    mailbox_hex: r.mailbox,
                    root_hex: r.root,
                    me: k.me,
                    contact_name: k.contact,
                    at_name: k.at_name,
                    mail: r.mail,
                    bytes: r.bytes,
                    oldest_ms: r.oldest_ms.unwrap_or(0),
                    last_seen_ms: r.last_seen_ms,
                    registered_ms: r.registered_ms,
                    expires_ms: r.expires_ms,
                    max_mail: r.max_mail,
                    max_bytes: r.max_bytes,
                    secured: r.secured,
                    passes: r.passes,
                    visitor: r.visitor,
                    badge: r.badge,
                })
                .collect(),
        })
    }

    /// Looks up an account's public `@@name` (without `@@`), or empty.
    pub async fn relay_admin_name(&self, root_hex: String) -> Res<String> {
        let node = self.node().await?;
        let mut root = [0u8; 32];
        hex::decode_to_slice(root_hex.trim(), &mut root).map_err(|_| fail("That isn't an account key."))?;
        Ok(node.relay_admin_name(&root).await.unwrap_or_default().trim_start_matches("@@").to_string())
    }

    /// The newest audit log entries (`before_ms` 0: from now).
    pub async fn relay_admin_audit(
        &self,
        relay_url: String,
        limit: u32,
        before_ms: i64,
    ) -> Res<Vec<AuditEntryView>> {
        let node = self.node().await?;
        let entries = node
            .relay_admin_audit(&relay_url, limit, (before_ms > 0).then_some(before_ms))
            .await
            .map_err(admin_error)?;
        Ok(entries
            .into_iter()
            .map(|e| AuditEntryView {
                at_ms: e.at_ms,
                admin: e.admin,
                action: e.action,
                target: e.target,
                detail: e.detail,
            })
            .collect())
    }

    /// The relay's admins and what they blocked.
    pub async fn relay_admin_admins(&self, relay_url: String) -> Res<RelayAdminsView> {
        let node = self.node().await?;
        let (admins, blocks) = node.relay_admin_admins(&relay_url).await.map_err(admin_error)?;
        let block =
            |kind: &str, b: ra::BlockEntry| BlockView { id_hex: b.id, at_ms: b.at_ms, kind: kind.into() };
        Ok(RelayAdminsView {
            admins: admins
                .into_iter()
                .map(|a| RelayAdminView {
                    id_hex: a.id,
                    label: a.label,
                    added_ms: a.added_ms,
                    last_used_ms: a.last_used_ms.unwrap_or(0),
                    you: a.you,
                })
                .collect(),
            blocks: blocks
                .endpoints
                .into_iter()
                .map(|b| block("endpoint", b))
                .chain(blocks.roots.into_iter().map(|b| block("account", b)))
                .collect(),
        })
    }

    /// Runs a maintenance action: "clear_mailbox", "drop_mailbox", "block_endpoint",
    /// "unblock_endpoint", "block_root", "unblock_root", "reload", "prune", "invite", "revoke".
    pub async fn relay_admin_action(
        &self,
        relay_url: String,
        action: String,
        target: String,
        label: String,
    ) -> Res<AdminActionView> {
        let node = self.node().await?;
        let d = node.relay_admin_action(&relay_url, &action, &target, &label).await.map_err(admin_error)?;
        Ok(AdminActionView { changed: d.changed, bytes: d.bytes, invite: d.invite })
    }

    /// Unlinks a relay: it revokes this device (when it still can), and this device forgets it.
    pub async fn relay_admin_unlink(&self, relay_url: String) -> Res<()> {
        let node = self.node().await?;
        node.relay_admin_unlink(&relay_url).await.map_err(admin_error)
    }
}
