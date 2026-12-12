//! Quick Drop for the phone apps (PROTOCOL §6.5): nearby devices, sending files and folders,
//! answering a contact's drop, and the list of drops.

use crate::views::UiEvent;
use crate::{Messenger, Res, fail};
use std::path::PathBuf;
use std::sync::Arc;
use veasna_core::quickdrop::{DropInfo, Nearby, QdEvent, QuickDrop};

/// A device on this Wi-Fi that takes drops from this one.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NearbyView {
    pub device_hex: String,
    pub root_hex: String,
    /// Its own name, or "" until it answered.
    pub device_name: String,
    /// One of your own devices (else a contact's).
    pub own: bool,
}

impl From<Nearby> for NearbyView {
    fn from(n: Nearby) -> Self {
        Self { device_hex: n.device_hex, root_hex: n.root_hex, device_name: n.device_name, own: n.own }
    }
}

/// One drop, sent or taken.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DropView {
    pub id: String,
    pub incoming: bool,
    pub own: bool,
    pub root_hex: String,
    pub device_name: String,
    /// The top-level files and folders.
    pub names: Vec<String>,
    pub files: u32,
    pub total_bytes: u64,
    /// "waiting", "sending", "receiving", "done", "declined", "failed".
    pub state: String,
    /// Why it failed or was declined, in plain words.
    pub reason: String,
    /// Where the files were saved.
    pub saved_to: Vec<String>,
    pub at_ms: i64,
}

impl From<DropInfo> for DropView {
    fn from(d: DropInfo) -> Self {
        Self {
            id: d.id,
            incoming: d.incoming,
            own: d.own,
            root_hex: d.root_hex,
            device_name: d.device_name,
            names: d.names,
            files: d.files,
            total_bytes: d.total,
            state: d.state,
            reason: d.reason,
            saved_to: d.saved_to,
            at_ms: d.at_ms,
        }
    }
}

/// The app event for a Quick Drop event: `drop_devices`; `drop_offer` (`note` = drop id, `name`
/// = device, `contact_hex` = who); `drop_progress` (`note` = id, `id` = bytes done); `drop_done`
/// (`note` = id). Read the details with `drops`.
pub(crate) fn ui_event(ev: QdEvent) -> UiEvent {
    match ev {
        QdEvent::Devices => UiEvent::simple("drop_devices", ""),
        QdEvent::Offer(d) => UiEvent {
            name: d.device_name.clone(),
            note: d.id.clone(),
            ..UiEvent::simple("drop_offer", &d.root_hex)
        },
        QdEvent::Progress { id, done, .. } => {
            UiEvent { note: id, id: done as i64, ..UiEvent::simple("drop_progress", "") }
        }
        QdEvent::Finished(d) => UiEvent {
            note: d.id.clone(),
            error: d.reason.clone(),
            ..UiEvent::simple("drop_done", &d.root_hex)
        },
    }
}

impl Messenger {
    async fn drop(&self) -> Res<Arc<QuickDrop>> {
        self.node()
            .await?
            .quick_drop()
            .ok_or_else(|| fail("Quick Drop is off. Turn on \"Find devices on this network\" in Settings."))
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Messenger {
    /// Own devices and contacts on this Wi-Fi that take drops from this phone.
    pub async fn drop_nearby(&self) -> Vec<NearbyView> {
        self.drop().await.map(|q| q.nearby().into_iter().map(Into::into).collect()).unwrap_or_default()
    }

    /// Sends files and folders (paths on this device) to a nearby device. Returns the drop's id.
    pub async fn drop_send(&self, device_hex: String, paths: Vec<String>) -> Res<String> {
        let q = self.drop().await?;
        q.send(&device_hex, paths.into_iter().map(PathBuf::from).collect()).map_err(fail)
    }

    /// The person's answer to a contact's drop (`drop_offer`). False when it is no longer waiting.
    pub async fn drop_answer(&self, id: String, accept: bool) -> bool {
        self.drop().await.is_ok_and(|q| q.answer(&id, accept))
    }

    /// Drops sent and taken since the app started, newest first.
    pub async fn drops(&self) -> Vec<DropView> {
        self.drop().await.map(|q| q.history().into_iter().map(Into::into).collect()).unwrap_or_default()
    }

    /// Where taken drops are saved.
    pub async fn set_drop_folder(&self, path: String) -> Res<()> {
        self.drop().await?.set_save_dir(PathBuf::from(path));
        Ok(())
    }

    pub async fn drop_folder(&self) -> String {
        self.drop().await.map(|q| q.save_dir().display().to_string()).unwrap_or_default()
    }
}
