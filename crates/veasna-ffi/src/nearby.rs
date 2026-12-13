//! Nearby chat for the phone apps (PROTOCOL §6.6): people on this Wi-Fi who have Nearby open,
//! waves, chats and Add as contact. Off until the person turns it on; nothing is kept.

use crate::settings::Settings;
use crate::views::UiEvent;
use crate::{Messenger, Res, fail};
use std::sync::Arc;
use veasna_core::nearby::{Nearby, NearbyMessage, NearbyPerson, NearbyState};

/// Someone on Nearby.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NearbyPersonView {
    pub key_hex: String,
    pub name: String,
    pub emoji: String,
    /// "new", "waiting" (you waved), "asked" (they waved), "open".
    pub status: String,
    /// Heard in the last 20 seconds.
    pub here: bool,
    pub wave_text: String,
    pub last_text: String,
    pub last_ms: i64,
    pub unread: u32,
    pub they_offer_contact: bool,
    pub i_offered_contact: bool,
}

impl From<NearbyPerson> for NearbyPersonView {
    fn from(p: NearbyPerson) -> Self {
        Self {
            key_hex: p.key_hex,
            name: p.name,
            emoji: p.emoji,
            status: p.status.as_str().into(),
            here: p.here,
            wave_text: p.wave_text,
            last_text: p.last_text,
            last_ms: p.last_ms,
            unread: p.unread,
            they_offer_contact: p.they_offer_contact,
            i_offered_contact: p.i_offered_contact,
        }
    }
}

/// What the Nearby screen shows.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NearbyStateView {
    /// Visible on Nearby now.
    pub on: bool,
    pub name: String,
    pub emoji: String,
    /// Stays on until then after leaving the screen (0: only while it is open).
    pub visible_until_ms: i64,
    pub people: Vec<NearbyPersonView>,
    pub more_waiting: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct NearbyMessageView {
    pub id: String,
    pub mine: bool,
    pub text: String,
    pub at_ms: i64,
}

impl From<NearbyMessage> for NearbyMessageView {
    fn from(m: NearbyMessage) -> Self {
        Self { id: m.id, mine: m.mine, text: m.text, at_ms: m.at_ms }
    }
}

fn view(on: bool, s: NearbyState) -> NearbyStateView {
    NearbyStateView {
        on,
        name: s.name,
        emoji: s.emoji,
        visible_until_ms: s.visible_until_ms,
        people: s.people.into_iter().map(Into::into).collect(),
        more_waiting: s.more_waiting,
    }
}

impl Messenger {
    fn nearby_run(&self) -> Option<Arc<Nearby>> {
        let n = self.nearby.lock().unwrap_or_else(|p| p.into_inner()).clone();
        n.filter(|n| !n.stopped())
    }

    /// Adds everyone who offered their card after we offered ours.
    async fn nearby_add_cards(&self, n: &Nearby) {
        for (_, card) in n.take_cards() {
            let _ = self.add_contact(card, "Met on Nearby".into()).await;
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Messenger {
    /// The name and emoji Nearby will show (the first name of the account until changed).
    pub async fn nearby_profile(&self) -> Vec<String> {
        let s = Settings::load(&self.data);
        let mut name = s.nearby_name.clone();
        if name.is_empty()
            && let Ok(node) = self.node().await
        {
            name = node.core().name().split_whitespace().next().unwrap_or("").to_owned();
        }
        let emoji = if s.nearby_emoji.is_empty() { "👋".to_owned() } else { s.nearby_emoji };
        vec![name, emoji]
    }

    /// Turns Nearby on (or changes the name and emoji shown). Anyone on this Wi-Fi who opens
    /// Nearby can see them.
    pub async fn nearby_open(self: Arc<Self>, name: String, emoji: String) -> Res<NearbyStateView> {
        let name = name.trim().to_owned();
        if name.is_empty() {
            return Err(fail("Choose a name to show on Nearby."));
        }
        let mut s = Settings::load(&self.data);
        s.nearby_name = name.clone();
        s.nearby_emoji = emoji.trim().to_owned();
        s.save(&self.data)?;
        if let Some(n) = self.nearby_run() {
            n.set_profile(&name, &emoji);
            n.stay(0);
            return Ok(view(true, n.state()));
        }
        let n =
            Nearby::start(&name, &emoji).await.map_err(|e| fail(format!("Nearby could not start: {e}.")))?;
        *self.nearby.lock().unwrap_or_else(|p| p.into_inner()) = Some(n.clone());
        let mut rx = n.subscribe();
        let me = Arc::downgrade(&self);
        let run = Arc::downgrade(&n);
        tokio::spawn(async move {
            while rx.recv().await.is_ok() {
                let (Some(this), Some(run)) = (me.upgrade(), run.upgrade()) else { break };
                this.nearby_add_cards(&run).await;
                this.emit(UiEvent::simple("nearby", ""));
                if run.stopped() {
                    break;
                }
            }
        });
        n.scan().await;
        Ok(view(true, n.state()))
    }

    /// The Nearby screen was left: turns Nearby off unless it should stay visible.
    pub async fn nearby_close(&self) {
        if let Some(n) = self.nearby_run() {
            n.close().await;
        }
    }

    /// Turns Nearby off now: says goodbye and forgets every chat.
    pub async fn nearby_stop(&self) {
        if let Some(n) = self.nearby_run() {
            n.stop().await;
        }
    }

    /// Stays visible this many minutes (at most 30) after leaving the screen; 0 cancels.
    pub async fn nearby_stay(&self, minutes: u32) -> Res<()> {
        let n = self.nearby_run().ok_or_else(|| fail("Nearby is off."))?;
        n.stay(minutes);
        Ok(())
    }

    pub async fn nearby_state(&self) -> NearbyStateView {
        match self.nearby_run() {
            Some(n) => view(true, n.state()),
            None => {
                let p = self.nearby_profile().await;
                let (name, emoji) =
                    (p.first().cloned().unwrap_or_default(), p.get(1).cloned().unwrap_or_default());
                view(false, NearbyState { name, emoji, ..Default::default() })
            }
        }
    }

    /// Looks for people now.
    pub async fn nearby_scan(&self) {
        if let Some(n) = self.nearby_run() {
            n.scan().await;
        }
    }

    /// Sends text: a wave when there is no chat yet.
    pub async fn nearby_send(&self, key_hex: String, text: String) -> Res<()> {
        let n = self.nearby_run().ok_or_else(|| fail("Nearby is off."))?;
        n.send(&key_hex, &text).await.map_err(|e| fail(e.0))
    }

    /// Answers a wave: "accept", "ignore" or "block". "block" works in an open chat too.
    pub async fn nearby_answer(&self, key_hex: String, answer: String) -> Res<()> {
        let n = self.nearby_run().ok_or_else(|| fail("Nearby is off."))?;
        match answer.as_str() {
            "accept" => n.accept(&key_hex).await.map_err(|e| fail(e.0)),
            "ignore" => {
                n.ignore(&key_hex);
                Ok(())
            }
            "block" => {
                n.block(&key_hex);
                Ok(())
            }
            _ => Err(fail("Unknown answer.")),
        }
    }

    /// Offers your contact card in an open chat. Returns true when they had offered theirs too and
    /// were added as a contact.
    pub async fn nearby_add_contact(&self, key_hex: String) -> Res<bool> {
        let n = self.nearby_run().ok_or_else(|| fail("Nearby is off."))?;
        let mine = self.my_link().await?;
        match n.add_contact(&key_hex, &mine).await.map_err(|e| fail(e.0))? {
            Some(card) => {
                self.add_contact(card, "Met on Nearby".into()).await?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// A chat's messages, oldest first; marks it read.
    pub async fn nearby_messages(&self, key_hex: String) -> Vec<NearbyMessageView> {
        self.nearby_run()
            .map(|n| n.messages(&key_hex).into_iter().map(Into::into).collect())
            .unwrap_or_default()
    }
}
