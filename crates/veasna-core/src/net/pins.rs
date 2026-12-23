//! Sends pins to the account's other devices (PROTOCOL §7.4): marked rows leave within about
//! 3 s, and a pins snapshot is asked for at most once a day.

use super::{Node, now_ms};
use std::sync::Arc;
use std::time::Duration;

/// How often marked pins are looked for in the foreground, and in the background.
const PINS_EVERY: Duration = Duration::from_secs(3);
const PINS_EVERY_BACKGROUND: Duration = Duration::from_secs(30);

impl Node {
    /// Sends marked pin rows every few seconds and asks for a snapshot when the last ask is a day
    /// old. Only a local pin or unpin marks a row, so this loop sends nothing on its own.
    pub(super) async fn pins_loop(self: Arc<Self>) {
        loop {
            let sent = {
                let mut core = self.core();
                if let Err(e) = core.ask_own_pins(now_ms()) {
                    tracing::debug!("pins snapshot ask: {e}");
                }
                core.send_own_pins(now_ms())
            };
            match sent {
                Ok(0) => {}
                Ok(n) => {
                    tracing::debug!("sent {n} pin notes");
                    self.kick();
                }
                // The rows stay marked and go with the next try.
                Err(e) => tracing::debug!("pin notes: {e}"),
            }
            let every = if self.in_background() { PINS_EVERY_BACKGROUND } else { PINS_EVERY };
            tokio::time::sleep(every).await;
        }
    }
}
