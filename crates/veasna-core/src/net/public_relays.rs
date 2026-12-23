//! Public iroh relays as the last resort (PROTOCOL §10, ADR 0007).
//!
//! veasna-relays come first: they keep offline mail and serve pairing codes. This device turns to
//! the public iroh relays only when it has no relay to use at all, or when none of its own works
//! while a public one does, and it goes back once its own answer again.

use super::{NetResult, Node, io, list_client};
use iroh::address_lookup::{AddrFilter, PkarrPublisher, PkarrResolver};
use iroh::{Endpoint, RelayMap, RelayUrl};
use std::sync::Arc;
use std::time::Duration;

/// How often to look whether a home relay is connected.
const CHECK_EVERY: Duration = Duration::from_secs(15);
/// Without a home relay this long, ask whether other relays answer.
const DOWN_FOR: Duration = Duration::from_secs(60);
/// Without a home relay this long, use the public relays even if our own answer a ping: they are
/// up, but not for this device.
const REFUSED_FOR: Duration = Duration::from_secs(300);
/// The shortest and longest stay on the public relays. Each return that doesn't last doubles the
/// next stay, so a relay that comes and goes can't make this device switch back and forth.
const MIN_STAY: Duration = Duration::from_secs(600);
const MAX_STAY: Duration = Duration::from_secs(6 * 3600);
/// A return to our own relays that held this long starts the stays from the shortest again.
const STEADY: Duration = Duration::from_secs(3600);
const PING_TIMEOUT: Duration = Duration::from_secs(8);

/// The public relays run by the iroh project.
pub(super) fn relay_map() -> RelayMap {
    iroh::defaults::prod::default_relay_map()
}

/// Whether to turn to the public relays after `down` without a home relay.
fn should_switch(down: Duration, own_answers: bool, public_answers: bool) -> bool {
    public_answers && down >= DOWN_FOR && (!own_answers || down >= REFUSED_FOR)
}

/// How long to stay on the public relays, after a stay of `last` and `held` on our own since.
fn next_stay(last: Option<Duration>, held: Duration) -> Duration {
    match last {
        Some(last) if held < STEADY => (last * 2).min(MAX_STAY),
        _ => MIN_STAY,
    }
}

/// Whether any of these relays answers iroh's own probe, `GET /ping`.
async fn any_answers(client: &reqwest::Client, relays: &[RelayUrl]) -> bool {
    let mut asks = tokio::task::JoinSet::new();
    for r in relays {
        let Ok(u) = r.join("/ping") else { continue };
        let ask = client.get(u).timeout(PING_TIMEOUT).send();
        asks.spawn(async move { ask.await.is_ok_and(|r| r.status().is_success()) });
    }
    while let Some(r) = asks.join_next().await {
        if r.unwrap_or(false) {
            return true;
        }
    }
    false
}

/// Sets where devices are found by key (§6.4): the list's pkarr services and, while on the public
/// relays, the one the iroh project runs. Only our home relay is published, never our addresses.
pub(super) fn set_lookups(endpoint: &Endpoint, listed: &[url::Url], public: bool) -> NetResult<()> {
    let services = endpoint.address_lookup().map_err(io)?;
    let tls = iroh::tls::CaTlsConfig::embedded().client_config(iroh::tls::default_provider()).map_err(io)?;
    services.clear();
    let on = listed.iter().map(|u| (PkarrPublisher::builder(u.clone()), PkarrResolver::builder(u.clone())));
    let public = public.then(|| (PkarrPublisher::n0_dns(), PkarrResolver::n0_dns()));
    for (publisher, resolver) in on.chain(public) {
        let publisher = publisher.addr_filter(AddrFilter::relay_only());
        services.add(publisher.build(endpoint.secret_key().clone(), tls.clone()));
        services.add(resolver.build(tls.clone()));
    }
    tracing::debug!("{} address lookup service(s)", services.len());
    Ok(())
}

impl Node {
    /// Watches the home relay, and moves to the public relays and back (see the module's words).
    /// `own`: the relays this device started with; `lookups`: the list's pkarr services.
    pub(super) async fn public_relays_loop(self: Arc<Self>, own: Vec<RelayUrl>, lookups: Vec<url::Url>) {
        let client = match list_client() {
            Ok(c) => c,
            Err(e) => return tracing::warn!("public relays off: {e}"),
        };
        let map = relay_map();
        // A relay the person added themselves stays, even if it is a public one.
        let public: Vec<RelayUrl> = map.urls::<Vec<_>>().into_iter().filter(|u| !own.contains(u)).collect();
        let mut last_stay = None;
        loop {
            let back = tokio::time::Instant::now();
            self.wait_until_cut_off(&client, &own, &public).await;
            let stay = next_stay(last_stay, back.elapsed());
            last_stay = Some(stay);
            tracing::info!("no relay of our own works: using the public iroh relays");
            for u in &public {
                if let Some(cfg) = map.get(u) {
                    self.endpoint.insert_relay(u.clone(), cfg).await;
                }
            }
            if let Err(e) = set_lookups(&self.endpoint, &lookups, true) {
                tracing::debug!("address lookup: {e}");
            }
            self.kick();
            loop {
                tokio::time::sleep(stay).await;
                if self.endpoint.is_closed() {
                    return;
                }
                if any_answers(&client, &own).await {
                    break;
                }
            }
            tracing::info!("our own relays answer again: leaving the public iroh relays");
            for u in &public {
                self.endpoint.remove_relay(u).await;
            }
            if let Err(e) = set_lookups(&self.endpoint, &lookups, false) {
                tracing::debug!("address lookup: {e}");
            }
        }
    }

    /// Returns once this device has been without a home relay long enough to need the public ones.
    async fn wait_until_cut_off(&self, client: &reqwest::Client, own: &[RelayUrl], public: &[RelayUrl]) {
        let mut up = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            if self.home_relay().is_some() || self.endpoint.is_closed() {
                up = tokio::time::Instant::now();
                continue;
            }
            let down = up.elapsed();
            if down < DOWN_FOR {
                continue;
            }
            let (own, public) = tokio::join!(any_answers(client, own), any_answers(client, public));
            if should_switch(down, own, public) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn mins(m: u64) -> Duration {
        Duration::from_secs(m * 60)
    }

    #[test]
    fn the_public_relays_are_the_last_resort() {
        assert!(!should_switch(Duration::from_secs(30), false, true), "too early");
        assert!(should_switch(mins(1), false, true), "ours are down");
        assert!(!should_switch(mins(1), true, true), "ours answer: give them time");
        assert!(should_switch(mins(5), true, true), "ours answer, but don't take this device");
        assert!(!should_switch(mins(500), false, false), "no internet: nothing to switch to");
    }

    #[test]
    fn a_relay_that_comes_and_goes_settles() {
        // Every return fails after two minutes: the stays grow to the longest, so a day has few
        // switches instead of one every few minutes.
        let (mut t, mut last, mut switches) = (Duration::ZERO, None, 0);
        while t < mins(24 * 60) {
            let stay = next_stay(last, mins(2));
            t += stay + mins(2);
            last = Some(stay);
            switches += 1;
        }
        assert_eq!(last, Some(MAX_STAY));
        assert!(switches <= 9, "{switches} switches in a day");
        assert_eq!(next_stay(last, STEADY), MIN_STAY, "a steady return starts over");
    }
}
