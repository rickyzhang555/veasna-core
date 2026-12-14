//! One LAN address per device (PROTOCOL §6.3): a device heard on several networks at once (Wi-Fi
//! and a cable, say) keeps the address in use while that address was heard in the last
//! [`ADDR_HOLD`], so its address doesn't flip with every beacon.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How long the address in use wins over another one heard for the same device.
pub const ADDR_HOLD: Duration = Duration::from_secs(25);

/// The address of one device, as its beacons are heard.
#[derive(Clone, Copy, Debug)]
pub struct HeldAddr {
    pub addr: SocketAddr,
    heard: Instant,
}

impl HeldAddr {
    pub fn new(addr: SocketAddr) -> Self {
        Self { addr, heard: Instant::now() }
    }

    /// Notes a beacon heard from `addr`. Returns true when the address in use changed.
    pub fn heard(&mut self, addr: SocketAddr) -> bool {
        self.heard_at(addr, Instant::now())
    }

    fn heard_at(&mut self, addr: SocketAddr, now: Instant) -> bool {
        if addr == self.addr {
            self.heard = now;
            return false;
        }
        if now.saturating_duration_since(self.heard) < ADDR_HOLD {
            return false;
        }
        self.addr = addr;
        self.heard = now;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_in_use_wins_while_it_is_heard() {
        let wifi: SocketAddr = ([10, 0, 0, 5], 4000).into();
        let cable: SocketAddr = ([10, 0, 1, 5], 4000).into();
        let t0 = Instant::now();
        let mut a = HeldAddr { addr: wifi, heard: t0 };
        // Both networks every few seconds: it stays on Wi-Fi.
        for s in 1..20u64 {
            let t = t0 + Duration::from_secs(s * 2);
            assert!(!a.heard_at(cable, t));
            assert!(!a.heard_at(wifi, t));
            assert_eq!(a.addr, wifi);
        }
        // Wi-Fi goes quiet: after the hold, the cable takes over.
        let last = t0 + Duration::from_secs(38);
        assert!(!a.heard_at(cable, last + Duration::from_secs(10)));
        assert!(a.heard_at(cable, last + ADDR_HOLD + Duration::from_secs(1)));
        assert_eq!(a.addr, cable);
    }
}
