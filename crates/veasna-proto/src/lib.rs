//! `veasna-proto`: the Veasna P2P protocol as pure functions.
//!
//! Everything here takes bytes and returns bytes: no I/O, no async, no clock (callers pass
//! `now_ms`). Each module names the PROTOCOL.md sections it implements, and
//! `tests/vectors.rs` checks every module against `test-vectors/vectors.json`.
//!
//! Written clean-room from PROTOCOL.md (see docs/adr/0001-clean-room.md).

pub mod beacon;
pub mod blob;
pub mod body;
pub mod card;
pub mod envelope;
mod error;
pub mod frames;
pub mod group;
pub mod group_admin;
pub mod honour;
pub mod identity;
pub mod link;
pub mod links;
pub mod mailbox;
pub mod media;
pub mod mldsa;
#[cfg(not(target_arch = "wasm32"))]
pub mod nearby;
pub mod pairing;
pub mod pins;
pub mod pq;
#[cfg(not(target_arch = "wasm32"))]
pub mod quickdrop;
pub mod relay_admin;
pub mod relay_list;
pub mod rep;
pub mod shake;
pub mod sticker;
mod util;

pub use error::{Error, Result};

/// SHA-256, the `H(x)` of PROTOCOL.md.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
