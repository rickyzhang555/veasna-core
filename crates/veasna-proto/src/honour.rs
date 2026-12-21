//! Honour badges: owner-signed certificates. PROTOCOL §2.6.

use crate::identity::PublicKey;
use crate::util::{arr, u32_at, u64_at, verify_strict};
use crate::{Error, Result};

/// Magic of an honour certificate.
pub const HONOUR_MAGIC: &[u8; 16] = b"veasna-honour-v1";
/// Length of an honour certificate.
pub const HONOUR_LEN: usize = 164;

/// Badge bits (PROTOCOL §2.6). Other bits are reserved: signed, but not shown.
pub mod bits {
    pub const TESTER: u32 = 1 << 0;
    pub const SUPPORTER: u32 = 1 << 1;
    pub const CONTRIBUTOR: u32 = 1 << 2;
    pub const VERIFIED: u32 = 1 << 3;
    pub const OFFICIAL: u32 = 1 << 4;
    /// Early Bird: one of the first people to use the app. It counts as no badge for endorsing
    /// or reputation; relays give it the badge mailbox limits.
    pub const EARLY_BIRD: u32 = 1 << 5;
    /// Every bit this version knows.
    pub const KNOWN: u32 = TESTER | SUPPORTER | CONTRIBUTOR | VERIFIED | OFFICIAL | EARLY_BIRD;
    /// Badges that count as "has a badge" for endorsing (PROTOCOL §2.7): every known bit but the
    /// display-only Early Bird.
    pub const RANKED: u32 = KNOWN & !EARLY_BIRD;
}

/// The project owner's root key, the trusted issuer of official builds.
pub const OWNER_ISSUER: PublicKey = hex32("1b78e5450cc1297f6e4b9f9b0d1b04019755f316bb85e68734afac011ae2bdcf");
/// The owner's offline backup issuer key.
pub const OWNER_BACKUP_ISSUER: PublicKey =
    hex32("e8f1c73da90a18468e304460297046eb258e789ea2b712ed7df84564e5adb9d1");
/// Trusted issuers of official builds.
pub const TRUSTED_ISSUERS: [PublicKey; 2] = [OWNER_ISSUER, OWNER_BACKUP_ISSUER];

const fn hex32(s: &str) -> [u8; 32] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex"),
        }
    }
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nib(b[2 * i]) << 4 | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// A verified honour certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HonourCert {
    pub subject: PublicKey,
    /// Raw bits, reserved ones included. Use [`HonourCert::known_badges`] for display.
    pub badges: u32,
    pub serial: u64,
    pub issued_at_ms: u64,
    pub issuer: PublicKey,
    /// The full 164 bytes, kept so it can be passed on unchanged.
    pub raw: Vec<u8>,
}

impl HonourCert {
    /// Checks length, magic, a trusted issuer and the strict signature.
    pub fn verify(b: &[u8], trusted: &[PublicKey]) -> Result<Self> {
        if b.len() != HONOUR_LEN {
            return Err(Error::WrongLength);
        }
        if &b[..16] != HONOUR_MAGIC {
            return Err(Error::WrongMagic);
        }
        let issuer: PublicKey = arr(b, 68);
        if !trusted.contains(&issuer) {
            return Err(Error::UntrustedSigner);
        }
        verify_strict(&issuer, &b[..100], &arr(b, 100))?;
        let issued_at_ms = u64_at(b, 60);
        if issued_at_ms > i64::MAX as u64 {
            return Err(Error::Malformed("issued_at_ms"));
        }
        Ok(Self {
            subject: arr(b, 16),
            badges: u32_at(b, 48),
            serial: u64_at(b, 52),
            issued_at_ms,
            issuer,
            raw: b.to_vec(),
        })
    }

    /// The bits this version can show.
    pub fn known_badges(&self) -> u32 {
        self.badges & bits::KNOWN
    }
}

/// The certificate that decides a person's badges: the newest by `issued_at_ms`, then `serial`,
/// then the greater bytes, so every app picks the same one. PROTOCOL §2.6.
pub fn deciding<'a>(
    certs: impl IntoIterator<Item = &'a HonourCert>,
    subject: &PublicKey,
) -> Option<&'a HonourCert> {
    certs
        .into_iter()
        .filter(|c| &c.subject == subject)
        .max_by(|a, b| (a.issued_at_ms, a.serial, &a.raw).cmp(&(b.issued_at_ms, b.serial, &b.raw)))
}

/// Which check to show: Official beats Verified; bits 3 and 4 together mean Official.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    None,
    Verified,
    Official,
}

/// The check a set of badge bits shows.
pub fn check(badges: u32) -> Check {
    if badges & bits::OFFICIAL != 0 {
        Check::Official
    } else if badges & bits::VERIFIED != 0 {
        Check::Verified
    } else {
        Check::None
    }
}
