//! What a pasted or scanned link is (PROTOCOL §3.6): the one Add box of the apps reads every
//! link through [`link_kind`]. Only links are read here, never bare codes: a pairing code has its
//! own screen.

/// The kinds of link the Add box knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    /// `veasna://contact/…` (or `imcloud://contact/…`): someone's contact card.
    Contact,
    /// `veasna://relay-admin?…`: an invite to be an admin of a relay.
    RelayAdmin,
    /// `veasna://link/…`: a new device showing its code to join this account.
    DeviceLink,
    /// Not a link this app reads.
    Unknown,
}

/// Which kind of link `text` is, by its prefix only (the caller then parses it fully). Spaces
/// and line breaks around it are ignored, and so is the scheme's letter case.
pub fn link_kind(text: &str) -> LinkKind {
    let t = text.trim();
    let lower = t.get(..t.len().min(32)).unwrap_or("").to_ascii_lowercase();
    let has = |p: &str| lower.starts_with(p);
    if has(crate::card::LINK_PREFIX) || has(crate::card::LINK_PREFIX_IMCLOUD) {
        LinkKind::Contact
    } else if has("veasna://relay-admin?") || has("imcloud://relay-admin?") {
        LinkKind::RelayAdmin
    } else if has(crate::link::LINK_PREFIX) {
        LinkKind::DeviceLink
    } else {
        LinkKind::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_by_prefix() {
        assert_eq!(link_kind("  veasna://contact/abc\n"), LinkKind::Contact);
        assert_eq!(link_kind("imcloud://contact/abc"), LinkKind::Contact);
        assert_eq!(link_kind("VEASNA://relay-admin?relay=x"), LinkKind::RelayAdmin);
        assert_eq!(link_kind("imcloud://relay-admin?relay=x"), LinkKind::RelayAdmin);
        assert_eq!(link_kind("veasna://link/AAAA"), LinkKind::DeviceLink);
        // Bare codes are not links.
        assert_eq!(link_kind("12345678"), LinkKind::Unknown);
        assert_eq!(link_kind("https://example.com"), LinkKind::Unknown);
        assert_eq!(link_kind(""), LinkKind::Unknown);
    }
}
