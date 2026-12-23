# 0007 — Relays work out of the box, with public iroh relays as the last resort

- Status: Accepted
- Date: 2026-12-23
- Changes one point of ADR 0004 (public relays were an opt-in, off by default)

## Context
A device got its first signed relay list from a URL set when an app was built. Without that setting
it had no relay at all, so anyone who built the project from source, or forked it, had an app that
worked on the local network only. It also depended wholly on the relays in the list being up.

## Decision
- The newest signed relay list is in the source (`crates/veasna-core/relays.json`) and built in. It
  is checked like any other list, and a newer one from a relay or a peer replaces it.
- Public iroh relays, and the iroh project's address lookup, are used in two cases only: this
  device has no relay at all, or none of its relays works while a public one answers.
- veasna-relays keep their place. A device leaves the public relays again once one of its own
  answers. It stays at least 10 minutes, and longer each time a return doesn't last (up to 6
  hours), so it can't switch back and forth.
- `NetConfig::own_relays_only` turns both off, for tests and closed networks.

## Consequences
- A fresh clone, or a fork, connects at once, with no setup and no veasna-relay of its own.
- Through a public relay, devices that are online at the same time can chat. Offline mail, pairing
  codes, names and badges need a veasna-relay, so they wait until one is reachable.
- While on the public relays, their operator sees which devices connect and when, and the iroh
  lookup service sees each device's key and home relay. Messages stay end-to-end encrypted.
- A fork that puts its own key in `TRUSTED_RELAY_LIST_KEYS` should replace `relays.json` with its
  own signed list. Until it does, its app uses the public relays.

## Updating the built-in list
Replace `crates/veasna-core/relays.json` with the newest signed document, unchanged (relays serve it
at `https://<relay host>/relays.json`), and run `cargo test -p veasna-core relays`. An old built-in
list does no harm while one relay in it is up, because devices fetch the newer one from it.
