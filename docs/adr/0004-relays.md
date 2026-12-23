# 0004 — Veasna relays only, plain iroh relays off by default

- Status: Accepted; the point on plain iroh public relays is superseded by ADR 0007
- Date: 2026-12-10

## Context
Devices need relays when they can't reach each other directly. veasna-relay is a superset of the
iroh relay: it adds an offline mailbox, rendezvous slots for pairing codes, and address lookup.
Plain public iroh relays lack all of these.

## Decision
- Lite obeys the signed relay list. Only the project owner holds the signing key, so only the
  owner decides which relays are in it. Official builds trust only the owner's public key.
- A user may add their own relays on their own device. This changes nothing for anyone else.
- Plain iroh public relays are an opt-in fallback, off by default.
- veasna-relay stays fully compatible with the iroh relay protocol.

## Consequences
- Every feature works on every relay a Lite device uses.
- We depend on the listed relays being up. The list can change without an app update, and anyone
  can run their own relay.
