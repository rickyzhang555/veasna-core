# Architecture decision records

Each file records one decision: what was decided, why, and what it costs. Each file is short.
Add one when you make a choice that a future contributor might question. Copy
`0000-template.md` and take the next number. Records are never deleted: a later record
supersedes an earlier one.

| # | Decision | Status |
|---|---|---|
| 0001 | Clean-room implementation from the spec | Accepted |
| 0002 | MIT licence | Accepted |
| 0003 | Keep the existing wire labels | Accepted |
| 0004 | Veasna relays only, plain iroh relays off by default | Accepted, partly superseded by 0007 |
| 0005 | Rust core, Tauri desktop, native mobile over UniFFI | Accepted |
| 0006 | Telegram-style multi-device with QR linking | Accepted (protocol in draft) |
| 0007 | Relays work out of the box, public iroh relays as the last resort | Accepted |
