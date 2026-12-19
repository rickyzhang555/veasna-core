# Instructions for AI coding agents

This file is for Claude Code, Codex, Cursor, Copilot, Gemini, Antigravity and any other agent that
works in this repository. People are welcome to read it too: it is the short version of
CONTRIBUTING.md.

## 1. The rules that matter most

1. **PROTOCOL.md is the source of truth.** Anything that crosses the wire (bytes, labels, JSON
   fields, frames, limits) must match it exactly. If code and spec disagree, stop and say so in
   your summary. Do not silently "fix" either side.
2. **Clean-room.** Write code from PROTOCOL.md and from public crates only. **Never paste, port or
   paraphrase source from another messenger's code base**, even one that speaks the same protocol.
   If you were given such code in your context, do not use it here. Every contribution must be the
   contributor's own work under the MIT licence.
3. **Test vectors are law.** `test-vectors/vectors.json` must pass. To change a vector, change
   PROTOCOL.md in the same pull request and explain why. Never edit an expected value just to make
   a test pass.
4. **Never weaken crypto.** Do not swap algorithms, skip a signature or certificate check, log
   keys or plaintext, or add a "debug" bypass. Decrypt on a copy, and store nothing until every
   check has passed (PROTOCOL.md §4.4).
5. **No secrets, no private infrastructure.** Commit no keys, tokens, private hostnames, internal
   IP addresses or personal paths. `scripts/leak-check.sh` runs in CI. Test keys come only from
   `test-vectors/`, and are fixed patterns like `0x01 × 32`.
6. **Stay backward compatible.** Follow PROTOCOL.md §13: a new field is optional, ignored when
   unknown, and travels alone (the one-field rule, §4.5).

## 2. Where things are

| Need | Look at |
|---|---|
| Wire format | `PROTOCOL.md` (sections are numbered: cite them in code comments, e.g. `// PROTOCOL §4.2`) |
| Which module does what | `ARCHITECTURE.md` §2 |
| Words you don't know | `docs/GLOSSARY.md` |
| Why a decision was made | `docs/adr/` |
| What to work on | `ROADMAP.md`, issues labelled `good first issue` |

## 3. Commands

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test                         # includes test-vectors
python3 test-vectors/vectors.py | diff - test-vectors/vectors.json   # spec and vectors in step
./scripts/leak-check.sh            # must print nothing
```

Run all of them before you say a task is done, and report what you ran.

## 4. Style

- **Rust edition 2024.** No `unsafe` outside `ffi/`. No `unwrap()` on data from the network or
  disk.
- **Errors:** one error enum per crate, with variants named by what the user can do about them.
- **Secrets:** wrap them in `Zeroizing`. Compare MACs and keys in constant time.
- **Comments:** each public item gets one or two plain-English lines on what it is for, plus the
  PROTOCOL section it implements.
- **Tests:** next to the code (`#[cfg(test)]`). Every new wire item gets a vector.
- **Dependencies:** only well-known crates (RustCrypto, iroh, tokio, serde, rusqlite). Say why a
  new one is needed in the pull request. `cargo deny check` must pass.

## 5. Pull requests

- Keep each pull request to one topic and under about 400 changed lines where you can.
- Fill in the template: what changed, which PROTOCOL sections it touches, and how you tested it.
- Say clearly that an AI agent wrote or helped with the change. A person must review and merge it.
- Don't bump versions. Add a line under **Unreleased** in `CHANGELOG.md`.

## 6. When unsure

Ask in the pull request or issue rather than guess. That matters most for anything in §1.

## Coding guidelines

Read `CODING-GUIDELINES.md` before you write code. It holds the rules shared by every Nokor IM and
Veasna Messenger repository: where code goes, errors, sync loops, compatibility, style by
language and pull requests. Run its checklist before you open a pull request.
