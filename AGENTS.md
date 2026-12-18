# AGENTS.md — EnvPulse

- Architecture: business logic lives in `crates/core`; `crates/cli` is a zero-write read-only diagnostic probe; `apps/desktop/src-tauri` is a thin Tauri IPC shell.
- Make the smallest scoped change. Do not add dependencies without a concrete need; licenses must be MIT/Apache-2.0 (no GPL/AGPL, OpenSSL, or SQLite).
- Never bypass existing snapshot/TOCTOU/rollback/trash abstractions, weaken tests, or silence lints; add a regression test for every bug fix.
- Before finishing, run `cargo test -p envpulse-core -p envpulse-cli` and `cargo clippy --workspace --all-targets -- -D warnings`.
