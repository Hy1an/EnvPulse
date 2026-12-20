# Changelog

All notable changes to **EnvPulse** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Read-Only Cache Cleanup Dry-Run Preview**: Added `preview_cache_clean` / `preview_cache_clean_cmd` and the 「只预览清理清单」 modal in `CachesPage`, showing exact target directories, per-path blocked reasons, file counts, and estimated reclaimable bytes while keeping session histories, plugin configs, model weights, and orphan residues unchecked by default.
- **Un-Overridable Cache Cleanup Safety Baseline**: Added hardcoded OS/system/home/sensitive-tree denylist in `ProtectionNorms`, and merged compiled-in `DEFAULT_CACHES_TOML` / `DEFAULT_AGENTS_TOML` protections so user-editable rules can only add protections and never downgrade built-in guards.
- **Release & CI Quality Gates**: Added `push` on `main` and `pnpm test` to `ci.yml`, added a blocking `verify` job (`cargo fmt --check`, `cargo clippy`, `cargo test --workspace`, `pnpm test`, and version/CHANGELOG parity check) before `release.yml` builds, and added `pnpm test` + `tsc --noEmit` to `scripts/release-windows.ps1`.

### Fixed

- **Pre-Action Mandatory Audit Snapshots**: Updated `clean_cache_items`, `trash_local_plugin_path`, and `apply_ps_execution_policy_fix` to write the audit snapshot *before* mutating files/policies (aborting cleanly if snapshot creation fails) and to check/report PowerShell rollback errors instead of discarding them.
- **Lossless JSON/JSONC MCP Sync**: Switched `StandardJson`, `ClaudeJson`, and `OpenCodeJsonc` in `mcp_codec::upsert_mcp` to key-by-key in-place CST updates so existing server-level extra fields (e.g. `timeout`, `alwaysAllow`, custom metadata) and comments are preserved.
- **Cache Cleanup Partial Fallback & Orphan Size Parity**: Preserved `hardlink_heavy` deduplication across partial directory fallback via whole-directory before/after measurement, avoided false failure reports for items already moved by `move_many_to_safe_trash`, and aligned orphan item `size_bytes` with the measured `config_dir` size.

## [0.1.0] - 2026-12-19

### Added

- **3-Crate Workspace Architecture**: Built `envpulse-core` (pure Rust core with zero UI dependencies), `envpulse-cli` (read-only cross-platform headless diagnostic probe), and `apps/desktop` (thin Tauri v2 + React + TypeScript desktop console), driven by external declarative `rules/*.toml` definitions.
- **Environment Diagnostics & Safe `PATH` Self-Healing**:
  - Compares persistent `PATH` (Windows Registry / Linux shell profiles) against live shell `PATH`, flagging dead entries, duplicates, type downgrades, and high-frequency command shadowing.
  - Lossless deduplication and repair of Windows `HKCU\Environment\Path` while preserving `REG_EXPAND_SZ` and `%VAR%` placeholders, followed by asynchronous `WM_SETTINGCHANGE` broadcast.
- **Cache Cleanup & Process Tree Control**:
  - Audits `uv`, `pnpm`, `npm`, `pip`, and `Bun` caches and orphan directories with exact hardlink deduplication (`FileIndex` / `inode`), moving items strictly to the OS Recycle Bin (or local `quarantine/` on headless Linux).
  - Visualizes active AI tool process trees and safely terminates hung processes (with PID + name verification and optional MCP child cleanup).
- **Cross-Agent Asset Sync (MCP & Skills)**:
  - Lossless CST parsing and editing (`toml_edit`, `jsonc-parser`) across Codex, OpenCode, Claude Code, and Gemini CLI with cross-agent deduplication and missing env var completion.
  - Admin-free Windows NTFS Junction / Linux Symlink zero-copy Skill distribution, SHA-256 drift detection, and full rollback support.
- **Independent Plugin Ecosystem Governance**:
  - First-class support for **DSH** (per-profile `cordis.patch.yml` management + snapshot-backed `dsh plugin` CLI delegation), **Pi Extensions**, **OpenCode**, and **Claude Code** plugin inventory, health checks, and toggling.
- **Runtime Readiness Diagnostics**:
  - Verifies Node.js (`>= 18`), pnpm, Python, uv/uvx, Git, and Windows Git Bash; detects PowerShell execution policy blocks, global bin directories missing from `PATH`, Windows `LongPathsEnabled`, and missing enabled MCP launch commands; aggregates per-Agent readiness without reading secret values.
  - Provides copyable official install commands, snapshot-guarded user `PATH` appends, and admin-free PowerShell `CurrentUser` `RemoteSigned` repair with pre/post audit snapshots.
- **Network Leak Detection & Real Agent Egress Probing**:
  - Side-by-side direct vs. proxy egress comparison with an expanded declarative egress-IP provider fallback set and local proxy port list.
  - Triple leak detection across **IPv6 / DNS (with TUN Fake-IP `198.18.0.0/15` recognition) / WebRTC**.
  - Reconstructs each local AI Agent's runtime routing (`Agent proxy > Env > TUN > System proxy`) and executes keyless read-only probes to distinguish `401` pass-through, `403` geo-blocks, and Cloudflare WAF challenges.
- **Hardening, Portable Mode & Release Automation**:
  - Mandatory Typestate `SnapshotReceipt`, SHA-256 TOCTOU verification, atomic renames, post-write verify, and automatic rollback on failure.
  - Single-instance lock (`tauri-plugin-single-instance`), redacted rotating logs (`tauri-plugin-log`, `INFO`+, last 5 files), and React global `ErrorBoundary`.
  - Windows Portable Mode via `portable.flag` / `.portable`, redirecting configs, rules, snapshots, shared skills, logs, and WebView2 data to `./data/`.
  - Built-in Privacy Mask Mode, redacted AI Emergency Room diagnostic prompts, multi-protocol BYOK connectivity checks (OpenAI Chat / Responses, Anthropic-compatible), and OS-keyring credential storage.
  - Light/dark UI polish with privacy-masked Windows preview screenshots for the bilingual READMEs.
  - Automated GitHub Actions CI (`ci.yml`) and multi-platform Draft Release pipeline (`release.yml`) producing NSIS installer, Windows Portable ZIP, standalone Windows & static Linux `musl` CLIs, and `SHA256SUMS.txt`, alongside local scripts (`scripts/release-windows.ps1`, `scripts/package-portable.ps1`).
