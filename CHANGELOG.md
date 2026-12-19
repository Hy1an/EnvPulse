# Changelog

All notable changes to **EnvPulse** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-19

### Added

- **3-Crate Workspace Architecture**: Built `envpulse-core` (pure Rust core with zero UI dependencies), `envpulse-cli` (read-only cross-platform headless diagnostic probe), and `apps/desktop` (thin Tauri v2 + React + TypeScript desktop console), driven by external declarative `rules/*.toml` definitions.
- **Environment Diagnostics & Safe `PATH` Self-Healing**:
  - Compares persistent `PATH` (Windows Registry / Linux shell profiles) against live shell `PATH`, flagging dead entries, duplicates, type downgrades, and high-frequency command shadowing.
  - Lossless deduplication and repair of Windows `HKCU\Environment\Path` while preserving `REG_EXPAND_SZ` and `%VAR%` placeholders, followed by asynchronous `WM_SETTINGCHANGE` broadcast.
- **Cache Cleanup & Process Tree Control**:
  - Audits `uv`, `pnpm`, `npm`, `pip`, and `Bun` caches and orphan directories with exact hardlink deduplication (`FileIndex` / `inode`), moving items strictly to the OS Recycle Bin (or local `quarantine/` on headless Linux).
  - Provides a read-only cache cleanup dry-run preview (per-path blocked reasons, protected-item exclusions, file counts and estimated reclaimable bytes; zero moves/deletes).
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
