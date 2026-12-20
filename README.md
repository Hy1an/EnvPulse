<div align="center">

<img src="apps/desktop/src/assets/icon.png" alt="EnvPulse Logo" width="88" height="88" />

# EnvPulse

**Local AI Ecosystem Manager — Bring Clarity & Safety to Your Local AI Stack.**

[English](README.md) · [简体中文](README_zh-CN.md)

[![Release](https://img.shields.io/badge/Release-v0.1.0-2563eb?style=flat&logo=github&logoColor=white)](https://github.com/Hy1an/EnvPulse/releases/tag/v0.1.0)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%2F%20Linux%20CLI-0284c7?style=flat&logo=windows&logoColor=white)](#quick-start)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24c8db?style=flat&logo=tauri&logoColor=white)](#architecture)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-ea580c?style=flat&logo=rust&logoColor=white)](#architecture)
[![License](https://img.shields.io/badge/License-MIT-16a34a?style=flat&logo=opensourceinitiative&logoColor=white)](LICENSE)

[Preview](#preview) · [Capabilities](#capabilities) · [Quick Start](#quick-start) · [CLI Probe](#cli-probe) · [Architecture](#architecture) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

</div>

---

EnvPulse is a lightweight diagnostics and asset management console for multi-Agent AI development workstations. The Windows desktop app (**Tauri v2 + React/TypeScript**) and read-only headless CLI (`envpulse`) share a single Rust core and declarative `rules/*.toml`.

> [!IMPORTANT]
> **Safety by design**: **Zero telemetry** · **Keyless read-only probing** · **Zero permanent deletion** (Recycle Bin / local `quarantine/` only) · **Mandatory pre-write Snapshot → SHA-256 TOCTOU → Atomic Rename → Verify / Auto Rollback**. See [SECURITY.md](SECURITY.md) and [AGENTS.md](AGENTS.md).

## Preview

| Overview | Network & Agent Egress |
| :---: | :---: |
| <img src="docs/assets/preview-overview.png" alt="EnvPulse Overview" width="100%" /> | <img src="docs/assets/preview-network.png" alt="EnvPulse Network Diagnostics" width="100%" /> |
| **MCP / Skills Sync** | **Runtime Readiness Diagnostics** |
| <img src="docs/assets/preview-mcp-skills.png" alt="EnvPulse MCP and Skills" width="100%" /> | <img src="docs/assets/preview-readiness.png" alt="EnvPulse Runtime Readiness" width="100%" /> |

> Real Windows screenshots in **Light Mode** with built-in **Privacy Mask Mode** enabled (public IPv4 segments and user paths redacted automatically).

## Capabilities

| Domain | What It Does | Safety Guard |
| :--- | :--- | :--- |
| **Safe Cleanup & PATH** | Audits `uv`/`pnpm`/`npm`/`pip`/`Bun` caches & orphans with hardlink deduplication (`FileIndex` / `inode`); read-only dry-run preview *(on `main` / next release)* lists paths, blocked reasons and estimated reclaimable bytes; diffs persistent vs. live `PATH` and repairs user-level entries. | Recycle Bin / `quarantine/` only; preserves `REG_EXPAND_SZ` & `%VAR%`. |
| **Runtime Readiness** | Checks Node.js `>=18`, pnpm, Python, uv/uvx, Git, Windows Git Bash, PowerShell execution policy, global bin `PATH`, MCP launch commands, and per-Agent readiness. | Credential presence checks only; `RemoteSigned` fix scoped to `CurrentUser` with audit snapshot. |
| **MCP & Skills Sync** | Single-source deduplicated MCP sync (`toml_edit`, `jsonc-parser`) across Codex, OpenCode, Claude Code, and Gemini CLI; shared Skill sync via NTFS Junction / Symlink with SHA-256 drift checks. | Lossless CST edits preserve comments; Diff preview + TOCTOU + rollback. |
| **Plugin Governance** | Inventory, health checks, and lossless toggles for **DSH** (per-profile `cordis.patch.yml`), **Pi Extensions**, **OpenCode**, and **Claude Code**. | Hard-blocks `cordis.yml` and `.credentials*`; snapshots before `dsh plugin` CLI delegation. |
| **Network & Egress** | Direct-vs-proxy egress comparison, IPv6 / DNS (TUN Fake-IP `198.18.0.0/15`) / WebRTC leak checks, endpoint reachability, and per-Agent real routing probes. | Keyless read-only probing; `--offline` guarantees **0 outbound requests**. |

## Quick Start

### Download (`v0.1.0`)

Get packages from [GitHub Releases (`v0.1.0`)](https://github.com/Hy1an/EnvPulse/releases/tag/v0.1.0) and verify integrity against `SHA256SUMS.txt`:

| Target | Artifact | Notes |
| :--- | :--- | :--- |
| **Windows Installer** | `EnvPulse_0.1.0_x64-setup.exe` | NSIS current-user setup (no UAC prompt), EN / 中文 |
| **Windows Portable** | `EnvPulse_0.1.0_windows_x64_portable.zip` | Unzip & run `EnvPulse.exe`; data stays in `./data/` |
| **Windows CLI** | `envpulse_0.1.0_windows_x86_64.zip` | Standalone read-only `envpulse.exe` probe |
| **Linux Static CLI** | `envpulse_0.1.0_linux_x86_64.tar.gz` | Static `musl` binary, zero runtime dependencies |

- **Standard mode**: `%LOCALAPPDATA%\EnvPulseData` (Windows) / `~/.local/share/EnvPulseData` (Linux, fallback `~/.envpulse`).
- **Portable mode**: When `portable.flag` or `.portable` sits beside `EnvPulse.exe`, configs, rules, snapshots, shared skills, logs, and WebView2 cache all redirect to `./data/`.

### Build from Source

Prerequisites: Rust `>= 1.80`, Node.js `>= 22`, `pnpm`.

```bash
pnpm --dir apps/desktop install --frozen-lockfile
pnpm --dir apps/desktop build
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p envpulse-desktop
powershell -ExecutionPolicy Bypass -File .\scripts\release-windows.ps1 -SmokeTest
```

## CLI Probe

`envpulse` is strictly read-only and leaves no state on disk—ideal for headless Linux servers / WSL or AI Agent self-checks:

```bash
envpulse doctor --json            # runtime readiness, system policies, MCP commands, findings
envpulse network --json           # egress, leak detection, endpoints, per-Agent routing
envpulse scan --markdown          # redacted Markdown report for troubleshooting
# Flags: --offline (0 outbound requests) | --redact (mask paths/IPs in JSON) | --rules-dir <PATH>
```

## Architecture

```text
.
├── Cargo.toml                  # 3-crate workspace (unsafe_code = "deny")
├── AGENTS.md                   # Repository architecture & safety rules
├── rules/                      # Declarative rules: agents.toml / caches.toml / probes.toml
├── crates/                     # envpulse-core (business logic) & envpulse-cli (read-only probe)
├── apps/desktop/               # Thin Tauri v2 shell + React/TypeScript UI
├── scripts/, .github/          # Local release scripts, CI and Draft Release workflows
└── crates/core/tests/          # Safety, property-based and architecture contract tests
```

## Feedback & License

- **Bug Report**: Copy diagnostics from *Settings → About → Copy Environment Info* and open a [Bug Report](https://github.com/Hy1an/EnvPulse/issues/new?template=bug_report.yml).
- **New Agent / Plugin Adapter**: Submit paths and schema via the [Agent Adapter template](https://github.com/Hy1an/EnvPulse/issues/new?template=agent_adapter.yml).
- **License**: [MIT](LICENSE).
