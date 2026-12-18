<div align="center">

<img src="apps/desktop/src/assets/icon.png" alt="EnvPulse Logo" width="88" height="88" />

# EnvPulse

**Local AI Ecosystem Manager — Bring Clarity & Safety to Your Local AI Stack.**

[English](README.md) · [简体中文](README_zh-CN.md)

[![Version](https://img.shields.io/badge/Version-v0.1.0-2563eb?style=flat&logo=github&logoColor=white)](https://github.com/Hy1an/EnvPulse/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%2F%20Linux%20CLI-0284c7?style=flat&logo=windows&logoColor=white)](#-quick-start)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24c8db?style=flat&logo=tauri&logoColor=white)](#-architecture)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-ea580c?style=flat&logo=rust&logoColor=white)](#-architecture)
[![License](https://img.shields.io/badge/License-MIT-16a34a?style=flat&logo=opensourceinitiative&logoColor=white)](LICENSE)

[Capabilities](#-core-capabilities) · [Security](#-security--privacy-guarantees) · [Quick Start](#-quick-start) · [CLI Probe](#-headless-server--read-only-diagnostic-probe-cli) · [Architecture](#-architecture) · [CI Status](https://github.com/Hy1an/EnvPulse/actions/workflows/ci.yml) · [Feedback](#-feedback--changelog)

</div>

---

> [!NOTE]
> **Built for multi-Agent developer workstations**: EnvPulse unifies fragmented configs, caches, `PATH` entries, runtime toolchains, plugins, and network routing across `Codex`, `Claude Code`, `OpenCode`, `Gemini CLI`, and `DSH` into one **offline-capable, snapshot-backed** local control plane.

## Why EnvPulse?

| Common Pain Point | How EnvPulse Handles It Safely |
| :--- | :--- |
| **Inflated cache sizes & unsafe deletion** | Deduplicates hardlinks (`FileIndex` / `inode`); cleanup strictly uses OS Recycle Bin or local `quarantine/` |
| **Broken configs & stripped comments** | Uses CST editors (`toml_edit`, `jsonc-parser`) with **Diff Preview + Snapshot + SHA-256 TOCTOU guard** |
| **Corrupted `PATH` / flattened `%VAR%`** | Diffs persistent vs. live `PATH` while preserving Windows `REG_EXPAND_SZ` and `%VAR%` placeholders |
| **Duplicated MCP & Skills across Agents** | Single-source inventory + admin-free NTFS **Junction** / Linux **Symlink** sync with SHA-256 drift checks |
| **Silent 403 geo-blocks or leaked direct egress** | Reconstructs `Agent proxy > Env > TUN > System proxy` order and runs keyless read-only probes |

---

## Core Capabilities

1. **Safe Self-Healing & Disk Cleanup**
   - Audits caches and orphan residues across `uv`, `pnpm`, `npm`, `pip`, and `Bun` with exact hardlink deduplication (Windows `FileIndex` / Linux inode); moves items strictly to the OS Recycle Bin (or local `quarantine/` on headless Linux) with zero permanent deletion.
   - Compares persistent `PATH` (Windows Registry / Linux shell profiles) against live shell `PATH`, deduplicating entries while preserving `REG_EXPAND_SZ` and `%VAR%` variables, and broadcasts `WM_SETTINGCHANGE` asynchronously.
   - Visualizes active AI tool process trees and terminates hung processes (including optional MCP child trees) with PID + process name verification.

2. **Cross-Agent Asset Sync (MCP & Skills)**
   - Magpie-style single-source inventory across Codex, OpenCode, Claude Code, and Gemini CLI using lossless CST parsers (`toml_edit`, `jsonc-parser`) that preserve comments and formatting.
   - Distributes shared Skills via privilege-free NTFS Junctions on Windows and native Symlinks on Linux, complete with SHA-256 drift detection and custom skill directory scanning.

3. **Independent Plugin Ecosystem Governance**
   - Inventories, health-checks, and losslessly toggles plugins for **DSH** (per-profile `cordis.patch.yml` + snapshot-backed `dsh plugin` CLI delegation), **Pi Extensions**, **OpenCode**, and **Claude Code**.

4. **Runtime Readiness Diagnostics**
   - Checks Node.js (>=18), pnpm, Python, uv/uvx, Git, and Windows Git Bash; flags PowerShell execution policy blocks, global bin directories missing from PATH, disabled Windows `LongPathsEnabled`, and missing enabled MCP launch commands; summarizes per-Agent readiness with credential existence checks only (never reads plaintext secrets).
   - Provides copyable official install commands, Diff-previewed appends of missing user PATH directories, and an admin-free PowerShell CurrentUser `RemoteSigned` fix with pre/post audit snapshots and automatic restore on verification failure.

5. **Network Leak Detection & Real Agent Egress Probing**
   - Side-by-side comparison of direct vs. proxied egress IPs, triple leak checks for **IPv6 / DNS (including TUN Fake-IP `198.18.0.0/15`) / WebRTC**, plus quick browser links for external verification.
   - Reconstructs each local AI Agent's actual runtime route (agent proxy > env proxy > TUN > system proxy) and performs keyless read-only probes to distinguish valid pass-through (`401`) from geo-blocking (`403`) or Cloudflare WAF challenges.

---

## Security & Privacy Guarantees

EnvPulse enforces strict safety invariants at both the architecture and compiler levels (`unsafe_code = "deny"`). See [SECURITY.md](SECURITY.md) and [AGENTS.md](AGENTS.md) for full details:

```text
Diff Preview ─▶ Typestate SnapshotReceipt ─▶ SHA-256 TOCTOU Check ─▶ Atomic Rename ─▶ Post-Write Verify ─▶ Auto Rollback
```

- **100% Local & Offline-Capable**: All scanning, diffing, and rollbacks run locally with zero telemetry. Enabling **Offline Mode (`--offline`)** guarantees **0 outbound network or WebRTC requests**.
- **Keyless Read-Only Probing**: Egress checks never read or attach local API keys, tokens, or cookies. Optional BYOK keys in the AI Emergency Room are stored exclusively in the OS credential vault via `keyring`.
- **Pre-Write Diff + TOCTOU Guard + Auto Rollback**: Controlled config and cleanup writes follow the atomic pipeline above. DSH native CLI delegation snapshots first; recycle-bin cleanup and process termination leave read-only audit records.
- **Protected Credentials & Kernel Files**: Plugin scans skip and plugin write / trash paths reject `cordis.yml` (DSH kernel config) and `.credentials*` files. Model weights, conversation history, and local data directories are marked `protected_asset` in cache rules and locked in both backend and UI.
- **Built-in Privacy Mask Mode**: UI masking covers user paths, trailing public IPv4 / IPv6 segments, and custom relay domains. Local logs and exported reports pass through a redaction pipeline that removes OS usernames, API key prefixes, secret key-value pairs, proxy credentials, and private IPs; reports additionally mask public egress IPs, and error stacks are redacted for paths, public IPs, and common key prefixes before display.

---

## Quick Start

### Release Artifacts

Download the latest release files from [GitHub Releases](https://github.com/Hy1an/EnvPulse/releases) and verify checksums against `SHA256SUMS.txt`:

| Target / Package | Artifact Name | Highlights |
| :--- | :--- | :--- |
| **Windows Installer** | `EnvPulse_x.y.z_x64-setup.exe` | NSIS current-user installer (no UAC elevation), Simplified Chinese & English UI |
| **Windows Portable ZIP** | `EnvPulse_x.y.z_windows_x64_portable.zip` | Extract and run `EnvPulse.exe` with bundled `portable.flag` |
| **Windows Standalone CLI** | `envpulse_x.y.z_windows_x86_64.zip` | Read-only `envpulse.exe` diagnostic probe for scripts & Agents |
| **Linux Static CLI** | `envpulse_x.y.z_linux_x86_64.tar.gz` | Static `musl` binary `envpulse` with zero runtime dependencies on VPS / WSL |

### Standard Mode vs. Portable Mode

| Mode | Trigger | Data Directory (Configs / Rules / Snapshots / Shared Skills / Quarantine / Logs) |
| :--- | :--- | :--- |
| **Standard Mode** | No flag file next to binary | Windows `%LOCALAPPDATA%\EnvPulseData` / Linux `~/.local/share/EnvPulseData` (falls back to `~/.envpulse`) |
| **Portable Mode** | `portable.flag` or `.portable` alongside `EnvPulse.exe` | Redirected entirely to `./data/` (including WebView2 cache) with zero `%LOCALAPPDATA%` footprint |

### Build from Source

Prerequisites: Rust `>= 1.80`, Node.js `>= 22`, `pnpm`.

```bash
# 1. Install and build frontend (Tauri embeds apps/desktop/dist)
pnpm --dir apps/desktop install --frozen-lockfile
pnpm --dir apps/desktop build

# 2. Run formatting, lints, and workspace tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 3. Run or bundle the desktop console (NSIS + Portable ZIP + SHA256SUMS.txt)
cargo run -p envpulse-desktop
powershell -ExecutionPolicy Bypass -File .\scripts\release-windows.ps1 -SmokeTest
```

---

## Headless Server / Read-Only Diagnostic Probe (CLI)

For troubleshooting headless Linux servers / WSL over SSH or giving Claude Code / Codex / OpenCode structured visibility into your environment, use the standalone `envpulse` binary. The CLI is **strictly read-only and leaves zero state on disk**:

```bash
envpulse doctor --json            # Check runtimes, system policies, MCP commands & Agent readiness
envpulse network --json           # Check IPv6 / DNS leaks, endpoint reachability & per-Agent egress
envpulse scan --markdown          # Export a redacted Markdown report (also supports --json / --offline / --redact)
```

<details>
<summary>Common CLI Flags (click to expand)</summary>

- `--json`: Structured JSON output for automation and AI Agents.
- `--markdown` (`scan` only): Export a redacted Markdown diagnostic summary ready for GitHub Issues.
- `--offline`: Strict offline mode with zero outbound network requests.
- `--redact`: Additional masking of OS user paths and public IPs inside JSON strings.
- `--rules-dir <PATH>`: Override embedded rules with an external `rules/` directory.

</details>

---

## Architecture

```text
.
├── Cargo.toml                  # 3-Crate workspace root (unsafe_code = "deny" & size-optimized release profile)
├── AGENTS.md                   # Architectural boundaries & safety rules
├── rules/                      # Declarative TOML rules (embedded fallback + runtime override)
│   ├── agents.toml             # AI Agent / runtime / MCP / Skill detection rules
│   ├── caches.toml             # Cache targets & 4-tier risk classification
│   └── probes.toml             # Egress IP providers, endpoints, proxy configs & timeouts
├── crates/
│   ├── core/                   # envpulse-core: pure business core (zero UI deps)
│   └── cli/                    # envpulse-cli: read-only headless diagnostic probe (zero writes)
├── apps/desktop/               # envpulse-desktop: thin Tauri v2 shell + React frontend
├── scripts/                    # Local Windows release scripts (NSIS / portable ZIP / smoke test)
└── .github/workflows/          # PR/manual CI checks & tag-based Draft Release pipeline
```

---

## Feedback & Changelog

- **Report a Bug**: Use **Copy Environment Info** in *Settings → Data & About* and open a [Bug Report](https://github.com/Hy1an/EnvPulse/issues/new?template=bug_report.yml).
- **Request an Agent / Plugin Adapter**: Open an [Agent Adapter Request](https://github.com/Hy1an/EnvPulse/issues/new?template=agent_adapter.yml) or submit declarative rules to `rules/` (see [AGENTS.md](AGENTS.md) for architecture rules).
- **Release History**: See [CHANGELOG.md](CHANGELOG.md).

---

## Acknowledgements & License

- Built with [Tauri](https://tauri.app/), [React](https://react.dev/), [Radix UI](https://www.radix-ui.com/), [toml_edit](https://github.com/toml-rs/toml), [jsonc-parser](https://github.com/dprint/jsonc-parser), [similar](https://github.com/mitsuhiko/similar), [Lobe Icons](https://github.com/lobehub/lobe-icons), and [Simple Icons](https://simpleicons.org/).
- Licensed under the [MIT License](LICENSE).
