<div align="center">

<img src="apps/desktop/src/assets/icon.png" alt="EnvPulse Logo" width="88" height="88" />

# EnvPulse

**Local AI Ecosystem Manager — Bring Clarity & Safety to Your Local AI Stack.**

[English](README.md) · [简体中文](README_zh-CN.md)

[![Version](https://img.shields.io/badge/Version-v0.1.0-2563eb?style=flat&logo=github&logoColor=white)](https://github.com/Hy1an/EnvPulse/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%2F%20Linux%20CLI-0284c7?style=flat&logo=windows&logoColor=white)](#quick-start)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24c8db?style=flat&logo=tauri&logoColor=white)](#architecture)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-ea580c?style=flat&logo=rust&logoColor=white)](#architecture)
[![License](https://img.shields.io/badge/License-MIT-16a34a?style=flat&logo=opensourceinitiative&logoColor=white)](LICENSE)

[Preview](#preview) · [Quick Start](#quick-start) · [CLI Probe](#cli-probe) · [Architecture](#architecture) · [Security](SECURITY.md) · [Agent Rules](AGENTS.md) · [Changelog](CHANGELOG.md)

</div>

---

EnvPulse is a local environment diagnostics and asset management console for multi-Agent AI development workstations. The Windows desktop app (Tauri v2 + React/TypeScript) and read-only headless CLI (`envpulse`) share one Rust core and declarative `rules/*.toml`.

## Preview

| Overview | Network & Agent Egress |
| :---: | :---: |
| <img src="docs/assets/preview-overview.png" alt="EnvPulse Overview" width="100%" /> | <img src="docs/assets/preview-network.png" alt="EnvPulse Network Diagnostics" width="100%" /> |
| **MCP / Skills Sync** | **Runtime Readiness Diagnostics** |
| <img src="docs/assets/preview-mcp-skills.png" alt="EnvPulse MCP and Skills" width="100%" /> | <img src="docs/assets/preview-readiness.png" alt="EnvPulse Runtime Readiness" width="100%" /> |

> Real Windows screenshots in **Light Mode** with built-in **Privacy Mask Mode** enabled (public IPv4 segments and user paths redacted automatically).

## Capabilities

- **Safe cleanup & PATH repair**: cache/orphan inventory with hardlink deduplication; recycle-bin/quarantine deletion; lossless user-level PATH cleanup and missing-bin append.
- **Runtime readiness**: checks Node.js >=18, pnpm, Python, uv/uvx, Git, Windows Git Bash, PowerShell execution policy, global bin PATH coverage, MCP launch commands, and per-Agent readiness without reading secret values.
- **Cross-Agent assets**: lossless MCP config sync (TOML/JSON/JSONC) and shared Skill distribution via NTFS Junction or Linux Symlink.
- **Plugin governance**: inventory, health checks and lossless toggles for DSH, Pi Extensions, OpenCode, and Claude Code.
- **Network & egress**: direct-vs-proxy egress comparison, IPv6/DNS/WebRTC leak checks, endpoint reachability, and keyless per-Agent egress probing.

Safety invariants (snapshot → TOCTOU → atomic write → verify/rollback, redaction, path guards) are enforced by `cargo test` and documented in [SECURITY.md](SECURITY.md). See [AGENTS.md](AGENTS.md) for agent-facing change rules.

## Quick Start

### Release Artifacts

Download releases from [GitHub Releases](https://github.com/Hy1an/EnvPulse/releases) and verify `SHA256SUMS.txt`:

| Target | Artifact |
| :--- | :--- |
| Windows Installer | `EnvPulse_x.y.z_x64-setup.exe` (NSIS, current user) |
| Windows Portable ZIP | `EnvPulse_x.y.z_windows_x64_portable.zip` |
| Windows Standalone CLI | `envpulse_x.y.z_windows_x86_64.zip` |
| Linux Static CLI | `envpulse_x.y.z_linux_x86_64.tar.gz` (`musl`) |

Data lives in Windows `%LOCALAPPDATA%\EnvPulseData` / Linux `~/.local/share/EnvPulseData` (fallback `~/.envpulse`). With `portable.flag` or `.portable` beside `EnvPulse.exe`, all data and WebView2 cache redirect to `./data/`.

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

`envpulse` is a strictly read-only diagnostic probe that leaves no state on disk:

```bash
envpulse doctor --json            # runtime readiness, system policies, MCP commands, findings
envpulse network --json           # egress, leak detection, endpoints, per-Agent egress
envpulse scan --markdown          # redacted Markdown report
# Common flags: --offline (zero outbound requests), --redact (mask paths/public IPs in JSON), --rules-dir <PATH>
```

## Architecture

```text
.
├── Cargo.toml                  # 3-crate workspace (unsafe_code = "deny")
├── AGENTS.md                   # Agent change rules
├── rules/                      # Declarative rules: agents.toml / caches.toml / probes.toml
├── crates/, apps/desktop/      # core, read-only CLI probe, Tauri shell + React UI
├── scripts/, .github/          # Local release scripts, CI and release workflows
└── tests: crates/core/tests/   # Safety, property-based and architecture contract tests
```

## Feedback & License

Report bugs or adapter requests through the GitHub issue templates (use **Copy Environment Info** in Settings → Data & About). Licensed under [MIT](LICENSE).
