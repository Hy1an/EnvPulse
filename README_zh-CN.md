<div align="center">

<img src="apps/desktop/src/assets/icon.png" alt="EnvPulse Logo" width="88" height="88" />

# EnvPulse — AI 环境管家

**Local AI Ecosystem Manager · 让 AI 开发环境，一目了然。**

[English](README.md) · [简体中文](README_zh-CN.md)

[![Version](https://img.shields.io/badge/Version-v0.1.0-2563eb?style=flat&logo=github&logoColor=white)](https://github.com/Hy1an/EnvPulse/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%2F%20Linux%20CLI-0284c7?style=flat&logo=windows&logoColor=white)](#快速上手)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24c8db?style=flat&logo=tauri&logoColor=white)](#工程架构)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-ea580c?style=flat&logo=rust&logoColor=white)](#工程架构)
[![License](https://img.shields.io/badge/License-MIT-16a34a?style=flat&logo=opensourceinitiative&logoColor=white)](LICENSE)

[界面预览](#界面预览) · [快速上手](#快速上手) · [CLI 探针](#cli-探针) · [工程架构](#工程架构) · [安全策略](SECURITY.md) · [Agent 规则](AGENTS.md) · [更新日志](CHANGELOG.md)

</div>

---

EnvPulse 是面向多 AI Agent 本地开发工作站的轻量环境诊断与资产治理工具。Windows 桌面端（Tauri v2 + React/TypeScript）与只读无头 CLI（`envpulse`）共享同一套 Rust 核心和声明式 `rules/*.toml`。

## 界面预览

| 体检概览 | 网络诊断与真实出口 |
| :---: | :---: |
| <img src="docs/assets/preview-overview.png" alt="EnvPulse 概览" width="100%" /> | <img src="docs/assets/preview-network.png" alt="EnvPulse 网络诊断" width="100%" /> |
| **MCP / Skills 跨端同步** | **运行依赖就绪诊断** |
| <img src="docs/assets/preview-mcp-skills.png" alt="EnvPulse MCP / Skills" width="100%" /> | <img src="docs/assets/preview-readiness.png" alt="EnvPulse 运行依赖" width="100%" /> |

> 以上为 Windows **浅色模式**实机截图，已开启内置**隐私脱敏模式**（公网 IP 段与用户路径自动掩码）。

## 核心能力

- **安全清理与 PATH 修复**：缓存/孤儿扫描与硬链接去重；回收站/隔离区删除；用户级 PATH 无损清理与缺失工具目录追加。
- **运行依赖就绪诊断**：检查 Node.js >=18、pnpm、Python、uv/uvx、Git、Windows Git Bash、PowerShell 执行策略、全局 bin PATH、MCP 启动命令与 Agent 综合就绪度（凭据仅查存在性）。
- **跨 Agent 资产同步**：TOML/JSON/JSONC 无损同步 MCP 配置；共享 Skill 通过 NTFS Junction / Linux Symlink 分发。
- **插件生态治理**：DSH、Pi Extensions、OpenCode、Claude Code 插件盘点、健康检查与无损启停。
- **网络与出口**：直连/代理出口对比、IPv6/DNS/WebRTC 防泄露、端点连通性与无 Key Agent 真实出口实测。

安全不变量（快照 → TOCTOU → 原子写入 → Verify/回滚、脱敏、路径守卫）由 `cargo test` 强制执行，策略见 [SECURITY.md](SECURITY.md)，开发规则见 [AGENTS.md](AGENTS.md)。

## 快速上手

### 发行产物

前往 [GitHub Releases](https://github.com/Hy1an/EnvPulse/releases) 下载并核对 `SHA256SUMS.txt`：

| 形态 | 产物 |
| :--- | :--- |
| Windows 安装版 | `EnvPulse_x.y.z_x64-setup.exe`（NSIS 当前用户级安装） |
| Windows 绿色便携版 | `EnvPulse_x.y.z_windows_x64_portable.zip` |
| Windows 独立 CLI | `envpulse_x.y.z_windows_x86_64.zip` |
| Linux 静态 CLI | `envpulse_x.y.z_linux_x86_64.tar.gz`（`musl`） |

数据目录：Windows `%LOCALAPPDATA%\EnvPulseData` / Linux `~/.local/share/EnvPulseData`（回退 `~/.envpulse`）。`EnvPulse.exe` 同级存在 `portable.flag` 或 `.portable` 时，数据与 WebView2 缓存全部重定向至 `./data/`。

### 本地构建

前置依赖：Rust `>= 1.80`、Node.js `>= 22`、`pnpm`。

```bash
pnpm --dir apps/desktop install --frozen-lockfile
pnpm --dir apps/desktop build
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p envpulse-desktop
powershell -ExecutionPolicy Bypass -File .\scripts\release-windows.ps1 -SmokeTest
```

## CLI 探针

`envpulse` 是严格只读、不落盘状态的诊断探针：

```bash
envpulse doctor --json            # 运行依赖、系统策略、MCP 启动命令与诊断结论
envpulse network --json           # 出口、防泄露、端点与 Agent 真实出口
envpulse scan --markdown          # 脱敏 Markdown 排错报告
# 通用参数：--offline（零外网请求）、--redact（掩码 JSON 路径/公网 IP）、--rules-dir <PATH>
```

## 工程架构

```text
.
├── Cargo.toml                  # 3-Crate Workspace（unsafe_code = "deny"）
├── AGENTS.md                   # Agent 开发规则
├── rules/                      # 声明式规则：agents.toml / caches.toml / probes.toml
├── crates/, apps/desktop/      # core、只读 CLI 探针、Tauri 壳 + React 前端
├── scripts/, .github/          # 本地发布脚本、CI 与 Release 工作流
└── crates/core/tests/          # 安全、属性测试与架构契约测试
```

## 反馈与协议

请通过 GitHub Issue 模板反馈 Bug 或适配需求（可在「设置 → 数据与关于」点击「复制环境信息」）。本项目基于 [MIT](LICENSE) 协议开源。
