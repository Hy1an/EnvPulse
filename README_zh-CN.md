<div align="center">

<img src="apps/desktop/src/assets/icon.png" alt="EnvPulse Logo" width="88" height="88" />

# EnvPulse — AI 环境管家

**Local AI Ecosystem Manager · 让 AI 开发环境，一目了然。**

[English](README.md) · [简体中文](README_zh-CN.md)

[![Release](https://img.shields.io/badge/Release-v0.1.0-2563eb?style=flat&logo=github&logoColor=white)](https://github.com/Hy1an/EnvPulse/releases/tag/v0.1.0)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%2F%20Linux%20CLI-0284c7?style=flat&logo=windows&logoColor=white)](#快速上手)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24c8db?style=flat&logo=tauri&logoColor=white)](#工程架构)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-ea580c?style=flat&logo=rust&logoColor=white)](#工程架构)
[![License](https://img.shields.io/badge/License-MIT-16a34a?style=flat&logo=opensourceinitiative&logoColor=white)](LICENSE)

[界面预览](#界面预览) · [核心能力](#核心能力) · [快速上手](#快速上手) · [CLI 探针](#cli-探针) · [工程架构](#工程架构) · [安全策略](SECURITY.md) · [更新日志](CHANGELOG.md)

</div>

---

EnvPulse 是面向多 AI Agent 本地开发工作站的轻量环境诊断与资产治理工具（安装包仅 ~3.6 MB）。Windows 桌面端（**Tauri v2 + React/TypeScript**）与只读无头 CLI（`envpulse`）共享同一套 Rust 核心和声明式 `rules/*.toml`。

> [!IMPORTANT]
> **架构级安全承诺**：**零遥测** · **无 Key 只读探测** · **零永久删除**（仅移入系统回收站 / 本地 `quarantine/`）· **写前强制 Snapshot → SHA-256 TOCTOU 防覆盖 → 原子重命名 → Verify / 自动回滚**。详见 [SECURITY.md](SECURITY.md) 与 [AGENTS.md](AGENTS.md)。

## 界面预览

| 体检概览 | 网络诊断与真实出口 |
| :---: | :---: |
| <img src="docs/assets/preview-overview.png" alt="EnvPulse 概览" width="100%" /> | <img src="docs/assets/preview-network.png" alt="EnvPulse 网络诊断" width="100%" /> |
| **MCP / Skills 跨端同步** | **运行依赖就绪诊断** |
| <img src="docs/assets/preview-mcp-skills.png" alt="EnvPulse MCP / Skills" width="100%" /> | <img src="docs/assets/preview-readiness.png" alt="EnvPulse 运行依赖" width="100%" /> |

> 以上为 Windows **浅色模式**实机截图，已开启内置**隐私脱敏模式**（公网 IP 段与用户路径自动掩码）。

## 核心能力

| 能力域 | 核心功能 | 安全护栏 |
| :--- | :--- | :--- |
| **安全清理与 PATH** | `uv`/`pnpm`/`npm`/`pip`/`Bun` 缓存与孤儿扫描（硬链接 `FileIndex`/`inode` 去重）；持久化 vs 真实 `PATH` 对比与用户级清理。 | 仅回收站 / 隔离区；强制保留 `REG_EXPAND_SZ` 与 `%VAR%`。 |
| **运行依赖就绪诊断** | 检查 Node.js `>=18`、pnpm、Python、uv/uvx、Git、Windows Git Bash、PowerShell 执行策略、全局 bin `PATH`、MCP 启动命令与 Agent 就绪度。 | 凭据仅查存在性不读明文；`RemoteSigned` 修复限于 `CurrentUser` 并留审计快照。 |
| **MCP & Skills 同步** | 单源去重无损同步 Codex、OpenCode、Claude Code、Gemini CLI 配置（`toml_edit`/`jsonc-parser`）；共享 Skill 通过 NTFS Junction / Symlink 零拷贝分发与哈希漂移检测。 | CST 无损保留注释；写前 Diff + TOCTOU + 自动回滚。 |
| **插件生态治理** | **DSH**（按 Profile 管理 `cordis.patch.yml`）、**Pi Extensions**、**OpenCode**、**Claude Code** 插件盘点、健康检查与无损启停。 | 硬拒绝 `cordis.yml` 与 `.credentials*`；委托 `dsh plugin` CLI 前先建快照。 |
| **网络与真实出口** | 直连 / 代理出口对比、IPv6 / DNS（识别 TUN Fake-IP `198.18.0.0/15`）/ WebRTC 防泄露、端点连通性与本地 Agent 真实路由探测。 | 无 Key 只读探测；`--offline` 严格 **0 外网请求**。 |

## 快速上手

### 下载（`v0.1.0`）

前往 [GitHub Releases (`v0.1.0`)](https://github.com/Hy1an/EnvPulse/releases/tag/v0.1.0) 下载，并对照 `SHA256SUMS.txt` 校验完整性：

| 形态 | 产物文件名 | 体积 | 说明 |
| :--- | :--- | :--- | :--- |
| **Windows 安装版** | `EnvPulse_0.1.0_x64-setup.exe` | 3.58 MB | NSIS 当前用户级安装（免 UAC），中英双语向导 |
| **Windows 绿色便携版** | `EnvPulse_0.1.0_windows_x64_portable.zip` | 4.58 MB | 解压即用，所有数据与日志落在 `./data/` |
| **Windows 独立 CLI** | `envpulse_0.1.0_windows_x86_64.zip` | 2.61 MB | 独立只读 `envpulse.exe` 探针 |
| **Linux 静态 CLI** | `envpulse_0.1.0_linux_x86_64.tar.gz` | 3.13 MB | `musl` 静态单文件，零运行时依赖 |

- **标准模式**：Windows `%LOCALAPPDATA%\EnvPulseData` / Linux `~/.local/share/EnvPulseData`（回退 `~/.envpulse`）。
- **绿色便携模式**：`EnvPulse.exe` 同级存在 `portable.flag` 或 `.portable` 时，配置、规则、快照、共享 Skills、日志与 WebView2 缓存全部重定向至 `./data/`。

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

`envpulse` 严格只读且不在本地落盘状态，适合远程 Linux / WSL 或 AI Agent 自检：

```bash
envpulse doctor --json            # 运行依赖、系统策略、MCP 启动命令与诊断结论
envpulse network --json           # 出口、防泄露、端点与 Agent 真实出口
envpulse scan --markdown          # 脱敏 Markdown 排错报告
# 通用参数：--offline（0 外网请求）| --redact（掩码 JSON 路径/公网 IP）| --rules-dir <PATH>
```

## 工程架构

```text
.
├── Cargo.toml                  # 3-Crate Workspace（unsafe_code = "deny"）
├── AGENTS.md                   # 仓库架构与安全规则
├── rules/                      # 声明式规则：agents.toml / caches.toml / probes.toml
├── crates/                     # envpulse-core（业务核心）与 envpulse-cli（只读探针）
├── apps/desktop/               # Tauri v2 薄壳 + React/TypeScript 前端
├── scripts/, .github/          # 本地打包脚本、CI 与 Draft Release 工作流
└── crates/core/tests/          # 安全、属性测试与架构契约测试
```

## 反馈与协议

- **反馈 Bug**：请在「设置 → 关于 → 复制环境信息」复制脱敏信息后提交 [Bug Report](https://github.com/Hy1an/EnvPulse/issues/new?template=bug_report.yml)。
- **申请适配新 Agent / 插件**：通过 [Agent Adapter 模板](https://github.com/Hy1an/EnvPulse/issues/new?template=agent_adapter.yml) 提供配置路径与格式。
- **开源协议**：[MIT](LICENSE)。
