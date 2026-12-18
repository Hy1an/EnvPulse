<div align="center">

<img src="apps/desktop/src/assets/icon.png" alt="EnvPulse Logo" width="88" height="88" />

# EnvPulse — AI 环境管家

**Local AI Ecosystem Manager · 让 AI 开发环境，一目了然。**

[English](README.md) · [简体中文](README_zh-CN.md)

[![Version](https://img.shields.io/badge/Version-v0.1.0-2563eb?style=flat&logo=github&logoColor=white)](https://github.com/Hy1an/EnvPulse/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%2F%20Linux%20CLI-0284c7?style=flat&logo=windows&logoColor=white)](#-快速上手)
[![Tauri](https://img.shields.io/badge/Tauri-v2-24c8db?style=flat&logo=tauri&logoColor=white)](#-工程架构)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-ea580c?style=flat&logo=rust&logoColor=white)](#-工程架构)
[![License](https://img.shields.io/badge/License-MIT-16a34a?style=flat&logo=opensourceinitiative&logoColor=white)](LICENSE)

[核心能力](#-核心能力矩阵) · [安全红线](#-安全与隐私红线) · [快速上手](#-快速上手) · [CLI 探针](#-无头服务器--只读诊断探针cli) · [工程架构](#-工程架构) · [CI 状态](https://github.com/Hy1an/EnvPulse/actions/workflows/ci.yml) · [问题反馈](#-问题反馈与更新日志)

</div>

---

> [!NOTE]
> **EnvPulse 专为多 AI Agent 共存的本地开发环境设计**：把散落在 `Codex`、`Claude Code`、`OpenCode`、`Gemini CLI`、`DSH`、包管理器缓存、注册表 `PATH` 与系统代理中的碎片状态收拢到一个**本地离线优先、写前强制快照回滚**的可视化工作台。

## 为什么选择 EnvPulse

| 常见环境痛点 | EnvPulse 的处理方式 |
| :--- | :--- |
| **缓存虚高 & 误删风险**（`uv`/`pnpm` 硬链接重复统计） | 基于 Windows `FileIndex` / Linux `inode` 精确去重计量，清理**仅移入系统回收站 / 本地隔离区** |
| **改坏配置文件丢注释** | 使用 `toml_edit` 与 `jsonc-parser` CST 无损编辑，写前预览 **Diff + 快照 + SHA-256 TOCTOU 防覆盖** |
| **PATH 越改越乱 / 变量被展开破坏** | 对比持久化 `PATH` 与终端真实 `PATH`，强制保留 Windows `REG_EXPAND_SZ` 与 `%VAR%` |
| **多 Agent 重复维护 MCP 与 Skills** | 单源去重盘点，Windows 免管理员 NTFS **Junction** / Linux **Symlink** 零拷贝分发与哈希漂移检测 |
| **Agent 莫名 403 / 走直连漏网** | 还原 `Agent 专属代理 > 环境变量 > TUN > 系统代理` 真实优先级 + 无 Key 只读出口与泄露探测 |

---

## 核心能力矩阵

1. **安全自愈与空间瘦身**
   - 精确盘点 `uv`、`pnpm`、`npm`、`pip`、`Bun` 等包管理器缓存与孤儿残留，启用文件唯一索引（Windows `FileIndex` / Linux inode）硬链接去重计量；清理仅移入系统回收站（Linux 无头环境自动降级至本地隔离区），严禁永久删除。
   - 对比静态持久化 PATH（Windows 注册表 / Linux Shell 配置）与终端真实生效 PATH，无损去重清理并强制保留 `REG_EXPAND_SZ` 与 `%VAR%` 变量，异步广播 `WM_SETTINGCHANGE`。
   - 活跃 AI 工具进程树可视化与安全终止（校验 PID 与进程名一致，可选连带清理挂死 MCP 子进程）。

2. **跨 Agent 资产同步（MCP & Skills）**
   - Magpie 风格单源去重盘点：基于 `toml_edit` 与 `jsonc-parser` CST 无损解析并编辑 Codex、OpenCode、Claude Code、Gemini CLI 配置，保留原有注释与格式，支持一键跨 Agent 同步与缺失环境变量补全。
   - Windows 免管理员权限 NTFS Junction / Linux 原生 Symlink 零拷贝分发 Skills，支持 SHA-256 内容哈希漂移检测与自定义 Skills 目录扫描。

3. **独立插件生态治理**
   - 深度适配 **DSH**（按 Profile 读写 `cordis.patch.yml` 并支持快照保护下委托原生 `dsh plugin` CLI）、**Pi Extensions**、**OpenCode** 与 **Claude Code** 插件盘点、健康检查及无损启停。

4. **运行依赖就绪诊断**
   - 校验 Node.js（>=18）、pnpm、Python、uv/uvx、Git 与 Windows Git Bash 等基础运行时；识别 PowerShell 执行策略拦截、全局 bin 目录未加入 PATH 与 Windows `LongPathsEnabled` 未开启、已启用 MCP 启动命令缺失，并汇总各本地 Agent 就绪度（凭据仅检查存在性，绝不读取明文）。
   - 支持一键复制官方安装命令、预览并追加缺失用户级 PATH 目录，以及免管理员设置 PowerShell CurrentUser 执行策略为 `RemoteSigned`（带前后审计快照与失败恢复）。

5. **AI 网络防泄露与本地 Agent 真实出口**
   - 本机直连出口 vs 当前代理出口双向对比，**IPv6 / DNS（含 TUN Fake-IP `198.18.0.0/15` 识别）/ WebRTC** 三重泄露检测，外部复核站点仅通过系统浏览器快捷打开。
   - 按真实运行时优先级（Agent 专属代理 > 环境变量 > TUN 接管 > 系统代理）还原各本地 AI 工具实际路由（代理 / 中转站 / 本地模型 / 漏网直连），执行无 Key 只读预检，精准区分放行、403 地区拒访与 Cloudflare WAF 拦截。

---

## 安全与隐私红线

EnvPulse 在架构与编译器层面（`unsafe_code = "deny"`）执行以下不可逾越的工程红线（详见 [SECURITY.md](SECURITY.md) 与 [AGENTS.md](AGENTS.md)）：

```text
Diff 预览 ─▶ 写前快照 (Typestate) ─▶ SHA-256 TOCTOU 校验 ─▶ 原子重命名 ─▶ 写后 Verify ─▶ 失败自动回滚
```

- **100% 本地离线可运行**：所有诊断与资产治理均在本地执行，零遥测、零静默上报；开启「仅本地离线扫描（`--offline`）」时，网络与 WebRTC 探测保持 **0 外网请求**。
- **无 Key 只读探测**：Agent 出口与端点预检绝不读取或携带本地真实 API Key、Token 或 Cookie；可选「AI 急诊室」BYOK 凭据强制通过 `keyring` 存入系统凭据管理器。
- **写前 Diff + TOCTOU + 自动回滚**：受控配置 / 清理写入严格遵循上述原子链路；DSH 原生 CLI 委托先创建快照备份，回收站清理与进程终止写入只读审计记录。
- **凭据与内核文件硬保护**：插件扫描跳过且写入 / 移除链路直接拒绝 `cordis.yml`（DSH 运行基座）与 `.credentials*` 等凭据文件；模型权重、会话记录与本地数据目录在缓存规则中标为 `protected_asset`，前后端双重锁定禁止清理。
- **内置一键「隐私脱敏模式」**：界面层自动掩码用户路径、公网 IPv4 / IPv6 末段与自定义中转站域名；本地日志与导出报告统一经过脱敏管道，抹除系统用户名、密钥前缀、环境变量密钥键值、代理账密与内网 IP，诊断报告额外半打码公网出口 IP，错误堆栈经路径、公网 IP 与常见密钥脱敏后展示。

---

## 快速上手

### 发行产物矩阵

前往仓库的 [GitHub Releases](https://github.com/Hy1an/EnvPulse/releases) 页面下载对应产物，并可通过 `SHA256SUMS.txt` 校验文件完整性：

| 平台 / 形态 | 文件名 | 适用场景与特点 |
| :--- | :--- | :--- |
| **Windows 安装版** | `EnvPulse_x.y.z_x64-setup.exe` | NSIS 当前用户级安装（免 UAC 管理员弹窗），支持简体中文 / 英文向导 |
| **Windows 绿色便携版** | `EnvPulse_x.y.z_windows_x64_portable.zip` | 解压即用，内置 `EnvPulse.exe` 与 `portable.flag` |
| **Windows 独立 CLI** | `envpulse_x.y.z_windows_x86_64.zip` | 纯命令行只读探针 `envpulse.exe`（适合脚本或 Agent 自检） |
| **Linux 静态 CLI** | `envpulse_x.y.z_linux_x86_64.tar.gz` | `musl` 静态单文件 `envpulse`，零依赖运行于服务器 / VPS / WSL |

### 标准安装模式 vs 绿色便携模式

| 运行模式 | 触发条件 | 数据目录（配置 / 外置规则 / 快照 / 共享 Skills / 隔离区 / 日志） |
| :--- | :--- | :--- |
| **标准安装模式** | 未放置标记文件 | Windows `%LOCALAPPDATA%\EnvPulseData` / Linux `~/.local/share/EnvPulseData`（无法定位时回退 `~/.envpulse`） |
| **绿色便携模式** | `EnvPulse.exe` 同级存在 `portable.flag` 或 `.portable` | 全部重定向至同级 `./data/`（含桌面端 WebView2 缓存），不在 `%LOCALAPPDATA%` 留下残留 |

### 本地源码构建

前置依赖：Rust `>= 1.80`、Node.js `>= 22`、`pnpm`。

```bash
# 1. 安装前端依赖并构建（Tauri embedded frontendDist 指向 apps/desktop/dist）
pnpm --dir apps/desktop install --frozen-lockfile
pnpm --dir apps/desktop build

# 2. 核心单元测试、格式检查与 Clippy 质检
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 3. 启动桌面端或一键打包 Windows 产物（NSIS + 便携版 + SHA256SUMS.txt）
cargo run -p envpulse-desktop
powershell -ExecutionPolicy Bypass -File .\scripts\release-windows.ps1 -SmokeTest
```

---

## 无头服务器 / 只读诊断探针（CLI）

在无图形界面的远程 Linux 服务器 / WSL 上排查环境，或让 Claude Code / Codex / OpenCode 自查运行依赖与出口网络时，可直接使用 `envpulse` CLI。CLI **严格只读且不在本地落盘状态**：

```bash
envpulse doctor --json            # 检查运行依赖、系统策略、MCP 启动命令与 Agent 就绪度
envpulse network --json           # 检查 IPv6 / DNS 泄露、AI 端点可达性与各 Agent 真实出口
envpulse scan --markdown          # 输出已脱敏的完整 Markdown 排错报告（亦支持 --json / --offline / --redact）
```

<details>
<summary>常用排错参数说明（点击展开）</summary>

- `--json`：输出结构化 JSON，便于脚本或 AI Agent 直接解析。
- `--markdown`（仅 `scan`）：导出脱敏后的 Markdown 排错摘要，可直接粘贴到 GitHub Issue 或群聊提问。
- `--offline`：强制离线模式，跳过所有外网 IP / DNS / 端点请求。
- `--redact`：对 JSON 输出中的用户目录路径与公网 IP 进一步掩码脱敏。
- `--rules-dir <PATH>`：临时指定外置 `rules/` 目录覆盖内置规则。

</details>

---

## 工程架构

```text
.
├── Cargo.toml                  # 3-Crate Workspace 根配置（unsafe_code = "deny" & Release 瘦身）
├── AGENTS.md                   # 架构边界与安全铁律
├── rules/                      # 外置声明式 TOML 规则（编译期内嵌兜底 + 运行时覆盖）
│   ├── agents.toml             # AI Agent / 工具 / MCP / Skill / 运行时识别规则
│   ├── caches.toml             # 缓存目录与四级风险标注（含 hardlink_heavy 开关）
│   └── probes.toml             # 出口 IP 源、外链复核、端点、代理配置与超时预算
├── crates/
│   ├── core/                   # envpulse-core：纯业务核心（零 UI 依赖）
│   └── cli/                    # envpulse-cli：无界面只读诊断探针（零写入、零状态落盘）
├── apps/desktop/               # envpulse-desktop：Tauri v2 极薄壳子 + React 前端
├── scripts/                    # Windows 本地一键发布脚本（NSIS / 便携包 / 冒烟测试）
└── .github/workflows/          # PR/手动 CI 质检与 Tag 自动 Draft Release 流水线
```

---

## 问题反馈与更新日志

- **反馈 Bug**：请在应用「设置 → 数据与关于」点击「复制环境信息」，通过 [Bug Report 模板](https://github.com/Hy1an/EnvPulse/issues/new?template=bug_report.yml) 提交。
- **申请适配新 Agent / 插件**：通过 [Agent Adapter 模板](https://github.com/Hy1an/EnvPulse/issues/new?template=agent_adapter.yml) 提供配置路径与格式，或直接向 `rules/` 提交声明式规则 PR（开发规范见 [AGENTS.md](AGENTS.md)）。
- **版本变更记录**：查看 [CHANGELOG.md](CHANGELOG.md)。

---

## 致谢与协议

- 核心生态依赖：[Tauri](https://tauri.app/)、[React](https://react.dev/)、[Radix UI](https://www.radix-ui.com/)、[toml_edit](https://github.com/toml-rs/toml)、[jsonc-parser](https://github.com/dprint/jsonc-parser)、[similar](https://github.com/mitsuhiko/similar)、[Lobe Icons](https://github.com/lobehub/lobe-icons)、[Simple Icons](https://simpleicons.org/)。
- 本项目基于 [MIT License](LICENSE) 开源。
