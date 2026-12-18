# AGENTS.md — EnvPulse（AI 环境管家）编码规范与架构铁律

本文件是面向所有参与本仓库开发的 AI Coding Agent 与人类开发者的**最高工程约束**。所有代码提交必须严格遵守以下红线，任何违反架构契约的实现均视为不合格。

---

## 1. 工程结构与模块边界（3-Crate 铁律）

本项目采用极简 **3-Crate Rust Workspace**，严禁私自拆分新 Crate 或引入 SQLite，并在根 `Cargo.toml` 中通过 `default-members = ["crates/core", "crates/cli"]` 将日常核心测试与桌面端编译解耦：

* `crates/core`（`envpulse-core`）：纯业务核心，**零 UI 依赖**。所有扫描、诊断、修复、脱敏与 BYOK 逻辑必须写在这里。
* `crates/cli`（`envpulse-cli` / 二进制 `envpulse`）：无头命令行入口（Windows / Linux 双端共享），仅负责参数解析与调用 `envpulse-core`。
* `apps/desktop/src-tauri`（`envpulse-desktop`）：Tauri v2 极薄壳子，**严禁在其中编写业务逻辑**，仅负责 IPC 转发与权限声明。

### 跨平台与规则隔离红线

* `crates/core/src/scanner/`、`repair/`、`model/`、`doctor/` 中**严禁出现 `winreg`、`windows` 等平台专属依赖**。
* 所有操作系统差异（注册表、WinINET、FileIndex、Junction、回收站 / Linux Shell、`/proc`、Inode、隔离区）必须统一收口在 `crates/core/src/platform/` 下，通过 `PlatformAdapter` Trait 对外暴露。
* 外置规则 `rules/*.toml` 采用**编译期 `include_str!` 内置兜底 + 运行时外置覆盖**（`--rules-dir` > 用户数据目录 `rules/` > 可执行文件同级 `rules/` > 内置默认），既保证单文件 CLI 任意目录开箱即用，又杜绝 Rust 代码硬编码路径或 Agent 配置格式。

---

## 2. 安全红线（编译器级强制执行）

 1. **严格限制 `unsafe`**：Workspace 根配置设为 `unsafe_code = "deny"`（默认编译报错）；`crates/cli`、`apps/desktop/src-tauri` 及 `crates/core` 中除 `platform/windows.rs` 外的所有模块严禁使用 `unsafe`。仅允许在 `crates/core/src/platform/windows.rs`（用于 `GetFileInformationByHandle` 硬链接去重、`SendMessageTimeoutW` 广播、网络接口/路由查询）中进行最小化函数级 `#[allow(unsafe_code)]` 豁免，且每处必须附带 `// SAFETY:` 注释。
 2. **默认只读**：`scanner/` 模块严禁引入任何文件写入、删除或注册表修改 API。
 3. **写前强制快照（Typestate）**：文件 / PATH / MCP / Skill / 插件修复器必须实现 `SafeFixer` Trait。写入函数必须接收只能由 `snapshot::create_snapshot` 签发的 `SnapshotReceipt`，严禁绕过快照直接写盘；Windows PowerShell 执行策略修复等系统级操作也必须在修改前后写入审计快照并在写后校验失败时恢复原值。
 4. **TOCTOU 并发防覆盖**：在真正执行写入前，必须重新计算目标文件/注册表的 SHA-256 指纹，若与预览 Diff 时的指纹不一致，必须立即中止并报错。CLI 跨进程 `plan → apply` 必须通过 `plans/<plan-id>.json`（短 TTL）持久化初始指纹，并绑定操作类型与参数摘要、校验后一次性消费，严禁在 `apply` 时现场重算冒充预览指纹。
 5. **修后验证与失败自愈**：每次写入完成后必须执行单项 Verify；若写入或 Verify 失败，必须自动依据 `SnapshotReceipt` 回滚。
 6. **禁止永久删除**：清理操作严禁调用 `std::fs::remove_dir_all` / `remove_file` 直接删除用户文件。Windows 强制走 `trash` 进回收站；Linux 无头环境强制移入本地隔离区。
 7. **保护注册表类型与防挂起广播**：修改 Windows `HKCU\Environment\Path` 时，必须强制保留 `REG_EXPAND_SZ` 类型，严禁降级为 `REG_SZ`；广播 `WM_SETTINGCHANGE` 必须使用 `SendMessageTimeoutW(..., SMTO_ABORTIFHUNG, 5000, ...)`，严禁同步 `SendMessageW`。
 8. **无损配置修改**：修改 `.toml` 文件强制使用 `toml_edit` 保留原注释与排版；文件写入统一采用“同目录临时文件 + 原子重命名”。
 9. **扫盘安全与性能防线**：扫盘禁止跟随符号链接（Windows 强制 `FILE_FLAG_OPEN_REPARSE_POINT`），必须跳过云盘占位文件（`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`）防止触发回拉；仅对规则标注 `hardlink_heavy = true` 的目录启用 `FileIndex` 精确去重。
10. **零硬编码路径、站点与防爬红线**：严禁在 Rust 代码中硬编码 `.claude`、`.cursor`、`huggingface` 等具体工具路径或工具名判断，全部从 `rules/*.toml`（含 `mcp_schema`、`version_args`、`tun_interface_keywords`、`egress_ip.providers` 等）驱动；出口 IP 体检仅调用外置声明的开放 JSON API（多源兜底），严禁硬爬 `ping0.cc` / `ipip.net` 等防爬网页（此类仅通过系统浏览器打开快捷复核外链）。
11. **密钥与脱敏安全**：BYOK 的 API Key 强制通过 `keyring` 存入系统凭据库，严禁明文写入 JSON/TOML 或日志；脱敏必须覆盖常见密钥前缀、`*_API_KEY`/`*_TOKEN`/`*_SECRET` 键值对、公网出口 IP 半打码及任意 `C:\Users\<user>\`、`/home/<user>/` 路径；运行依赖体检仅可检查凭据存在性与非空性，严禁读取密钥明文。
12. **离线零外网与无 Key 只读探测**：`--offline` / 离线模式下网络、DNS、IPv6 与 WebRTC 探测严禁发起任何外网请求；Agent 真实出口与端点预检严禁读取或携带本地 API Key、Token 或 Cookie，只能依据 HTTP 状态码与公开响应特征判定。
13. **凭据与内核文件路径保护**：插件扫描必须跳过 `cordis.yml` 与 `.credentials*`；所有插件写入 / 移入回收站链路必须经过 `assert_safe_plugin_target_path` 校验，严禁修改 `cordis.yml` 或任何凭据文件。
14. **隐私日志与错误兜底**：本地日志仅记录 `INFO` 及以上并保留最近 5 份，落盘前强制经过脱敏管道；前端全局 `ErrorBoundary` 展示 / 复制的堆栈必须先做路径脱敏。

---

## 3. 依赖白名单（仅允许 MIT / Apache-2.0）

严禁引入 GPL / AGPL 协议依赖，严禁引入 OpenSSL（网络层强制使用 `rustls-tls`）。优先使用以下锁定依赖：

* 异步与网络：`tokio`、`reqwest` (`rustls-tls`)、`hickory-resolver`、`clap`
* 序列化、Diff 与无损编辑：`serde`、`serde_json`、`serde_yml`、`toml`、`toml_edit`、`jsonc-parser`、`yaml-edit`、`similar`
* 系统与文件：`jwalk`、`rayon`、`which`、`sysinfo`、`sysproxy`、`sha2`、`trash`、`keyring`、`dirs`、`regex`、`chrono`、`uuid`、`winreg`、`junction`、`windows` (最小特性集)
* 错误与日志：`anyhow`、`thiserror`、`tracing`、`tracing-subscriber`
* 测试：`tempfile`、`assert_fs`
* 桌面壳插件：`tauri-plugin-opener`、`tauri-plugin-single-instance`、`tauri-plugin-log`、`tauri-plugin-window-state`
* 前端：`react`、`react-dom`、`@tauri-apps/api`、`@tauri-apps/plugin-opener`、`@radix-ui/react-collapsible`、`@radix-ui/react-dialog`、`@radix-ui/react-switch`、`@radix-ui/react-tooltip`、`tailwindcss`、`lucide-react`、`@lobehub/icons-static-svg`、`simple-icons`（构建：`vite`、`typescript`、`@tauri-apps/cli`）

---

## 4. 编码风格与自测工作流

* **优先值语义**：业务结构体优先使用 `String`、`PathBuf`、`Vec`、`Arc`，避免为追求微优化而引入复杂的生命周期标注。
* **高频自测只跑核心与 CLI**：得益于 `default-members` 隔离，日常开发运行：
  * `cargo check -p envpulse-core`
  * `cargo test -p envpulse-core`（或根部直接 `cargo test` 跑 `envpulse-core` + `envpulse-cli`）
  * `cargo clippy -p envpulse-core -p envpulse-cli -- -D warnings`
* **边界测试必过**：涉及文件与修复的代码，必须在 `tempfile` 沙箱中覆盖：中文/空格路径、外部修改触发 TOCTOU 拦截、修改失败自动回滚、注释保留验证。

---

## 5. 依赖复用与禁止造轮子原则

后续开发必须优先选用成熟的 Rust / npm 生态库，严禁手写以下底层轮子：

* **回收站清理**：统一使用 `trash` crate，禁止手写 Win32 `SHFileOperation` / `IFileOperation` FFI。
* **Diff 与原子写入**：统一使用 `similar` 生成行级 Diff、`tempfile` 做同目录临时文件原子替换（`.persist()`）。
* **配置文件修改**：修改 TOML 必须使用 `toml_edit`，修改 JSON/JSONC 必须使用 `jsonc-parser` (CST)，严禁全量反序列化后再覆盖写回导致用户注释丢失。
* **目录遍历与硬链接去重**：使用 `jwalk` 并发扫描 + `PlatformAdapter::file_unique_id` 做跨平台硬链接去重（Windows `GetFileInformationByHandle` FileIndex / Linux `(dev, ino)`）。
* **进程树与系统代理**：进程树查询与终止统一使用 `sysinfo`；系统代理读取优先使用 `sysproxy`；Windows 注册表读写使用 `winreg`（保留 `REG_EXPAND_SZ`）。
* **Skill 目录链接**：Windows 优先使用 `junction` crate 创建免管理员权限的 NTFS Junction，Linux/macOS 使用标准库 `symlink`。
* **前端基础交互与图标**：弹窗、Toggle 开关、折叠面板与 Tooltip 优先使用 Radix UI / shadcn/ui 原语；品牌图标统一使用 `@lobehub/icons-static-svg` 与 `simple-icons`，严禁 AI 手写品牌 SVG `<path>`。