use crate::model::{
    AgentEgressResult, AgentEgressVerdict, AgentReadinessKind, AgentReadinessSummary,
    AgentRouteKind, CanonicalMcpTransport, Confidence, Evidence, Finding, IssueTier,
    McpCommandCheckItem, McpServerHealth, PathHealthReport, ReadinessReport, RuntimeCheckItem,
    RuntimeStatusKind, Severity, SystemGuardItem, SystemGuardStatus, ToolInstance, ToolRunState,
};
use crate::platform::{current_platform, PlatformAdapter};
use crate::rules::expand_path_vars;
use crate::scanner::agent::{find_executable_in_path, is_runnable_file};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn run_cmd_timeout(program: &Path, args: &[&str], timeout_ms: u64) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            if !status.success() {
                return None;
            }
            let out_bytes = out_handle.join().unwrap_or_default();
            let err_bytes = err_handle.join().unwrap_or_default();
            let stdout_str = String::from_utf8_lossy(&out_bytes).into_owned();
            let stderr_str = String::from_utf8_lossy(&err_bytes).into_owned();
            let picked = if stdout_str.trim().is_empty() {
                stderr_str
            } else {
                stdout_str
            };
            let trimmed = picked.trim();
            return if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            // 不阻塞在可能仍被孙进程持有的管道句柄 join 上，避免 UI / 扫描线程无限挂起
            return None;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

pub fn parse_node_major(raw: &str) -> Option<u32> {
    let cleaned = raw.trim().trim_start_matches(['v', 'V']);
    let first = cleaned.split('.').next()?;
    first.trim().parse::<u32>().ok()
}

pub fn classify_runtime_status(
    installed: bool,
    version_ok: bool,
    has_dependents: bool,
) -> (RuntimeStatusKind, IssueTier) {
    if installed {
        if version_ok {
            (RuntimeStatusKind::Ready, IssueTier::Optional)
        } else if has_dependents {
            (RuntimeStatusKind::VersionTooLow, IssueTier::ActionRequired)
        } else {
            (RuntimeStatusKind::VersionTooLow, IssueTier::Optional)
        }
    } else if has_dependents {
        (RuntimeStatusKind::Missing, IssueTier::ActionRequired)
    } else {
        (RuntimeStatusKind::OptionalMissing, IssueTier::Optional)
    }
}

/// 解析 `Get-ExecutionPolicy -List` 输出，返回 `(生效策略, 是否拦截全局脚本, 是否受组策略锁定)`
pub fn parse_powershell_execution_policy(output: &str) -> (String, bool, bool) {
    let mut scopes: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let scope = parts[0].trim().to_ascii_lowercase();
            let pol = parts[1].trim().to_string();
            if matches!(
                scope.as_str(),
                "machinepolicy" | "userpolicy" | "process" | "currentuser" | "localmachine"
            ) {
                scopes.insert(scope, pol);
            }
        }
    }

    if scopes.is_empty() {
        return ("Unknown".to_string(), false, false);
    }

    let order = [
        "machinepolicy",
        "userpolicy",
        "process",
        "currentuser",
        "localmachine",
    ];
    let mut effective = "Restricted".to_string();
    let mut locked_by_gpo = false;
    for sc in order {
        if let Some(val) = scopes.get(sc) {
            if !val.eq_ignore_ascii_case("Undefined") {
                effective = val.clone();
                if sc == "machinepolicy" || sc == "userpolicy" {
                    locked_by_gpo = true;
                }
                break;
            }
        }
    }

    let blocked = matches!(
        effective.to_ascii_lowercase().as_str(),
        "restricted" | "allsigned" | "default"
    );
    (effective, blocked, locked_by_gpo)
}

/// 纯函数（可注入测试 stub）：校验 MCP 启动命令是否可执行
pub fn verify_mcp_command_with<F, E>(
    command: &str,
    which_fn: F,
    file_exists_fn: E,
) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<PathBuf>,
    E: Fn(&Path) -> bool,
{
    let trimmed = command.trim().trim_matches(['"', '\'']);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        let expanded = expand_path_vars(trimmed);
        if file_exists_fn(&expanded) {
            return Some(expanded);
        }
        #[cfg(windows)]
        if expanded.extension().is_none() {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = expanded.with_extension(ext);
                if file_exists_fn(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
        return None;
    }
    which_fn(trimmed)
}

fn find_git_bash_windows(git_exe: Option<&Path>) -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("CLAUDE_CODE_GIT_BASH_PATH") {
        let p = expand_path_vars(custom.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(bash_in_path) = which::which("bash") {
        let lower = bash_in_path.to_string_lossy().to_ascii_lowercase();
        // 避免误把 WSL System32\bash.exe 当成 Git Bash
        if !lower.contains("\\system32\\bash.exe") {
            return Some(bash_in_path);
        }
    }
    if let Some(git_path) = git_exe {
        if let Some(git_root) = git_path.parent().and_then(|p| p.parent()) {
            for rel in ["bin\\bash.exe", "usr\\bin\\bash.exe"] {
                let cand = git_root.join(rel);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    for raw in [
        r"%ProgramFiles%\Git\bin\bash.exe",
        r"%ProgramFiles%\Git\usr\bin\bash.exe",
        r"%ProgramFiles(x86)%\Git\bin\bash.exe",
        r"%LocalAppData%\Programs\Git\bin\bash.exe",
        r"%USERPROFILE%\scoop\apps\git\current\bin\bash.exe",
    ] {
        let p = expand_path_vars(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn install_hint_for_command(cmd: &str) -> Option<String> {
    let base = Path::new(cmd)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd)
        .to_ascii_lowercase();
    let hint = if cfg!(windows) {
        match base.as_str() {
            "node" | "npx" | "npm" => "winget install OpenJS.NodeJS.LTS",
            "pnpm" | "pnpx" => "npm install -g pnpm",
            "python" | "python3" | "pip" => "winget install Python.Python.3.12",
            "uv" | "uvx" => "winget install astral-sh.uv",
            "git" | "bash" => "winget install Git.Git",
            "docker" => "winget install Docker.DockerDesktop",
            "bun" | "bunx" => "powershell -c \"irm bun.sh/install.ps1 | iex\"",
            _ => return None,
        }
    } else {
        match base.as_str() {
            "node" | "npx" | "npm" => "curl -fsSL https://fnm.vercel.app/install | bash",
            "pnpm" | "pnpx" => "npm install -g pnpm",
            "python" | "python3" => "sudo apt install python3  # 或 brew install python",
            "uv" | "uvx" => "curl -LsSf https://astral.sh/uv/install.sh | sh",
            "git" => "sudo apt install git  # 或 brew install git",
            "docker" => "https://docs.docker.com/engine/install/",
            _ => return None,
        }
    };
    Some(hint.to_string())
}

fn extract_mcp_stdio_command(m: &McpServerHealth) -> Option<String> {
    if !m.enabled {
        return None;
    }
    if let Some(ref spec) = m.spec {
        if let CanonicalMcpTransport::Stdio { ref command, .. } = spec.transport {
            return Some(command.clone());
        }
        return None;
    }
    let trimmed = m.command_or_url.trim();
    if trimmed.is_empty() || trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return None;
    }
    trimmed.split_whitespace().next().map(str::to_string)
}

fn norm_dir_key(raw: &str) -> String {
    let expanded = expand_path_vars(raw.trim().trim_matches('"').trim());
    let s = expanded
        .to_string_lossy()
        .trim()
        .trim_end_matches(['\\', '/'])
        .to_string();
    if cfg!(windows) {
        s.replace('/', "\\").to_ascii_lowercase()
    } else {
        s
    }
}

fn dir_contains_executables(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten().take(64) {
        let p = entry.path();
        if !is_runnable_file(&p) {
            continue;
        }
        if cfg!(windows) {
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                if matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "exe" | "cmd" | "bat" | "ps1" | "com"
                ) {
                    return true;
                }
            }
        } else {
            return true;
        }
    }
    false
}

fn expand_dir_with_override(
    env_key: &str,
    win_raw: &str,
    unix_raw: &str,
    subpath: &str,
) -> PathBuf {
    if let Ok(v) = std::env::var(env_key) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            let expanded = expand_path_vars(trimmed);
            if expanded.is_absolute() {
                return expanded.join(subpath);
            }
        }
    }
    expand_path_vars(if cfg!(windows) { win_raw } else { unix_raw }).join(subpath)
}

/// 严禁读取文件内容或环境变量明文：仅检查存在性与非空性！
fn check_agent_credential_exists(tool_id: &str) -> (bool, String) {
    let env_any = |vars: &[&str]| -> Option<&'static str> {
        for &v in vars {
            if std::env::var_os(v).is_some_and(|val| !val.is_empty()) {
                return Some(match v {
                    "ANTHROPIC_API_KEY" => "ANTHROPIC_API_KEY",
                    "ANTHROPIC_AUTH_TOKEN" => "ANTHROPIC_AUTH_TOKEN",
                    "OPENAI_API_KEY" => "OPENAI_API_KEY",
                    "GEMINI_API_KEY" => "GEMINI_API_KEY",
                    "GOOGLE_API_KEY" => "GOOGLE_API_KEY",
                    "DEEPSEEK_API_KEY" => "DEEPSEEK_API_KEY",
                    "OPENROUTER_API_KEY" => "OPENROUTER_API_KEY",
                    _ => "环境变量凭据",
                });
            }
        }
        None
    };

    let file_any_paths = |paths: &[PathBuf]| -> bool {
        for p in paths {
            if let Ok(meta) = std::fs::metadata(p) {
                if meta.is_file() && meta.len() > 2 {
                    return true;
                }
            }
        }
        false
    };

    match tool_id {
        "ollama" | "lm_studio" => (true, "本地模型服务免凭据".to_string()),
        "claude_code" | "claude_desktop" => {
            if let Some(ev) = env_any(&["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let c1 = expand_dir_with_override(
                "CLAUDE_CONFIG_DIR",
                r"%USERPROFILE%\.claude",
                "~/.claude",
                ".credentials.json",
            );
            let c2 = expand_dir_with_override(
                "CLAUDE_CONFIG_DIR",
                r"%USERPROFILE%\.claude",
                "~/.claude",
                "settings.json",
            );
            let c3 = match std::env::var("CLAUDE_CONFIG_DIR")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(|v| expand_path_vars(&v))
                .filter(|p| p.is_absolute())
            {
                Some(dir) => dir.join(".claude.json"),
                None => expand_path_vars(if cfg!(windows) {
                    r"%USERPROFILE%\.claude.json"
                } else {
                    "~/.claude.json"
                }),
            };
            if file_any_paths(&[c1, c2, c3]) {
                return (true, "已检测到 Claude 本地配置/凭据文件".to_string());
            }
            (false, "需在工具内登录或配置 API Key".to_string())
        }
        "codex" => {
            if let Some(ev) = env_any(&["OPENAI_API_KEY"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let c1 = expand_dir_with_override(
                "CODEX_HOME",
                r"%USERPROFILE%\.codex",
                "~/.codex",
                "auth.json",
            );
            let c2 = expand_dir_with_override(
                "CODEX_HOME",
                r"%USERPROFILE%\.codex",
                "~/.codex",
                "config.toml",
            );
            if file_any_paths(&[c1, c2]) {
                return (true, "已检测到 Codex 本地配置/登录态文件".to_string());
            }
            (
                false,
                "需运行 codex login 或配置 OPENAI_API_KEY".to_string(),
            )
        }
        "opencode" => {
            if let Some(ev) =
                env_any(&["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"])
            {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let oc1 = expand_path_vars(if cfg!(windows) {
                r"%LOCALAPPDATA%\opencode\auth.json"
            } else {
                "~/.local/share/opencode/auth.json"
            });
            let oc2 = expand_dir_with_override(
                "OPENCODE_CONFIG_DIR",
                r"%USERPROFILE%\.config\opencode",
                "~/.config/opencode",
                "opencode.json",
            );
            let oc3 = expand_dir_with_override(
                "OPENCODE_CONFIG_DIR",
                r"%USERPROFILE%\.config\opencode",
                "~/.config/opencode",
                "opencode.jsonc",
            );
            if file_any_paths(&[oc1, oc2, oc3]) {
                return (true, "已检测到 OpenCode 本地配置/凭据文件".to_string());
            }
            (false, "需在 OpenCode 内授权或配置 Provider".to_string())
        }
        "gemini_cli" => {
            if let Some(ev) = env_any(&["GEMINI_API_KEY", "GOOGLE_API_KEY"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let gemini_dir = std::env::var("GEMINI_CLI_HOME")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(|v| expand_path_vars(&v))
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".gemini"))
                .unwrap_or_else(|| {
                    expand_path_vars(if cfg!(windows) {
                        r"%USERPROFILE%\.gemini"
                    } else {
                        "~/.gemini"
                    })
                });
            let g1 = gemini_dir.join("oauth_creds.json");
            let g2 = gemini_dir.join("google_accounts.json");
            let g3 = gemini_dir.join("gemini-credentials.json");
            let g4 = gemini_dir.join(".env");
            if file_any_paths(&[g1, g2, g3, g4]) {
                return (true, "已检测到 Gemini CLI 本地凭据/环境配置".to_string());
            }
            (false, "需完成 Google 登录或配置 GEMINI_API_KEY".to_string())
        }
        "antigravity" => (true, "由 Antigravity 客户端独立管理登录态".to_string()),
        "copilot_cli" => {
            if let Some(ev) = env_any(&["COPILOT_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let c1 = expand_dir_with_override(
                "COPILOT_HOME",
                r"%USERPROFILE%\.copilot",
                "~/.copilot",
                "config.json",
            );
            let c2 = expand_path_vars(if cfg!(windows) {
                r"%APPDATA%\GitHub CLI\hosts.yml"
            } else {
                "~/.config/gh/hosts.yml"
            });
            if file_any_paths(&[c1, c2]) {
                return (true, "已检测到 GitHub Copilot / gh 登录凭据".to_string());
            }
            (false, "需登录 GitHub Copilot 或配置 GH_TOKEN".to_string())
        }
        "qwen_code" => {
            if let Some(ev) = env_any(&["DASHSCOPE_API_KEY", "OPENAI_API_KEY"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let q1 = expand_dir_with_override(
                "QWEN_HOME",
                r"%USERPROFILE%\.qwen",
                "~/.qwen",
                "settings.json",
            );
            let q2 =
                expand_dir_with_override("QWEN_HOME", r"%USERPROFILE%\.qwen", "~/.qwen", ".env");
            if file_any_paths(&[q1, q2]) {
                return (true, "已检测到 Qwen Code 本地配置/凭据".to_string());
            }
            (
                false,
                "需登录 Qwen Code 或配置 DASHSCOPE_API_KEY".to_string(),
            )
        }
        "kimi_code" => {
            if let Some(ev) = env_any(&["KIMI_API_KEY", "MOONSHOT_API_KEY"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let k1 = expand_dir_with_override(
                "KIMI_CODE_HOME",
                r"%USERPROFILE%\.kimi",
                "~/.kimi",
                "config.toml",
            );
            let k2 = expand_dir_with_override(
                "KIMI_CODE_HOME",
                r"%USERPROFILE%\.kimi",
                "~/.kimi",
                "config.json",
            );
            if file_any_paths(&[k1, k2]) {
                return (true, "已检测到 Kimi Code 本地配置/凭据".to_string());
            }
            (false, "需登录 Kimi Code 或配置 KIMI_API_KEY".to_string())
        }
        "grok_cli" => {
            if let Some(ev) = env_any(&["XAI_API_KEY"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let g1 = expand_dir_with_override(
                "GROK_HOME",
                r"%USERPROFILE%\.grok",
                "~/.grok",
                "user-settings.json",
            );
            if file_any_paths(&[g1]) {
                return (true, "已检测到 Grok CLI 本地配置".to_string());
            }
            (false, "需配置 XAI_API_KEY 或 Grok 本地配置".to_string())
        }
        "omp" => {
            if let Some(ev) = env_any(&["OPENAI_API_KEY", "ANTHROPIC_API_KEY"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let o1 = expand_path_vars(if cfg!(windows) {
                r"%USERPROFILE%\.omp\agent\auth.json"
            } else {
                "~/.omp/agent/auth.json"
            });
            let o2 = expand_path_vars(if cfg!(windows) {
                r"%USERPROFILE%\.omp\agent\models.json"
            } else {
                "~/.omp/agent/models.json"
            });
            if file_any_paths(&[o1, o2]) {
                return (true, "已检测到 Oh My Pi 本地凭据/模型配置".to_string());
            }
            (false, "需在 Oh My Pi 内配置模型或 API Key".to_string())
        }
        "deepseek_harness" => {
            if let Some(ev) = env_any(&["DEEPSEEK_API_KEY", "OPENAI_API_KEY"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let d1 = expand_dir_with_override(
                "DSH_HOME",
                r"%USERPROFILE%\.dsh",
                "~/.dsh",
                "profiles/web/.credentials.yaml",
            );
            let d2 = expand_dir_with_override(
                "DSH_HOME",
                r"%USERPROFILE%\.dsh",
                "~/.dsh",
                "profiles/web/cordis.patch.yml",
            );
            let d3 = expand_dir_with_override(
                "DSH_HOME",
                r"%USERPROFILE%\.dsh",
                "~/.dsh",
                "profiles/desktop/.credentials.yaml",
            );
            if file_any_paths(&[d1, d2, d3]) {
                return (true, "已检测到 DSH Profile 凭据/配置".to_string());
            }
            (false, "需在 DSH 中配置模型凭据".to_string())
        }
        "pi" => {
            if let Some(ev) = env_any(&["OPENAI_API_KEY", "ANTHROPIC_API_KEY"]) {
                return (true, format!("已检测到环境变量 {ev}"));
            }
            let p1 = expand_dir_with_override(
                "PI_CODING_AGENT_DIR",
                r"%USERPROFILE%\.pi\agent",
                "~/.pi/agent",
                "auth.json",
            );
            let p2 = expand_dir_with_override(
                "PI_CODING_AGENT_DIR",
                r"%USERPROFILE%\.pi\agent",
                "~/.pi/agent",
                "models.json",
            );
            if file_any_paths(&[p1, p2]) {
                return (true, "已检测到 Pi 本地凭据/模型配置".to_string());
            }
            (false, "需在 Pi 内配置模型或 API Key".to_string())
        }
        _ => {
            // 其余工具若有 config_dir 视作已具备配置入口，否则提示按需登录
            (true, "由宿主应用独立管理登录态".to_string())
        }
    }
}

pub fn scan_readiness(
    tools: &[ToolInstance],
    path_report: &PathHealthReport,
    mcp_servers: &[McpServerHealth],
    agent_egress: &[AgentEgressResult],
) -> (ReadinessReport, Vec<Finding>) {
    let plat = current_platform();
    scan_readiness_with_platform(tools, path_report, mcp_servers, agent_egress, plat.as_ref())
}

pub fn uses_ps1_shim(exe: &Path) -> bool {
    if exe
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("ps1"))
    {
        return true;
    }
    exe.with_extension("ps1").is_file()
}

pub fn scan_readiness_with_platform(
    tools: &[ToolInstance],
    path_report: &PathHealthReport,
    mcp_servers: &[McpServerHealth],
    agent_egress: &[AgentEgressResult],
    platform: &dyn PlatformAdapter,
) -> (ReadinessReport, Vec<Finding>) {
    let installed_tools: Vec<&ToolInstance> = tools
        .iter()
        .filter(|t| t.run_state != ToolRunState::OrphanResidue)
        .collect();
    let installed_ids: HashSet<&str> = installed_tools.iter().map(|t| t.tool_id.as_str()).collect();
    let name_of = |id: &str| -> Option<String> {
        installed_tools
            .iter()
            .find(|t| t.tool_id == id)
            .map(|t| t.display_name.clone())
    };

    // 1. 收集启用的 stdio MCP 启动命令，归因到运行时
    let mut mcp_stdio_cmds: Vec<(&McpServerHealth, String)> = Vec::new();
    for m in mcp_servers {
        if let Some(cmd) = extract_mcp_stdio_command(m) {
            mcp_stdio_cmds.push((m, cmd));
        }
    }

    let count_mcp_cmd = |names: &[&str]| -> usize {
        mcp_stdio_cmds
            .iter()
            .filter(|(_, cmd)| {
                let stem = Path::new(cmd)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(cmd)
                    .to_ascii_lowercase();
                names.iter().any(|n| *n == stem)
            })
            .count()
    };

    let node_mcp_cnt = count_mcp_cmd(&["node", "npx", "npm", "pnpm", "pnpx", "bun", "bunx"]);
    let pnpm_mcp_cnt = count_mcp_cmd(&["pnpm", "pnpx"]);
    let py_mcp_cnt = count_mcp_cmd(&["python", "python3"]);
    let uv_mcp_cnt = count_mcp_cmd(&["uv", "uvx"]);

    let deps_from_ids =
        |ids: &[&str]| -> Vec<String> { ids.iter().filter_map(|id| name_of(id)).collect() };

    let dsh_bundled_runtime = installed_tools.iter().any(|t| {
        if t.tool_id != "deepseek_harness" {
            return false;
        }
        let Some(exe) = t.executable_path.as_ref() else {
            return false;
        };
        let lower = exe.to_string_lossy().to_ascii_lowercase();
        if lower.ends_with("deepseek harness.exe") {
            return true;
        }
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                if dir.join("resources").join("runtime").is_dir() {
                    return true;
                }
                cur = dir.parent();
            } else {
                break;
            }
        }
        false
    });

    let is_standalone_native_exe = |t: &ToolInstance| -> bool {
        let Some(exe) = t.executable_path.as_ref() else {
            return false;
        };
        let lower = exe.to_string_lossy().to_ascii_lowercase();
        if !lower.ends_with(".exe")
            || lower.contains("\\npm\\")
            || lower.contains("\\pnpm\\")
            || lower.contains("\\node_modules\\")
        {
            return false;
        }
        std::fs::metadata(exe).is_ok_and(|m| m.len() > 2 * 1024 * 1024)
    };

    let mut node_deps = Vec::new();
    for id in [
        "claude_code",
        "codex",
        "opencode",
        "deepseek_harness",
        "gemini_cli",
        "pi",
        "omp",
        "cline_cli",
        "qwen_code",
    ] {
        if id == "deepseek_harness" && dsh_bundled_runtime {
            continue;
        }
        if let Some(t) = installed_tools.iter().find(|t| t.tool_id == id) {
            if matches!(id, "claude_code" | "codex" | "opencode") && is_standalone_native_exe(t) {
                continue;
            }
            node_deps.push(t.display_name.clone());
        }
    }
    // DeepSeek Harness 桌面版自带内置 pnpm 与 node，仅当 MCP 显式调用 pnpm/pnpx 时才要求系统全局 pnpm
    let pnpm_deps: Vec<String> = Vec::new();
    let py_deps = deps_from_ids(&["goose", "open_webui", "anythingllm"]);
    let uv_deps = deps_from_ids(&["goose"]);
    let git_deps = deps_from_ids(&[
        "claude_code",
        "codex",
        "opencode",
        "deepseek_harness",
        "gemini_cli",
        "antigravity",
        "cursor",
        "windsurf",
        "trae",
        "qoder",
    ]);
    let bash_deps = deps_from_ids(&["claude_code"]);

    // 2. 并发执行所有外部命令探活（优先复用 scan_agents 已探出的可执行路径与版本号，以及注册表 PowerShell 策略）
    let cached_tool_probe = |tool_id: &str| -> Option<(PathBuf, Option<String>)> {
        let t = installed_tools.iter().find(|t| t.tool_id == tool_id)?;
        let exe = t.executable_path.as_ref()?.clone();
        if t.version.is_some() {
            Some((exe, t.version.clone()))
        } else {
            None
        }
    };
    let node_cached = cached_tool_probe("node");
    let pnpm_cached = cached_tool_probe("pnpm");
    let py_cached = cached_tool_probe("python");
    let uv_cached = cached_tool_probe("uv");
    let git_cached = cached_tool_probe("git");
    let ps_reg_cached = platform.read_powershell_execution_policy_fast();

    let (
        node_probe,
        pnpm_probe,
        py_probe,
        uv_probe,
        uvx_probe,
        git_probe,
        ps_policy_res,
        mcp_cmd_results,
    ) = std::thread::scope(|s| {
        let h_node = s.spawn(|| {
            if let Some(hit) = node_cached {
                return Some(hit);
            }
            let path = which::which("node").ok()?;
            let ver = run_cmd_timeout(&path, &["--version"], 1500);
            Some((path, ver))
        });
        let h_pnpm = s.spawn(|| {
            if let Some(hit) = pnpm_cached {
                return Some(hit);
            }
            let path = which::which("pnpm").ok()?;
            let ver = run_cmd_timeout(&path, &["--version"], 1500);
            Some((path, ver))
        });
        let h_py = s.spawn(|| {
            if let Some(hit) = py_cached {
                return Some(hit);
            }
            let path = which::which("python")
                .or_else(|_| which::which("python3"))
                .ok()?;
            let ver = run_cmd_timeout(&path, &["--version"], 1500);
            // 屏蔽 Windows Store 空壳别名 python.exe（失败退出 9009 且无输出）
            let is_win_alias = path
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("\\microsoft\\windowsapps\\");
            if is_win_alias && ver.is_none() {
                return None;
            }
            Some((path, ver))
        });
        let h_uv = s.spawn(|| {
            if let Some(hit) = uv_cached.clone() {
                return Some(hit);
            }
            let path = which::which("uv").ok()?;
            let ver = run_cmd_timeout(&path, &["--version"], 1500);
            Some((path, ver))
        });
        let h_uvx = s.spawn(|| {
            if let Some((ref uv_path, ref ver)) = uv_cached {
                let sibling = uv_path.with_file_name(if cfg!(windows) { "uvx.exe" } else { "uvx" });
                if sibling.is_file() {
                    return Some((sibling, ver.clone()));
                }
            }
            let path = which::which("uvx").ok()?;
            let ver = run_cmd_timeout(&path, &["--version"], 1500);
            Some((path, ver))
        });
        let h_git = s.spawn(|| {
            if let Some(hit) = git_cached {
                return Some(hit);
            }
            let path = which::which("git").ok()?;
            let ver = run_cmd_timeout(&path, &["--version"], 1500);
            Some((path, ver))
        });
        let h_ps = s.spawn(|| -> Option<(String, bool, bool)> {
            if let Some(pol) = ps_reg_cached {
                return Some(pol);
            }
            #[cfg(windows)]
            {
                let ps_exe =
                    which::which("powershell").unwrap_or_else(|_| PathBuf::from("powershell.exe"));
                let out = run_cmd_timeout(
                    &ps_exe,
                    &["-NoProfile", "-Command", "Get-ExecutionPolicy -List"],
                    1500,
                )?;
                Some(parse_powershell_execution_policy(&out))
            }
            #[cfg(not(windows))]
            {
                None
            }
        });
        let h_mcp = s.spawn(|| {
            mcp_stdio_cmds
                .iter()
                .map(|(m, cmd)| {
                    let resolved = verify_mcp_command_with(
                        cmd,
                        |c| {
                            which::which(c)
                                .ok()
                                .or_else(|| find_executable_in_path(c).into_iter().next())
                        },
                        is_runnable_file,
                    );
                    let executable = resolved.is_some();
                    McpCommandCheckItem {
                        agent_id: m.agent_id.clone(),
                        agent_name: m.agent_name.clone(),
                        server_name: m.server_name.clone(),
                        command: cmd.clone(),
                        resolved_path: resolved.as_ref().map(|p| p.display().to_string()),
                        executable,
                        detail: if executable {
                            format!(
                                "命令可正常启动（定位至 {}）",
                                resolved
                                    .as_ref()
                                    .map(|p| p.display().to_string())
                                    .unwrap_or_default()
                            )
                        } else {
                            format!("未在 PATH 或配置路径中找到可执行程序 `{cmd}`")
                        },
                        install_hint: if executable {
                            None
                        } else {
                            install_hint_for_command(cmd)
                        },
                        rule_code: "READINESS_MCP_COMMAND_MISSING".to_string(),
                    }
                })
                .collect::<Vec<_>>()
        });

        (
            h_node.join().ok().flatten(),
            h_pnpm.join().ok().flatten(),
            h_py.join().ok().flatten(),
            h_uv.join().ok().flatten(),
            h_uvx.join().ok().flatten(),
            h_git.join().ok().flatten(),
            h_ps.join().ok().flatten(),
            h_mcp.join().unwrap_or_default(),
        )
    });

    let git_bash_path = if cfg!(windows) {
        find_git_bash_windows(git_probe.as_ref().map(|(p, _)| p.as_path()))
    } else {
        which::which("bash").ok()
    };

    let mut runtimes = Vec::new();

    // Node.js (>= 18)
    let node_ver = node_probe.as_ref().and_then(|(_, v)| v.clone());
    let node_major = node_ver.as_deref().and_then(parse_node_major);
    // 命令定位成功但 --version 超时（node_ver == None）时不误报 VersionTooLow
    let node_ver_ok = node_major.map(|m| m >= 18).unwrap_or(true);
    let (node_status, node_tier) = classify_runtime_status(
        node_probe.is_some(),
        node_ver_ok,
        !node_deps.is_empty() || node_mcp_cnt > 0,
    );
    runtimes.push(RuntimeCheckItem {
        id: "node".to_string(),
        display_name: "Node.js".to_string(),
        status: node_status,
        version: node_ver,
        executable_path: node_probe.as_ref().map(|(p, _)| p.display().to_string()),
        min_version_hint: Some("建议 >= v18".to_string()),
        dependent_agents: node_deps,
        dependent_mcp_count: node_mcp_cnt,
        issue_tier: node_tier,
        install_hint: install_hint_for_command("node"),
        rule_code: "READINESS_RUNTIME_MISSING".to_string(),
    });

    // pnpm
    let (pnpm_status, pnpm_tier) = classify_runtime_status(
        pnpm_probe.is_some(),
        true,
        !pnpm_deps.is_empty() || pnpm_mcp_cnt > 0,
    );
    runtimes.push(RuntimeCheckItem {
        id: "pnpm".to_string(),
        display_name: "pnpm".to_string(),
        status: pnpm_status,
        version: pnpm_probe.as_ref().and_then(|(_, v)| v.clone()),
        executable_path: pnpm_probe.as_ref().map(|(p, _)| p.display().to_string()),
        min_version_hint: None,
        dependent_agents: pnpm_deps,
        dependent_mcp_count: pnpm_mcp_cnt,
        issue_tier: pnpm_tier,
        install_hint: install_hint_for_command("pnpm"),
        rule_code: "READINESS_RUNTIME_MISSING".to_string(),
    });

    // Python
    let (py_status, py_tier) = classify_runtime_status(
        py_probe.is_some(),
        true,
        !py_deps.is_empty() || py_mcp_cnt > 0,
    );
    runtimes.push(RuntimeCheckItem {
        id: "python".to_string(),
        display_name: "Python".to_string(),
        status: py_status,
        version: py_probe.as_ref().and_then(|(_, v)| v.clone()),
        executable_path: py_probe.as_ref().map(|(p, _)| p.display().to_string()),
        min_version_hint: None,
        dependent_agents: py_deps,
        dependent_mcp_count: py_mcp_cnt,
        issue_tier: py_tier,
        install_hint: install_hint_for_command("python"),
        rule_code: "READINESS_RUNTIME_MISSING".to_string(),
    });

    // uv / uvx
    let (uv_status, uv_tier) = classify_runtime_status(
        uv_probe.is_some() && uvx_probe.is_some(),
        true,
        !uv_deps.is_empty() || uv_mcp_cnt > 0,
    );
    runtimes.push(RuntimeCheckItem {
        id: "uv".to_string(),
        display_name: "uv / uvx".to_string(),
        status: uv_status,
        version: uv_probe.as_ref().and_then(|(_, v)| v.clone()),
        executable_path: uv_probe
            .as_ref()
            .or(uvx_probe.as_ref())
            .map(|(p, _)| p.display().to_string()),
        min_version_hint: None,
        dependent_agents: uv_deps,
        dependent_mcp_count: uv_mcp_cnt,
        issue_tier: uv_tier,
        install_hint: install_hint_for_command("uv"),
        rule_code: "READINESS_RUNTIME_MISSING".to_string(),
    });

    // Git
    let (git_status, git_tier) =
        classify_runtime_status(git_probe.is_some(), true, !git_deps.is_empty());
    runtimes.push(RuntimeCheckItem {
        id: "git".to_string(),
        display_name: "Git".to_string(),
        status: git_status,
        version: git_probe.as_ref().and_then(|(_, v)| v.clone()),
        executable_path: git_probe.as_ref().map(|(p, _)| p.display().to_string()),
        min_version_hint: None,
        dependent_agents: git_deps,
        dependent_mcp_count: 0,
        issue_tier: git_tier,
        install_hint: install_hint_for_command("git"),
        rule_code: "READINESS_RUNTIME_MISSING".to_string(),
    });

    // Windows Git Bash
    if cfg!(windows) {
        let (bash_status, bash_tier) =
            classify_runtime_status(git_bash_path.is_some(), true, !bash_deps.is_empty());
        runtimes.push(RuntimeCheckItem {
            id: "git_bash".to_string(),
            display_name: "Git Bash (bash.exe)".to_string(),
            status: bash_status,
            version: None,
            executable_path: git_bash_path.as_ref().map(|p| p.display().to_string()),
            min_version_hint: Some("Windows 版 Claude Code 必需".to_string()),
            dependent_agents: bash_deps,
            dependent_mcp_count: 0,
            issue_tier: bash_tier,
            install_hint: install_hint_for_command("git"),
            rule_code: "READINESS_RUNTIME_MISSING".to_string(),
        });
    }

    // 3. 系统执行拦路虎检测
    let mut system_guards = Vec::new();

    // 3a. PowerShell ExecutionPolicy (Windows)
    #[cfg(windows)]
    {
        let ps_affected_tools: Vec<String> = installed_tools
            .iter()
            .filter(|t| {
                matches!(
                    t.tool_id.as_str(),
                    "claude_code"
                        | "codex"
                        | "opencode"
                        | "gemini_cli"
                        | "pi"
                        | "omp"
                        | "cline_cli"
                        | "qwen_code"
                ) && t.executable_path.as_deref().is_some_and(uses_ps1_shim)
            })
            .map(|t| t.display_name.clone())
            .collect();
        if let Some((effective, blocked, locked_by_gpo)) = ps_policy_res {
            let ps_actionable = blocked && !ps_affected_tools.is_empty();
            let ps_tier = if ps_actionable {
                IssueTier::ActionRequired
            } else {
                IssueTier::Optional
            };
            system_guards.push(SystemGuardItem {
                id: "ps_execution_policy".to_string(),
                display_name: "PowerShell 脚本执行策略".to_string(),
                status: if ps_actionable {
                    SystemGuardStatus::ActionRequired
                } else if blocked {
                    SystemGuardStatus::Optional
                } else {
                    SystemGuardStatus::Ok
                },
                issue_tier: ps_tier,
                current_value: effective.clone(),
                summary: if ps_actionable {
                    format!(
                        "当前策略为 {effective}，会拦截 PowerShell 中运行 npm / pnpm 全局 .ps1 脚本（受影响：{}）；建议设为仅当前用户生效的 RemoteSigned",
                        ps_affected_tools.join("、")
                    )
                } else if blocked {
                    format!(
                        "当前策略为 {effective}（当前已安装工具未检测到 .ps1 启动脚本，暂不影响运行；后续使用 npm/pnpm 全局脚本时可设为 RemoteSigned）"
                    )
                } else {
                    format!("当前策略为 {effective}，允许运行本地脚本与已签名远程脚本")
                },
                affected_tools: ps_affected_tools,
                can_auto_fix: blocked && !locked_by_gpo,
                fix_kind: if blocked && !locked_by_gpo {
                    Some("ps_exec_policy".to_string())
                } else {
                    None
                },
                copy_command: if blocked {
                    Some("Set-ExecutionPolicy -Scope CurrentUser RemoteSigned -Force".to_string())
                } else {
                    None
                },
                missing_bin_dirs: Vec::new(),
                rule_code: "READINESS_POWERSHELL_POLICY".to_string(),
            });
        }
    }
    #[cfg(not(windows))]
    let _ = ps_policy_res;

    // 3b. 已安装工具全局 bin 未加入 PATH
    let mut path_norm_set: HashSet<String> = path_report
        .static_entries
        .iter()
        .map(|e| norm_dir_key(&e.raw))
        .collect();
    for s in &path_report.shell_entries {
        path_norm_set.insert(norm_dir_key(s));
    }

    let candidate_bins: &[&str] = if cfg!(windows) {
        &[
            r"%APPDATA%\npm",
            r"%LOCALAPPDATA%\pnpm",
            r"%LOCALAPPDATA%\pnpm\bin",
            r"%USERPROFILE%\.local\bin",
            r"%USERPROFILE%\.cargo\bin",
            r"%USERPROFILE%\.bun\bin",
            r"%USERPROFILE%\.volta\bin",
            r"%USERPROFILE%\.deno\bin",
            r"%LOCALAPPDATA%\mise\shims",
            r"%USERPROFILE%\go\bin",
            r"%USERPROFILE%\scoop\shims",
        ]
    } else {
        &[
            "~/.local/bin",
            "~/.npm-global/bin",
            "~/.local/share/pnpm",
            "~/.cargo/bin",
            "~/.bun/bin",
            "~/.volta/bin",
            "~/.deno/bin",
            "~/.local/share/mise/shims",
            "~/go/bin",
        ]
    };

    let mut missing_bins = Vec::new();
    for &raw_dir in candidate_bins {
        let expanded = expand_path_vars(raw_dir);
        if expanded.is_dir() && dir_contains_executables(&expanded) {
            let key = norm_dir_key(raw_dir);
            if !path_norm_set.contains(&key) {
                missing_bins.push(raw_dir.to_string());
            }
        }
    }

    system_guards.push(SystemGuardItem {
        id: "missing_bin_in_path".to_string(),
        display_name: "全局命令目录 PATH 覆盖".to_string(),
        status: if missing_bins.is_empty() {
            SystemGuardStatus::Ok
        } else {
            SystemGuardStatus::ActionRequired
        },
        issue_tier: if missing_bins.is_empty() {
            IssueTier::Optional
        } else {
            IssueTier::ActionRequired
        },
        current_value: if missing_bins.is_empty() {
            "全部已就位".to_string()
        } else {
            format!("遗漏 {} 个目录", missing_bins.len())
        },
        summary: if missing_bins.is_empty() {
            "已检测到可执行程序的全局工具目录均在有效 PATH 中".to_string()
        } else {
            format!(
                "以下目录已安装可执行命令，但尚未写入环境变量 PATH：{}",
                missing_bins.join("、")
            )
        },
        affected_tools: if missing_bins.is_empty() {
            Vec::new()
        } else {
            vec!["CLI Tools".to_string(), "MCP Runtime".to_string()]
        },
        can_auto_fix: !missing_bins.is_empty(),
        fix_kind: if missing_bins.is_empty() {
            None
        } else {
            Some("path_append".to_string())
        },
        copy_command: None,
        missing_bin_dirs: missing_bins.clone(),
        rule_code: "READINESS_BIN_NOT_IN_PATH".to_string(),
    });

    // 3c. Windows 长路径支持 (LongPathsEnabled)，统一经 PlatformAdapter 读取
    if let Some(enabled) = platform.read_long_paths_enabled() {
        system_guards.push(SystemGuardItem {
            id: "win_long_paths".to_string(),
            display_name: "Windows 长路径支持 (LongPathsEnabled)".to_string(),
            status: if enabled {
                SystemGuardStatus::Ok
            } else {
                SystemGuardStatus::Optional
            },
            issue_tier: IssueTier::Optional,
            current_value: if enabled { "已开启 (1)" } else { "未开启 (0)" }.to_string(),
            summary: if enabled {
                "已开启超长路径支持，可正常读写超过 260 字符的深层依赖目录".to_string()
            } else {
                "未开启时，深层嵌套的 node_modules 或缓存路径可能触发“路径过长”报错，可按需由管理员开启"
                    .to_string()
            },
            affected_tools: vec!["Node.js / pnpm".to_string(), "DSH Plugins".to_string()],
            can_auto_fix: false,
            fix_kind: None,
            copy_command: if enabled {
                None
            } else {
                Some(
                    r#"Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name "LongPathsEnabled" -Value 1"#
                        .to_string(),
                )
            },
            missing_bin_dirs: Vec::new(),
            rule_code: "READINESS_WIN_LONG_PATHS".to_string(),
        });
    }

    // 4. Agent 综合就绪度汇总
    let ps_blocked = system_guards
        .iter()
        .any(|g| g.id == "ps_execution_policy" && g.status == SystemGuardStatus::ActionRequired);
    let node_bad = !matches!(node_status, RuntimeStatusKind::Ready);
    let git_bash_missing = cfg!(windows) && git_bash_path.is_none();

    let mut agent_summaries = Vec::new();
    for t in &installed_tools {
        if !matches!(
            t.category.as_str(),
            "ai_coding" | "ai_agent" | "local_model"
        ) {
            continue;
        }
        let mut reasons = Vec::new();
        let mut deps_ok = true;

        if t.tool_id == "claude_code" && git_bash_missing {
            deps_ok = false;
            reasons.push("缺少 Git Bash (bash.exe)".to_string());
        }
        if matches!(
            t.tool_id.as_str(),
            "claude_code"
                | "codex"
                | "opencode"
                | "deepseek_harness"
                | "gemini_cli"
                | "pi"
                | "omp"
                | "cline_cli"
                | "qwen_code"
        ) && node_bad
            && !(t.tool_id == "deepseek_harness" && dsh_bundled_runtime)
            && !(matches!(t.tool_id.as_str(), "claude_code" | "codex" | "opencode")
                && is_standalone_native_exe(t))
        {
            deps_ok = false;
            reasons.push("缺少或版本过低的 Node.js (>=18)".to_string());
        }
        let uses_ps_shim = t.executable_path.as_deref().is_some_and(uses_ps1_shim);
        if ps_blocked
            && uses_ps_shim
            && matches!(
                t.tool_id.as_str(),
                "claude_code"
                    | "codex"
                    | "opencode"
                    | "gemini_cli"
                    | "pi"
                    | "omp"
                    | "cline_cli"
                    | "qwen_code"
            )
        {
            deps_ok = false;
            reasons.push("PowerShell 策略拦截 npm/pnpm 全局脚本".to_string());
        }

        let mut network_ok = true;
        let mut local_service_stopped = false;
        if let Some(eg) = agent_egress.iter().find(|a| a.tool_id == t.tool_id) {
            if eg.route_kind == AgentRouteKind::LocalModel {
                if eg.verdict == AgentEgressVerdict::TimeoutOrFailed {
                    // 本地模型服务（Ollama / LM Studio）仅监听 127.0.0.1，不依赖代理或外网：
                    // 状态判定为 ServiceStopped（不报 Ready，也不设 network_ok=false 以避免误导为官方网关网络问题）
                    local_service_stopped = true;
                    reasons.push("本地模型服务未启动（127.0.0.1 端口无响应）".to_string());
                }
            } else if eg.route_kind == AgentRouteKind::DirectLeak
                && !matches!(
                    eg.verdict,
                    AgentEgressVerdict::Allowed | AgentEgressVerdict::Offline
                )
            {
                network_ok = false;
                reasons.push("当前直连出网未走代理".to_string());
            } else if matches!(
                eg.verdict,
                AgentEgressVerdict::GeoBlocked403 | AgentEgressVerdict::WafBlocked
            ) {
                network_ok = false;
                reasons.push("官方网关返回 403 地区限制或 WAF 拦截".to_string());
            } else if eg.verdict == AgentEgressVerdict::TimeoutOrFailed {
                network_ok = false;
                reasons.push("连接官方网关超时或不可达".to_string());
            }
        }

        let (has_credentials, credential_note) = check_agent_credential_exists(&t.tool_id);
        let status = if !deps_ok || !network_ok {
            AgentReadinessKind::Blocked
        } else if local_service_stopped {
            AgentReadinessKind::ServiceStopped
        } else if !has_credentials {
            reasons.push(credential_note.clone());
            AgentReadinessKind::MissingCredentials
        } else {
            AgentReadinessKind::Ready
        };

        agent_summaries.push(AgentReadinessSummary {
            tool_id: t.tool_id.clone(),
            display_name: t.display_name.clone(),
            status,
            reasons: reasons.into_iter().take(2).collect(),
            has_credentials,
            credential_note,
            network_ok,
            deps_ok,
        });
    }

    // 5. 生成统一 Finding（精准分级）
    let mut findings = Vec::new();
    let bad_runtimes: Vec<&RuntimeCheckItem> = runtimes
        .iter()
        .filter(|r| r.issue_tier == IssueTier::ActionRequired)
        .collect();
    if !bad_runtimes.is_empty() {
        let affected: Vec<String> = bad_runtimes
            .iter()
            .flat_map(|r| r.dependent_agents.iter().cloned())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        findings.push(Finding {
            id: "finding_readiness_runtime_missing".to_string(),
            rule_code: "READINESS_RUNTIME_MISSING".to_string(),
            severity: Severity::Warning,
            issue_tier: IssueTier::ActionRequired,
            confidence: Confidence::Confirmed,
            title: format!(
                "缺少 {} 项必需基础运行环境（{}）",
                bad_runtimes.len(),
                bad_runtimes
                    .iter()
                    .map(|r| r.display_name.as_str())
                    .collect::<Vec<_>>()
                    .join("、")
            ),
            explanation: "已安装的 AI Agent 或启用的 MCP 服务需要上述运行时才能启动；请按下方指引命令安装并重启终端使 PATH 生效。".to_string(),
            affected_tools: affected,
            evidences: bad_runtimes
                .iter()
                .map(|r| {
                    let st_label = match r.status {
                        RuntimeStatusKind::Missing => "未安装",
                        RuntimeStatusKind::VersionTooLow => {
                            r.min_version_hint.as_deref().unwrap_or("版本过低")
                        }
                        RuntimeStatusKind::OptionalMissing => "可选缺失",
                        RuntimeStatusKind::Ready => "已就绪",
                    };
                    Evidence {
                        source: "probe:readiness".to_string(),
                        summary: format!("{}：{}", r.display_name, st_label),
                        raw_detail: r.install_hint.clone().unwrap_or_default(),
                    }
                })
                .collect(),
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if let Some(ps) = system_guards
        .iter()
        .find(|g| g.id == "ps_execution_policy" && g.status == SystemGuardStatus::ActionRequired)
    {
        findings.push(Finding {
            id: "finding_readiness_ps_policy".to_string(),
            rule_code: "READINESS_POWERSHELL_POLICY".to_string(),
            severity: Severity::Warning,
            issue_tier: IssueTier::ActionRequired,
            confidence: Confidence::Confirmed,
            title: format!("PowerShell 执行策略为 {}（可能拦截全局 CLI 脚本）", ps.current_value),
            explanation: "Windows 默认策略会禁止运行 npm / pnpm 生成的未签名 .ps1 启动脚本。在当前用户作用域设为 RemoteSigned 后即可放行本地脚本，无需管理员权限且仍对远程下载脚本保留签名校验。".to_string(),
            affected_tools: ps.affected_tools.clone(),
            evidences: vec![Evidence {
                source: "powershell:Get-ExecutionPolicy".to_string(),
                summary: format!("当前生效策略：{}", ps.current_value),
                raw_detail: ps.copy_command.clone().unwrap_or_default(),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if !missing_bins.is_empty() {
        findings.push(Finding {
            id: "finding_readiness_bin_not_in_path".to_string(),
            rule_code: "READINESS_BIN_NOT_IN_PATH".to_string(),
            severity: Severity::Warning,
            issue_tier: IssueTier::ActionRequired,
            confidence: Confidence::Confirmed,
            title: format!("{} 个全局工具目录尚未加入 PATH 环境变量", missing_bins.len()),
            explanation: "这些目录中已存在全局安装的 CLI 可执行程序，但未包含在系统或用户级 PATH 中，终端可能无法直接调用相关命令。".to_string(),
            affected_tools: vec!["全局 CLI 工具".to_string()],
            evidences: vec![Evidence {
                source: "probe:path_bins".to_string(),
                summary: format!("待补齐目录：{}", missing_bins.join("、")),
                raw_detail: missing_bins.join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    let missing_mcp_cmds: Vec<&McpCommandCheckItem> =
        mcp_cmd_results.iter().filter(|c| !c.executable).collect();
    if !missing_mcp_cmds.is_empty() {
        findings.push(Finding {
            id: "finding_readiness_mcp_cmd".to_string(),
            rule_code: "READINESS_MCP_COMMAND_MISSING".to_string(),
            severity: Severity::Warning,
            issue_tier: IssueTier::ActionRequired,
            confidence: Confidence::Confirmed,
            title: format!("{} 个已启用 MCP 服务的启动命令无法找到", missing_mcp_cmds.len()),
            explanation: "在当前 PATH 与配置指定的绝对路径中均未找到以下 MCP Server 的启动程序（常见于缺少 npx/uvx 运行时，或桌面端内置插件路径随版本升级发生变更）。".to_string(),
            affected_tools: missing_mcp_cmds
                .iter()
                .map(|c| format!("{} / {}", c.agent_name, c.server_name))
                .collect(),
            evidences: missing_mcp_cmds
                .iter()
                .map(|c| Evidence {
                    source: "probe:which".to_string(),
                    summary: format!("{} / {} → 缺失命令 {}", c.agent_name, c.server_name, c.command),
                    raw_detail: c.detail.clone(),
                })
                .collect(),
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if let Some(lp) = system_guards
        .iter()
        .find(|g| g.id == "win_long_paths" && g.status == SystemGuardStatus::Optional)
    {
        findings.push(Finding {
            id: "finding_readiness_win_long_paths".to_string(),
            rule_code: "READINESS_WIN_LONG_PATHS".to_string(),
            severity: Severity::Info,
            issue_tier: IssueTier::Optional,
            confidence: Confidence::Confirmed,
            title: "Windows 长路径支持未开启（最大路径限制 260 字符）".to_string(),
            explanation: "Windows 默认限制单个文件路径不超过 260 字符（LongPathsEnabled=0）；安装深层嵌套的 Node.js / Python 依赖或插件时可能偶发失败，可由管理员在 PowerShell 中按需开启。".to_string(),
            affected_tools: lp.affected_tools.clone(),
            evidences: vec![Evidence {
                source: r"reg://HKLM/SYSTEM/CurrentControlSet/Control/FileSystem/LongPathsEnabled"
                    .to_string(),
                summary: format!("当前注册表值：{}", lp.current_value),
                raw_detail: lp.copy_command.clone().unwrap_or_default(),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    let _ = installed_ids;
    (
        ReadinessReport {
            runtimes,
            system_guards,
            mcp_commands: mcp_cmd_results,
            agent_summaries,
        },
        findings,
    )
}
