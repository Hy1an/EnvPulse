use crate::doctor::redact::redact_text;
use crate::model::{
    Confidence, DiskUsageBreakdown, Evidence, Finding, ProcessUsage, Severity, ToolInstance,
    ToolRunState,
};
use crate::platform::{InstalledDesktopApp, PlatformAdapter};
use crate::repair::snapshot::atomic_write_bytes;
use crate::rules::{app_data_dir, expand_path_vars, AgentRule, AgentsRuleSet};
use crate::scanner::cache::{
    measure_dirs_bytes_cached, measure_dirs_bytes_excluding, norm_path_str,
    path_is_same_or_under_norm, DirMeasureCache,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{ProcessRefreshKind, RefreshKind, System, UpdateKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedVersionEntry {
    file_len: u64,
    modified_epoch_ms: u64,
    cached_at_secs: u64,
    version: Option<String>,
}

type VersionCacheMap = HashMap<String, CachedVersionEntry>;

fn version_cache_path() -> PathBuf {
    app_data_dir().join("version_cache.json")
}

fn load_version_cache() -> VersionCacheMap {
    let Ok(raw) = std::fs::read_to_string(version_cache_path()) else {
        return HashMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_version_cache(cache: &VersionCacheMap) {
    let path = version_cache_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec(cache) {
        let _ = atomic_write_bytes(&path, &bytes);
    }
}

fn is_script_or_stub_exe(exe: &Path, file_len: u64) -> bool {
    let is_script = exe.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        matches!(
            e.to_ascii_lowercase().as_str(),
            "cmd" | "bat" | "ps1" | "sh"
        )
    });
    is_script || file_len < 128 * 1024
}

fn exe_fingerprint_meta(exe: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(exe).ok()?;
    let modified_epoch_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    Some((meta.len(), modified_epoch_ms))
}

fn version_cache_key(exe: &Path, args: &[String]) -> String {
    format!("{}|{}", norm_path_str(exe), args.join("\x1f"))
}

pub(crate) fn is_runnable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        if !meta.is_file() {
            return false;
        }
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn push_clean_path_dirs(path_var: &str, out: &mut Vec<PathBuf>) {
    let sep = if cfg!(windows) { ';' } else { ':' };
    for dir_raw in path_var.split(sep) {
        let dir = dir_raw.trim().trim_matches('"').trim();
        if !dir.is_empty() {
            out.push(PathBuf::from(dir));
        }
    }
}

fn collect_common_search_dirs(
    extra_rule_dirs: &[PathBuf],
    static_path_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(path_var) = std::env::var("PATH") {
        push_clean_path_dirs(&path_var, &mut search_dirs);
    }
    search_dirs.extend(static_path_dirs.iter().cloned());

    let extra_candidates: &[&str] = if cfg!(windows) {
        &[
            r"%USERPROFILE%\.local\bin",
            r"%APPDATA%\npm",
            r"%LOCALAPPDATA%\pnpm",
            r"%LOCALAPPDATA%\pnpm\bin",
            r"%USERPROFILE%\.bun\bin",
            r"%USERPROFILE%\.cargo\bin",
            r"%USERPROFILE%\go\bin",
            r"%LOCALAPPDATA%\Volta\bin",
            r"%USERPROFILE%\scoop\shims",
            r"%LOCALAPPDATA%\Microsoft\WinGet\Links",
            r"%LOCALAPPDATA%\Yarn\bin",
            r"%APPDATA%\Yarn\bin",
            r"%ProgramData%\chocolatey\bin",
        ]
    } else {
        &[
            "~/.local/bin",
            "~/.npm-global/bin",
            "~/.local/share/pnpm",
            "~/.bun/bin",
            "~/.cargo/bin",
            "~/go/bin",
            "~/.volta/bin",
        ]
    };
    for raw in extra_candidates {
        search_dirs.push(expand_path_vars(raw));
    }
    for env_dir_var in ["CARGO_HOME", "GOPATH", "VOLTA_HOME", "BUN_INSTALL"] {
        if let Ok(val) = std::env::var(env_dir_var) {
            if !val.trim().is_empty() {
                search_dirs.push(PathBuf::from(val.trim()).join("bin"));
            }
        }
    }
    if let Ok(pnpm_home) = std::env::var("PNPM_HOME") {
        let trimmed = pnpm_home.trim();
        if !trimmed.is_empty() {
            let base = PathBuf::from(trimmed);
            search_dirs.push(base.join("bin"));
            search_dirs.push(base);
        }
    }
    if let Ok(npm_prefix) = std::env::var("NPM_CONFIG_PREFIX") {
        let trimmed = npm_prefix.trim();
        if !trimmed.is_empty() {
            let base = PathBuf::from(trimmed);
            if cfg!(windows) {
                search_dirs.push(base);
            } else {
                search_dirs.push(base.join("bin"));
            }
        }
    }

    search_dirs.extend(extra_rule_dirs.iter().cloned());
    search_dirs
}

/// 预索引 PATH 与常见用户目录中的可执行文件（单次 read_dir 扫描替代数万次 stat）
struct ExecutableIndex {
    by_stem: HashMap<String, Vec<PathBuf>>,
}

impl ExecutableIndex {
    fn build(extra_rule_dirs: &[PathBuf], static_path_dirs: &[PathBuf]) -> Self {
        let search_dirs = collect_common_search_dirs(extra_rule_dirs, static_path_dirs);

        let valid_exts: Vec<String> = if cfg!(windows) {
            std::env::var("PATHEXT")
                .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
                .split(';')
                .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            Vec::new()
        };

        let mut seen_dirs = HashSet::new();
        let mut unique_dirs = Vec::new();
        for base_dir in search_dirs {
            let dir_key = norm_path_str(&base_dir);
            if seen_dirs.insert(dir_key) {
                unique_dirs.push(base_dir);
            }
        }

        use rayon::prelude::*;
        let per_dir_hits: Vec<Vec<(String, PathBuf)>> = unique_dirs
            .par_iter()
            .map(|base_dir| {
                let Ok(entries) = std::fs::read_dir(base_dir) else {
                    return Vec::new();
                };
                let mut dir_hits: Vec<(usize, String, PathBuf)> = Vec::new();
                for entry in entries.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if !ft.is_file() {
                        #[cfg(unix)]
                        {
                            if !ft.is_symlink() {
                                continue;
                            }
                        }
                        #[cfg(not(unix))]
                        continue;
                    }
                    let fname_os = entry.file_name();
                    if cfg!(windows) {
                        let Some(fname) = fname_os.to_str() else {
                            continue;
                        };
                        let Some((stem, ext)) = fname.rsplit_once('.') else {
                            continue;
                        };
                        let ext_lower = ext.to_ascii_lowercase();
                        let Some(prio) = valid_exts.iter().position(|v| v == &ext_lower) else {
                            continue;
                        };
                        dir_hits.push((prio, stem.to_ascii_lowercase(), base_dir.join(fname_os)));
                    } else {
                        let path = base_dir.join(&fname_os);
                        if !is_runnable_file(&path) {
                            continue;
                        }
                        let Some(name) = fname_os.to_str() else {
                            continue;
                        };
                        dir_hits.push((0, name.to_string(), path));
                    }
                }
                // 同目录按 PATHEXT 优先级排序，确保优先命中 .exe/.com 而非 .cmd/.bat
                dir_hits.sort_by_key(|(prio, _, _)| *prio);
                dir_hits
                    .into_iter()
                    .map(|(_, stem, path)| (stem, path))
                    .collect()
            })
            .collect();

        let mut seen_files = HashSet::new();
        let mut by_stem: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for dir_list in per_dir_hits {
            for (stem_key, path) in dir_list {
                let norm_file = if cfg!(windows) {
                    path.to_string_lossy().to_ascii_lowercase()
                } else {
                    path.to_string_lossy().to_string()
                };
                if seen_files.insert(norm_file) {
                    by_stem.entry(stem_key).or_default().push(path);
                }
            }
        }

        Self { by_stem }
    }

    fn find(&self, bin_name: &str) -> Option<&PathBuf> {
        let key = if cfg!(windows) {
            bin_name.to_ascii_lowercase()
        } else {
            bin_name.to_string()
        };
        self.by_stem.get(&key).and_then(|v| v.first())
    }
}

pub fn find_executable_in_path(bin_name: &str) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    let search_dirs = collect_common_search_dirs(&[], &[]);

    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
            .split(';')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        Vec::new()
    };

    let mut seen = HashSet::new();
    for base_dir in search_dirs {
        if !base_dir.is_dir() {
            continue;
        }

        if cfg!(windows) {
            for ext in &exts {
                let cand = base_dir.join(format!("{bin_name}{ext}"));
                if is_runnable_file(&cand) {
                    let norm = cand.to_string_lossy().to_ascii_lowercase();
                    if seen.insert(norm) {
                        hits.push(cand);
                    }
                }
            }
            let direct = base_dir.join(bin_name);
            if is_runnable_file(&direct) && direct.extension().is_some() {
                let norm = direct.to_string_lossy().to_ascii_lowercase();
                if seen.insert(norm) {
                    hits.push(direct);
                }
            }
        } else {
            let cand = base_dir.join(bin_name);
            if is_runnable_file(&cand) {
                let norm = cand.to_string_lossy().to_string();
                if seen.insert(norm) {
                    hits.push(cand);
                }
            }
        }
    }

    hits
}

fn resolve_gui_executable(
    rule: &AgentRule,
    exe_index: &ExecutableIndex,
    desktop_apps: &[InstalledDesktopApp],
) -> Option<PathBuf> {
    if rule.gui_executables.is_empty() {
        return None;
    }

    let rule_bin_dirs = rule.effective_bin_dirs();
    for gui_exe in &rule.gui_executables {
        let gui_stem = Path::new(gui_exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(gui_exe);
        if let Some(hit) = exe_index.find(gui_stem) {
            return Some(hit.clone());
        }
        for dir in &rule_bin_dirs {
            let cand = dir.join(gui_exe);
            if is_runnable_file(&cand) {
                return Some(cand);
            }
        }
    }

    for gui_exe in &rule.gui_executables {
        let gui_stem_lower = Path::new(gui_exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(gui_exe)
            .to_ascii_lowercase();
        let rule_name_lower = rule.display_name.to_ascii_lowercase();

        for app in desktop_apps {
            if let Some(ref exe) = app.executable_path {
                if exe
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(gui_exe))
                    && is_runnable_file(exe)
                {
                    return Some(exe.clone());
                }
            }
            if let Some(ref icon) = app.display_icon {
                if icon
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(gui_exe))
                    && is_runnable_file(icon)
                {
                    return Some(icon.clone());
                }
            }

            // 仅当应用显示名或安装目录名与目标软件相关时，才探测 install_location 下的子路径，避免对无关软件做数万次 stat
            let app_name_lower = app.display_name.to_ascii_lowercase();
            let loc_name_matches = app.install_location.as_ref().is_some_and(|loc| {
                loc.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    let ln = n.to_ascii_lowercase();
                    ln == gui_stem_lower
                        || ln == rule_name_lower
                        || (gui_stem_lower.len() >= 4 && ln.contains(&gui_stem_lower))
                })
            });
            let name_matches = app_name_lower == gui_stem_lower
                || app_name_lower == rule_name_lower
                || (gui_stem_lower.len() >= 4 && app_name_lower.contains(&gui_stem_lower))
                || (rule_name_lower.len() >= 4 && app_name_lower.contains(&rule_name_lower))
                || loc_name_matches;

            if !name_matches {
                continue;
            }

            if let Some(ref loc) = app.install_location {
                for rel in [
                    PathBuf::from(gui_exe),
                    PathBuf::from("app").join(gui_exe),
                    PathBuf::from("bin").join(gui_exe),
                ] {
                    let cand = loc.join(rel);
                    if is_runnable_file(&cand) {
                        return Some(cand);
                    }
                }
            }
        }
    }

    None
}

fn infer_install_source(exe: &Path) -> String {
    let s = exe.to_string_lossy().to_ascii_lowercase();
    let has_seg = |needle: &str| {
        s.split(['\\', '/'])
            .any(|seg| seg == needle || seg.starts_with(&format!("{needle}-")))
    };
    if has_seg("scoop") {
        "Scoop".to_string()
    } else if has_seg("winget") || has_seg("windowsapps") {
        "WinGet / Store".to_string()
    } else if has_seg(".cargo") || has_seg("cargo") {
        "Cargo".to_string()
    } else if has_seg("npm") || has_seg("node_modules") {
        "npm".to_string()
    } else if has_seg("pnpm") {
        "pnpm".to_string()
    } else if has_seg(".bun") {
        "Bun".to_string()
    } else if has_seg("uv") || s.contains("/share/uv") || s.contains("\\uv\\") {
        "uv".to_string()
    } else if has_seg("nvm") || has_seg("fnm") || has_seg("volta") {
        "Node Version Manager".to_string()
    } else if has_seg("conda") || has_seg("miniconda") || has_seg("anaconda") {
        "Conda".to_string()
    } else if s.contains("program files") || has_seg("programs") {
        "Installer".to_string()
    } else if s.starts_with("/usr/local") {
        "System (/usr/local)".to_string()
    } else if s.starts_with("/usr/") {
        "System Package".to_string()
    } else {
        "Local / PATH".to_string()
    }
}

fn run_version_with_timeout(exe: &Path, args: &[String]) -> Option<String> {
    if args.is_empty() {
        return None;
    }

    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut c = Command::new(exe);
        c.args(args);
        c.creation_flags(CREATE_NO_WINDOW);
        c
    };

    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new(exe);
        c.args(args);
        c
    };

    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(ref mut r) = out_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(ref mut r) = err_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_millis(1200);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    };

    if !status.success() {
        return None;
    }

    let out_bytes = out_handle.join().unwrap_or_default();
    let err_bytes = err_handle.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&out_bytes).trim().to_string();
    let stderr = String::from_utf8_lossy(&err_bytes).trim().to_string();
    let text = if !stdout.is_empty() { stdout } else { stderr };
    text.lines()
        .next()
        .map(|l| {
            let trimmed = l.trim();
            let clean = trimmed.split(" from ").next().unwrap_or(trimmed).trim();
            clean.chars().take(80).collect()
        })
        .filter(|s: &String| !s.is_empty())
}

fn cmd_mentions_tool_token(cmd_args: &[std::ffi::OsString], kw: &str) -> bool {
    // 仅检查 argv[0]（可执行文件）和 argv[1]（入口脚本），防止文本编辑器打开 config 时误归户
    cmd_args.iter().take(2).any(|arg| {
        let s = arg.to_string_lossy().to_ascii_lowercase();
        let last = s
            .split(['\\', '/'])
            .next_back()
            .unwrap_or("")
            .trim_matches(|c| matches!(c, '"' | '\''));
        let stem = last.trim_end_matches(".exe").trim_end_matches(".cmd");
        stem == kw || stem == format!("{kw}.js") || stem == format!("{kw}.mjs")
    })
}

fn match_processes(rule: &AgentRule, sys: &System, installed_hint: bool) -> Vec<ProcessUsage> {
    if rule.process_keywords.is_empty() {
        return Vec::new();
    }

    let keywords: Vec<String> = rule
        .process_keywords
        .iter()
        .map(|k| k.to_ascii_lowercase())
        .collect();

    let mut matched_pids: HashSet<u32> = HashSet::new();
    let mut procs = Vec::new();

    for (pid, proc_info) in sys.processes() {
        let name = proc_info.name().to_string_lossy().to_string();
        let name_lower = name.to_ascii_lowercase();
        let name_stem = name_lower.trim_end_matches(".exe");

        let is_match = keywords.iter().any(|kw| {
            let kw_stem = kw.trim_end_matches(".exe");
            name_lower == *kw
                || name_stem == kw_stem
                || (kw_stem.len() >= 5 && name_stem.contains(kw_stem))
                || (installed_hint
                    && kw_stem.len() >= 3
                    && cmd_mentions_tool_token(proc_info.cmd(), kw_stem))
        });

        if is_match {
            let pid_u32 = pid.as_u32();
            matched_pids.insert(pid_u32);
            let raw_cmd: String = proc_info
                .cmd()
                .iter()
                .map(|c| c.to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(240)
                .collect();
            procs.push(ProcessUsage {
                pid: pid_u32,
                ppid: proc_info.parent().map(|p| p.as_u32()),
                name,
                memory_bytes: proc_info.memory(),
                is_mcp_child: false,
                cmd: redact_text(&raw_cmd),
                start_time: Some(proc_info.start_time()),
            });
        }
    }

    if !matched_pids.is_empty() {
        let child_runtimes = [
            "node", "python", "python3", "uv", "npx", "uvx", "bun", "deno",
        ];
        for (pid, proc_info) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if matched_pids.contains(&pid_u32) {
                continue;
            }
            if let Some(ppid) = proc_info.parent().map(|p| p.as_u32()) {
                if matched_pids.contains(&ppid) {
                    let name = proc_info.name().to_string_lossy().to_string();
                    let name_stem = name.to_ascii_lowercase();
                    let name_stem = name_stem.trim_end_matches(".exe");
                    let is_mcp_child = child_runtimes
                        .iter()
                        .any(|rt| name_stem == *rt || name_stem.starts_with(&format!("{rt}.")));
                    let raw_cmd: String = proc_info
                        .cmd()
                        .iter()
                        .map(|c| c.to_string_lossy().to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                        .chars()
                        .take(240)
                        .collect();
                    procs.push(ProcessUsage {
                        pid: pid_u32,
                        ppid: Some(ppid),
                        name,
                        memory_bytes: proc_info.memory(),
                        is_mcp_child,
                        cmd: redact_text(&raw_cmd),
                        start_time: Some(proc_info.start_time()),
                    });
                }
            }
        }
    }

    procs
}

pub fn scan_agents(
    rules: &AgentsRuleSet,
    platform: &dyn PlatformAdapter,
) -> (Vec<ToolInstance>, Vec<Finding>) {
    let dir_cache = DirMeasureCache::new();
    scan_agents_with_options(rules, platform, &dir_cache, false)
}

pub fn scan_agents_with_cache(
    rules: &AgentsRuleSet,
    platform: &dyn PlatformAdapter,
    dir_cache: &DirMeasureCache,
) -> (Vec<ToolInstance>, Vec<Finding>) {
    scan_agents_with_options(rules, platform, dir_cache, false)
}

pub fn scan_agents_with_options(
    rules: &AgentsRuleSet,
    platform: &dyn PlatformAdapter,
    dir_cache: &DirMeasureCache,
    skip_cache_write: bool,
) -> (Vec<ToolInstance>, Vec<Finding>) {
    // 仅刷新进程信息（跳过磁盘/CPU/网卡枚举），提速数倍
    let sys = System::new_with_specifics(
        RefreshKind::nothing().with_processes(
            ProcessRefreshKind::nothing()
                .with_memory()
                .with_cmd(UpdateKind::OnlyIfNotSet),
        ),
    );

    // 收集所有规则声明的 bin_dirs 与静态 PATH，构建统一可执行文件索引与桌面应用索引
    let extra_rule_bin_dirs: Vec<PathBuf> = rules
        .agent
        .iter()
        .flat_map(|r| r.effective_bin_dirs())
        .collect();
    let static_path_dirs: Vec<PathBuf> = platform
        .read_static_path()
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.exists)
        .map(|e| e.expanded)
        .collect();
    let desktop_apps = platform.list_installed_desktop_apps();

    // 预收集每个 Agent 声明的所有路径（用于跨工具父子目录互斥去重）
    let all_owned_norms_by_idx: Vec<Vec<String>> = rules
        .agent
        .iter()
        .map(|r| {
            r.declared_owned_paths()
                .iter()
                .map(|p| norm_path_str(p))
                .collect()
        })
        .collect();

    // 1. 构建单次可执行文件索引，O(1) 定位所有规则工具（CLI 优先，桌面 GUI 兜底）
    let exe_index = ExecutableIndex::build(&extra_rule_bin_dirs, &static_path_dirs);
    let resolved_cli_exes: Vec<Option<PathBuf>> = rules
        .agent
        .iter()
        .map(|rule| {
            rule.binaries
                .iter()
                .find_map(|bin| exe_index.find(bin).cloned())
        })
        .collect();
    let resolved_gui_exes: Vec<Option<PathBuf>> = rules
        .agent
        .iter()
        .zip(resolved_cli_exes.iter())
        .map(|(rule, cli_opt)| {
            if cli_opt.is_some() {
                None
            } else {
                resolve_gui_executable(rule, &exe_index, &desktop_apps)
            }
        })
        .collect();

    struct ScanItem {
        idx: usize,
        instance: ToolInstance,
        primary_cfg_present: bool,
        host_tools: Vec<String>,
    }

    let version_cache = load_version_cache();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // 并发执行版本探测与目录占用扫描（互不阻塞）
    let (versions, mut raw_items, updated_cache): (
        Vec<Option<String>>,
        Vec<ScanItem>,
        Option<VersionCacheMap>,
    ) = std::thread::scope(|s| {
        let ver_cache_ref = &version_cache;
        let ver_handles: Vec<_> = rules
            .agent
            .iter()
            .zip(resolved_cli_exes.iter())
            .map(|(rule, exe_opt)| {
                s.spawn(
                    move || -> (Option<String>, Option<(String, CachedVersionEntry)>) {
                        let Some(exe) = exe_opt.as_ref() else {
                            return (None, None);
                        };
                        if rule.version_args.is_empty() {
                            return (None, None);
                        }
                        let key = version_cache_key(exe, &rule.version_args);
                        if let Some((len, mtime_ms)) = exe_fingerprint_meta(exe) {
                            if let Some(hit) = ver_cache_ref.get(&key) {
                                let same_bin =
                                    hit.file_len == len && hit.modified_epoch_ms == mtime_ms;
                                let ttl_ok = !is_script_or_stub_exe(exe, len)
                                    || now_secs.saturating_sub(hit.cached_at_secs) < 120;
                                if same_bin && ttl_ok {
                                    return (hit.version.clone(), None);
                                }
                            }
                            let ver = run_version_with_timeout(exe, &rule.version_args);
                            let entry = CachedVersionEntry {
                                file_len: len,
                                modified_epoch_ms: mtime_ms,
                                cached_at_secs: now_secs,
                                version: ver.clone(),
                            };
                            return (ver, Some((key, entry)));
                        }
                        (run_version_with_timeout(exe, &rule.version_args), None)
                    },
                )
            })
            .collect();

        let item_handles: Vec<_> = rules
            .agent
            .iter()
            .enumerate()
            .zip(resolved_cli_exes.iter())
            .zip(resolved_gui_exes.iter())
            .map(|(((idx, rule), cli_exe), gui_exe)| {
                let sys_ref = &sys;
                let all_owned_ref = &all_owned_norms_by_idx;
                let exe_opt = cli_exe.clone().or_else(|| gui_exe.clone());
                s.spawn(move || -> Option<ScanItem> {
                    let primary_cfg = rule
                        .effective_config_dir()
                        .filter(|p| rule.config_dir_matches_markers(p));
                    let extra_cfgs: Vec<PathBuf> = rule
                        .effective_extra_config_dirs()
                        .into_iter()
                        .filter(|p| p.exists())
                        .collect();
                    let primary_cfg_present = primary_cfg.is_some();

                    let config_dir = primary_cfg.clone().or_else(|| extra_cfgs.first().cloned());
                    let skills_dir = rule.effective_skills_dir().filter(|p| p.exists());
                    let mcp_config_file = rule.effective_mcp_config().filter(|p| p.is_file());

                    let cache_dirs: Vec<PathBuf> = rule
                        .effective_cache_dirs()
                        .into_iter()
                        .filter(|d| d.exists())
                        .collect();

                    let data_dirs: Vec<PathBuf> = rule
                        .effective_data_dirs()
                        .into_iter()
                        .filter(|d| d.exists())
                        .collect();

                    let has_any_dir = if rule.config_markers.is_empty() {
                        config_dir.is_some()
                            || skills_dir.is_some()
                            || mcp_config_file.is_some()
                            || !data_dirs.is_empty()
                    } else {
                        // 声明了 config_markers 的共享目录工具，不因通用 skills 目录单独存在而误判残留
                        config_dir.is_some() || mcp_config_file.is_some() || !data_dirs.is_empty()
                    };

                    let processes =
                        match_processes(rule, sys_ref, exe_opt.is_some() || has_any_dir);

                    if exe_opt.is_none() && processes.is_empty() && !has_any_dir {
                        return None;
                    }

                    // 收集所有其他 Agent 的严格子路径，防止父目录工具（如 ~/.gemini）把子工具（如 Antigravity）占用算成自己的
                    let mut cfg_dirs_to_measure: Vec<PathBuf> = Vec::new();
                    let mut seen_cfg_norms = HashSet::new();
                    for cand in primary_cfg.iter().chain(extra_cfgs.iter()) {
                        let norm = norm_path_str(cand);
                        if seen_cfg_norms.insert(norm) {
                            cfg_dirs_to_measure.push(cand.clone());
                        }
                    }
                    let cfg_norms_for_agent: Vec<String> = cfg_dirs_to_measure
                        .iter()
                        .map(|p| norm_path_str(p))
                        .collect();

                    let mut other_agent_descendants: Vec<PathBuf> = Vec::new();
                    for (other_idx, other_norms) in all_owned_ref.iter().enumerate() {
                        if other_idx == idx {
                            continue;
                        }
                        for other_norm in other_norms {
                            let is_strict_child_of_mine = cfg_norms_for_agent.iter().any(|my| {
                                my != other_norm && path_is_same_or_under_norm(other_norm, my)
                            });
                            if is_strict_child_of_mine {
                                other_agent_descendants.push(PathBuf::from(other_norm));
                            }
                        }
                    }

                    let (safe_cache_bytes, safe_cache_files) =
                        measure_dirs_bytes_cached(&cache_dirs, false, platform, dir_cache);

                    // 若 cache_dirs 与 data_dirs 无交集，直接复用共享 DirMeasureCache（避免与 cache.rs 重复遍历）
                    let data_cache_overlap = !cache_dirs.is_empty()
                        && data_dirs.iter().any(|dd| {
                            let dn = norm_path_str(dd);
                            cache_dirs.iter().any(|cd| {
                                let cn = norm_path_str(cd);
                                path_is_same_or_under_norm(&dn, &cn)
                                    || path_is_same_or_under_norm(&cn, &dn)
                            })
                        });
                    let (protected_data_bytes, protected_data_files) = if !data_cache_overlap {
                        measure_dirs_bytes_cached(&data_dirs, false, platform, dir_cache)
                    } else {
                        measure_dirs_bytes_excluding(&data_dirs, &cache_dirs, false, platform)
                    };

                    let mut core_bytes = 0u64;
                    let mut core_files = 0u64;
                    if !cfg_dirs_to_measure.is_empty() {
                        let excludes: Vec<PathBuf> = cache_dirs
                            .iter()
                            .chain(data_dirs.iter())
                            .chain(other_agent_descendants.iter())
                            .cloned()
                            .collect();
                        let (raw_cfg_bytes, raw_cfg_files) = if excludes.is_empty() {
                            measure_dirs_bytes_cached(
                                &cfg_dirs_to_measure,
                                false,
                                platform,
                                dir_cache,
                            )
                        } else {
                            measure_dirs_bytes_excluding(
                                &cfg_dirs_to_measure,
                                &excludes,
                                false,
                                platform,
                            )
                        };
                        core_bytes = raw_cfg_bytes;
                        core_files = raw_cfg_files;
                    }
                    if let Some(ref exe) = exe_opt {
                        if let Ok(meta) = std::fs::metadata(exe) {
                            core_bytes = core_bytes.saturating_add(meta.len());
                        }
                    }

                    // 若既无主程序也无运行进程，且所有本地目录都是 0 文件空壳，则不误报为残留工具
                    let total_disk_bytes = core_bytes
                        .saturating_add(safe_cache_bytes)
                        .saturating_add(protected_data_bytes);
                    let total_disk_files = core_files
                        .saturating_add(safe_cache_files)
                        .saturating_add(protected_data_files);
                    if exe_opt.is_none()
                        && processes.is_empty()
                        && total_disk_bytes == 0
                        && total_disk_files == 0
                        && mcp_config_file.is_none()
                    {
                        return None;
                    }

                    let run_state = if !processes.is_empty() {
                        ToolRunState::Running
                    } else if exe_opt.is_some() || rule.binaries.is_empty() {
                        ToolRunState::Installed
                    } else {
                        ToolRunState::OrphanResidue
                    };

                    let install_source = exe_opt.as_deref().map(infer_install_source);

                    let mcp_capable = rule.support_level == crate::model::SupportLevel::Full
                        && rule.mcp_schema.is_some()
                        && rule.effective_mcp_config().is_some();
                    let skills_capable = rule.category != "ai_gateway"
                        && rule.id != "shared_agents_skills"
                        && rule.effective_skills_dir().is_some();

                    Some(ScanItem {
                        idx,
                        instance: ToolInstance {
                            tool_id: rule.id.clone(),
                            display_name: rule.display_name.clone(),
                            category: rule.category.clone(),
                            support_level: rule.support_level,
                            run_state,
                            version: None,
                            install_source,
                            executable_path: exe_opt,
                            config_dir: config_dir
                                .or_else(|| skills_dir.clone())
                                .or_else(|| data_dirs.first().cloned()),
                            mcp_capable,
                            skills_capable,
                            disk_usage: DiskUsageBreakdown {
                                core_bytes,
                                safe_cache_bytes,
                                protected_data_bytes,
                            },
                            processes,
                        },
                        primary_cfg_present,
                        host_tools: rule.host_tools.clone(),
                    })
                })
            })
            .collect();

        let mut versions = Vec::with_capacity(ver_handles.len());
        let mut next_cache: Option<VersionCacheMap> = None;
        for h in ver_handles {
            if let Ok((ver, new_entry)) = h.join() {
                versions.push(ver);
                if let Some((k, v)) = new_entry {
                    next_cache
                        .get_or_insert_with(|| version_cache.clone())
                        .insert(k, v);
                }
            } else {
                versions.push(None);
            }
        }
        let items: Vec<ScanItem> = item_handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .collect();
        (versions, items, next_cache)
    });

    if !skip_cache_write {
        if let Some(ref next_cache) = updated_cache {
            save_version_cache(next_cache);
        }
    }

    for item in &mut raw_items {
        item.instance.version = versions.get(item.idx).cloned().flatten();
    }

    // 若扩展型工具（如 Cline）仅存在宿主 IDE 扩展存储且宿主 IDE 已安装/运行，则不误判为孤儿残留
    let active_tool_ids: HashSet<String> = raw_items
        .iter()
        .filter(|item| item.instance.run_state != ToolRunState::OrphanResidue)
        .map(|item| item.instance.tool_id.clone())
        .collect();

    let mut instances = Vec::with_capacity(raw_items.len());
    let mut orphan_tools = Vec::new();
    for mut item in raw_items {
        if item.instance.run_state == ToolRunState::OrphanResidue
            && !item.primary_cfg_present
            && !item.host_tools.is_empty()
            && item
                .host_tools
                .iter()
                .any(|host_id| active_tool_ids.contains(host_id))
        {
            item.instance.run_state = ToolRunState::Installed;
            if item.instance.install_source.is_none() {
                item.instance.install_source = Some("IDE Extension".to_string());
            }
        }

        if item.instance.run_state == ToolRunState::OrphanResidue {
            orphan_tools.push(item.instance.display_name.clone());
        }
        instances.push(item.instance);
    }

    // 运行中工具优先置顶（按活跃内存降序），随后为已安装，最后为孤儿残留
    instances.sort_by(|a, b| {
        let rank = |s: ToolRunState| match s {
            ToolRunState::Running => 0u8,
            ToolRunState::Installed => 1u8,
            ToolRunState::OrphanResidue => 2u8,
        };
        let ra = rank(a.run_state);
        let rb = rank(b.run_state);
        if ra != rb {
            return ra.cmp(&rb);
        }
        let mem_a: u64 = a.processes.iter().map(|p| p.memory_bytes).sum();
        let mem_b: u64 = b.processes.iter().map(|p| p.memory_bytes).sum();
        mem_b.cmp(&mem_a)
    });

    let mut findings = Vec::new();
    if !orphan_tools.is_empty() {
        let joined = orphan_tools.join("、");
        findings.push(Finding {
            id: "finding_agent_orphan_residue".to_string(),
            rule_code: "AGENT_ORPHAN_CONFIG_RESIDUE".to_string(),
            severity: Severity::Info,
            confidence: Confidence::NeedsReview,
            title: format!(
                "发现 {} 个疑似已卸载工具的配置残留目录",
                orphan_tools.len()
            ),
            explanation: "本机仍保留这些工具的配置或数据文件夹，但在 PATH 与常见安装目录中均未发现其主程序。如果确认已不再使用，可在「缓存清理」中核对并安全移入回收站。".to_string(),
            affected_tools: orphan_tools.clone(),
            evidences: vec![Evidence {
                source: "scanner:agent".to_string(),
                summary: format!("涉及工具：{joined}"),
                raw_detail: format!("未检测到主程序但仍存在本地目录的工具：{joined}"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    (instances, findings)
}
