use crate::model::{
    CommandHit, CommandShadow, Confidence, Evidence, Finding, PathHealthReport, Severity,
};
use crate::platform::PlatformAdapter;
use std::collections::HashSet;

const MONITORED_COMMANDS: &[&str] = &[
    "python", "node", "npm", "pnpm", "uv", "git", "claude", "codex", "ollama",
];

fn normalize_dir_key(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    if cfg!(windows) {
        trimmed
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    } else {
        trimmed.trim_end_matches('/').to_string()
    }
}

fn is_windowsapps_zero_byte_stub(path: &std::path::Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if !lower.contains("\\microsoft\\windowsapps\\") && !lower.contains("/microsoft/windowsapps/") {
        return false;
    }
    std::fs::metadata(path)
        .map(|m| m.len() == 0)
        .unwrap_or(false)
}

fn scan_command_shadows(shell_entries: &[String]) -> Vec<CommandShadow> {
    use rayon::prelude::*;
    let exts: Vec<String> = if cfg!(windows) {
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
    let mut unique_dirs: Vec<(usize, std::path::PathBuf)> = Vec::new();
    for dir_raw in shell_entries {
        let cleaned = dir_raw.trim().trim_matches('"').trim();
        if cleaned.is_empty() {
            continue;
        }
        let dir_key = normalize_dir_key(cleaned);
        if seen_dirs.insert(dir_key) {
            unique_dirs.push((unique_dirs.len(), std::path::PathBuf::from(cleaned)));
        }
    }

    // 仅定向探测 9 个受监控高频命令，避免遍历 System32 等数千个无关系统文件
    let per_dir_hits: Vec<(usize, Vec<(&'static str, std::path::PathBuf)>)> = unique_dirs
        .par_iter()
        .map(|(idx, dir)| {
            if !dir.is_dir() {
                return (*idx, Vec::new());
            }
            let mut found = Vec::new();
            for &cmd in MONITORED_COMMANDS {
                if cfg!(windows) {
                    for ext in &exts {
                        let cand = dir.join(format!("{cmd}.{ext}"));
                        if crate::scanner::agent::is_runnable_file(&cand) {
                            found.push((cmd, cand));
                            break;
                        }
                    }
                } else {
                    let cand = dir.join(cmd);
                    if crate::scanner::agent::is_runnable_file(&cand) {
                        found.push((cmd, cand));
                    }
                }
            }
            (*idx, found)
        })
        .collect();

    let mut ordered_hits = per_dir_hits;
    ordered_hits.sort_by_key(|(idx, _)| *idx);

    let mut hits_by_cmd: std::collections::HashMap<&'static str, Vec<CommandHit>> =
        std::collections::HashMap::new();
    for (_, found) in ordered_hits {
        for (cmd, best_path) in found {
            let list = hits_by_cmd.entry(cmd).or_default();
            // 仅当 0 字节 Windows Store 空壳别名排在真实可执行文件之后时跳过，避免误报多版本遮蔽；
            // 若它排在首位（active: true）则确实会劫持命令，必须保留告警。
            if !list.is_empty() && is_windowsapps_zero_byte_stub(&best_path) {
                continue;
            }
            list.push(CommandHit {
                active: list.is_empty(),
                path: best_path,
            });
        }
    }

    let mut shadows = Vec::new();
    for cmd in MONITORED_COMMANDS {
        if let Some(hits) = hits_by_cmd.remove(cmd) {
            if !hits.is_empty() {
                let has_shadowing = hits.len() > 1;
                shadows.push(CommandShadow {
                    command: (*cmd).to_string(),
                    hits,
                    has_shadowing,
                });
            }
        }
    }

    shadows
}

pub fn scan_path(platform: &dyn PlatformAdapter) -> (PathHealthReport, Vec<Finding>) {
    let static_entries = platform.read_static_path().unwrap_or_default();
    let shell_entries = platform.read_shell_path().unwrap_or_default();
    let user_path_is_expand_sz = platform.user_path_is_expand_sz();

    let static_keys: HashSet<String> = static_entries
        .iter()
        .flat_map(|e| {
            [
                normalize_dir_key(&e.raw),
                normalize_dir_key(&e.expanded.to_string_lossy()),
            ]
        })
        .collect();

    let mut dynamic_entries = Vec::new();
    let mut seen_dyn = HashSet::new();
    for entry in &shell_entries {
        let key = normalize_dir_key(entry);
        if !static_keys.contains(&key) && seen_dyn.insert(key) {
            dynamic_entries.push(entry.clone());
        }
    }

    let missing_count = static_entries.iter().filter(|e| !e.exists).count();
    let duplicate_count = static_entries.iter().filter(|e| e.is_duplicate).count();
    let command_shadows = scan_command_shadows(&shell_entries);

    let mut findings = Vec::new();

    if user_path_is_expand_sz == Some(false) {
        findings.push(Finding {
            id: "finding_path_not_expand_sz".to_string(),
            rule_code: "PATH_REG_TYPE_DOWNGRADED".to_string(),
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            title: "用户级 PATH 注册表类型已降级为普通文本 (REG_SZ)".to_string(),
            explanation: "Windows 用户级环境变量 HKCU\\Environment\\Path 应保持为可扩展字符串（REG_EXPAND_SZ）；一旦被第三方安装器改写为 REG_SZ，诸如 %USERPROFILE% 的变量引用将失去展开能力。".to_string(),
            affected_tools: vec!["Windows 用户环境变量".to_string()],
            evidences: vec![Evidence {
                source: "registry:HKCU\\Environment\\Path".to_string(),
                summary: "当前注册表值类型为 REG_SZ（正常应为 REG_EXPAND_SZ）".to_string(),
                raw_detail: "HKCU\\Environment\\Path 类型 != REG_EXPAND_SZ".to_string(),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if missing_count > 0 || duplicate_count > 0 {
        let broken: Vec<String> = static_entries
            .iter()
            .filter(|e| !e.exists)
            .map(|e| e.raw.clone())
            .collect();
        let dups: Vec<String> = static_entries
            .iter()
            .filter(|e| e.is_duplicate)
            .map(|e| e.raw.clone())
            .collect();
        let mut detail_parts = Vec::new();
        if !broken.is_empty() {
            detail_parts.push(format!("失效目录：\n  {}", broken.join("\n  ")));
        }
        if !dups.is_empty() {
            detail_parts.push(format!("重复条目：\n  {}", dups.join("\n  ")));
        }

        findings.push(Finding {
            id: "finding_path_hygiene".to_string(),
            rule_code: "PATH_BROKEN_OR_DUPLICATE".to_string(),
            severity: if missing_count > 0 {
                Severity::Warning
            } else {
                Severity::Info
            },
            confidence: Confidence::Confirmed,
            title: if missing_count > 0 && duplicate_count > 0 {
                format!("PATH 中存在 {missing_count} 条失效目录与 {duplicate_count} 条重复条目")
            } else if missing_count > 0 {
                format!("PATH 中存在 {missing_count} 条已失效的空目录")
            } else {
                format!("PATH 中存在 {duplicate_count} 条重复目录")
            },
            explanation: "已卸载软件残留的空目录或反复追加的重复路径会拉长 PATH 字符串（Windows 对单条环境变量长度有限制），并略微拖慢命令检索速度。".to_string(),
            affected_tools: vec!["系统与用户 PATH".to_string()],
            evidences: vec![Evidence {
                source: "scanner:path".to_string(),
                summary: format!("失效目录 {missing_count} 条 · 重复条目 {duplicate_count} 条"),
                raw_detail: detail_parts.join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    let shadowed_cmds: Vec<&CommandShadow> =
        command_shadows.iter().filter(|s| s.has_shadowing).collect();
    if !shadowed_cmds.is_empty() {
        let names: Vec<String> = shadowed_cmds.iter().map(|s| s.command.clone()).collect();
        let details = shadowed_cmds
            .iter()
            .map(|s| {
                let paths = s
                    .hits
                    .iter()
                    .map(|h| {
                        format!(
                            "{}{}",
                            if h.active {
                                "[当前优先命中] "
                            } else {
                                "[被遮蔽]       "
                            },
                            h.path.display()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n  ");
                format!("{}：\n  {}", s.command, paths)
            })
            .collect::<Vec<_>>()
            .join("\n");

        findings.push(Finding {
            id: "finding_path_command_shadowing".to_string(),
            rule_code: "PATH_COMMAND_SHADOWING".to_string(),
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            title: format!("{} 个常用命令在 PATH 中存在多个版本（存在遮蔽）", shadowed_cmds.len()),
            explanation: "当系统同时安装了同一工具的多个版本（例如系统级与用户级 Python / Node），终端总是执行 PATH 中排在最前的一个。如果当前版本符合预期可忽略；若遇到版本不对，请调整环境变量顺序。".to_string(),
            affected_tools: names.clone(),
            evidences: vec![Evidence {
                source: "scanner:path_shadow".to_string(),
                summary: format!("存在多版本冲突风险的命令：{}", names.join("、")),
                raw_detail: details,
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    (
        PathHealthReport {
            static_entries,
            shell_entries,
            dynamic_entries,
            missing_count,
            duplicate_count,
            user_path_is_expand_sz,
            command_shadows,
        },
        findings,
    )
}
