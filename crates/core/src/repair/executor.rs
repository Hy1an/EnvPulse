use crate::model::{CacheRiskLevel, FileDiff, TargetFingerprint, ToolInstance, ToolRunState};
use crate::platform::PlatformAdapter;
use crate::repair::guard::compute_text_fingerprint;
use crate::repair::snapshot::create_snapshot_with_diffs;
use crate::rules::{expand_path_vars, AgentsRuleSet, CachesRuleSet};
use crate::scanner::agent::scan_agents;
use crate::scanner::cache::{
    is_unsafe_orphan_dir, measure_dirs_bytes, norm_path_str, path_is_same_or_under_norm,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use sysinfo::{Pid, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanFailureItem {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanCacheReport {
    pub snapshot_id: String,
    pub cleaned_ids: Vec<String>,
    pub freed_bytes: u64,
    pub failed_items: Vec<CleanFailureItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachePreviewPathEntry {
    pub path: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachePreviewItem {
    pub id: String,
    pub display_name: String,
    pub risk_level: CacheRiskLevel,
    pub hardlink_deduped: bool,
    pub total_bytes: u64,
    pub total_files: u64,
    pub paths: Vec<CachePreviewPathEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheCleanPreviewReport {
    pub items: Vec<CachePreviewItem>,
    pub skipped_items: Vec<CleanFailureItem>,
    pub estimated_free_bytes: u64,
    pub total_files: u64,
    pub total_paths: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminateProcessReport {
    pub terminated_pids: Vec<u32>,
    pub message: String,
}

const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "idle",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskmgr.exe",
    "ctfmon.exe",
    "systemd",
    "init",
    "kthreadd",
    "dbus-daemon",
    "sshd",
];

fn is_protected_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    PROTECTED_PROCESS_NAMES.iter().any(|p| lower == *p)
}

struct ResolvedCacheTarget {
    id: String,
    display_name: String,
    risk: CacheRiskLevel,
    hardlink_heavy: bool,
    dirs: Vec<PathBuf>,
}

struct ProtectionNorms {
    protected_norms: Vec<String>,
    agent_data_norms: Vec<String>,
    all_agent_owned_norms: Vec<String>,
}

impl ProtectionNorms {
    fn from_rules(cache_rules: &CachesRuleSet, agent_rules: &AgentsRuleSet) -> Self {
        let protected_norms = cache_rules
            .cache_target
            .iter()
            .filter(|t| {
                matches!(
                    t.risk_level,
                    CacheRiskLevel::ProtectedAsset | CacheRiskLevel::Restricted
                )
            })
            .flat_map(|t| {
                t.current_dirs()
                    .iter()
                    .map(|d| norm_path_str(&expand_path_vars(d)))
            })
            .collect();

        let agent_data_norms = agent_rules
            .agent
            .iter()
            .flat_map(|ag| ag.effective_data_dirs())
            .map(|d| norm_path_str(&d))
            .collect();

        let all_agent_owned_norms = agent_rules
            .agent
            .iter()
            .flat_map(|ag| ag.declared_owned_paths())
            .map(|d| norm_path_str(&d))
            .collect();

        Self {
            protected_norms,
            agent_data_norms,
            all_agent_owned_norms,
        }
    }

    fn check_dir_block_reason(
        &self,
        dir: &std::path::Path,
        risk: CacheRiskLevel,
    ) -> Option<String> {
        let dir_norm = norm_path_str(dir);
        let canonical_norm = fs::canonicalize(dir)
            .ok()
            .map(|c| norm_path_str(&c))
            .unwrap_or_else(|| dir_norm.clone());

        let overlaps_protected = self.protected_norms.iter().any(|prot| {
            path_is_same_or_under_norm(&dir_norm, prot)
                || path_is_same_or_under_norm(prot, &dir_norm)
                || path_is_same_or_under_norm(&canonical_norm, prot)
                || path_is_same_or_under_norm(prot, &canonical_norm)
        });
        if overlaps_protected {
            return Some("路径与受保护资产目录重叠，已安全跳过".to_string());
        }

        let overlaps_agent_data = self.agent_data_norms.iter().any(|dnorm| {
            dir_norm == *dnorm
                || canonical_norm == *dnorm
                || path_is_same_or_under_norm(dnorm, &dir_norm)
                || path_is_same_or_under_norm(dnorm, &canonical_norm)
                || (risk != CacheRiskLevel::SafeCache
                    && (path_is_same_or_under_norm(&dir_norm, dnorm)
                        || path_is_same_or_under_norm(&canonical_norm, dnorm)))
        });
        let encloses_agent_owned = self.all_agent_owned_norms.iter().any(|owned| {
            dir_norm == *owned
                || canonical_norm == *owned
                || path_is_same_or_under_norm(owned, &dir_norm)
                || path_is_same_or_under_norm(owned, &canonical_norm)
        });
        if overlaps_agent_data || encloses_agent_owned {
            return Some("路径包含工具受保护数据或配置目录，已安全跳过".to_string());
        }
        None
    }
}

fn resolve_cache_targets(
    ids: &[String],
    cache_rules: &CachesRuleSet,
    agent_rules: &AgentsRuleSet,
    platform: &dyn PlatformAdapter,
) -> Result<(Vec<ResolvedCacheTarget>, Vec<CleanFailureItem>)> {
    let mut resolved_targets: Vec<ResolvedCacheTarget> = Vec::new();
    let mut failed_items: Vec<CleanFailureItem> = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_dir_norms = HashSet::new();
    let mut scanned_tools: Option<Vec<ToolInstance>> = None;

    for id in ids {
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        if let Some(rule) = cache_rules.cache_target.iter().find(|t| t.id == *id) {
            if matches!(
                rule.risk_level,
                CacheRiskLevel::ProtectedAsset | CacheRiskLevel::Restricted
            ) {
                anyhow::bail!("安全拦截：受保护资产「{}」禁止清理", rule.display_name);
            }
            let mut dirs = Vec::new();
            for d in rule.current_dirs() {
                let p = expand_path_vars(d);
                if p.exists() {
                    let norm = norm_path_str(&p);
                    if seen_dir_norms.insert(norm) {
                        dirs.push(p);
                    }
                }
            }
            resolved_targets.push(ResolvedCacheTarget {
                id: id.clone(),
                display_name: rule.display_name.clone(),
                risk: rule.risk_level,
                hardlink_heavy: rule.hardlink_heavy,
                dirs,
            });
            continue;
        }

        if let Some(agent_id) = id.strip_prefix("orphan_") {
            if let Some(agent) = agent_rules.agent.iter().find(|a| a.id == agent_id) {
                if agent.allow_orphan_cleanup == Some(false) {
                    anyhow::bail!(
                        "安全拦截：「{}」配置目录属于多工具共享根目录，禁止作为孤儿残留整体清理",
                        agent.display_name
                    );
                }
                let tools =
                    scanned_tools.get_or_insert_with(|| scan_agents(agent_rules, platform).0);
                let live_tool = tools.iter().find(|t| t.tool_id == agent_id);
                let is_confirmed_orphan =
                    live_tool.is_some_and(|t| t.run_state == ToolRunState::OrphanResidue);
                if !is_confirmed_orphan {
                    anyhow::bail!(
                        "安全拦截：目标「{}」当前并非孤儿残留状态，禁止清理其配置目录",
                        agent.display_name
                    );
                }
                if let Some(p) = agent.effective_config_dir() {
                    if p.exists() && agent.config_dir_matches_markers(&p) {
                        if is_unsafe_orphan_dir(&p, agent_id, cache_rules, Some(agent_rules)) {
                            anyhow::bail!(
                                "安全拦截：「{}」目录包含受保护资产或其他工具路径（{}），禁止整目录清理",
                                agent.display_name,
                                p.display()
                            );
                        }
                        let mut dirs = Vec::new();
                        let norm = norm_path_str(&p);
                        if seen_dir_norms.insert(norm) {
                            dirs.push(p);
                        }
                        resolved_targets.push(ResolvedCacheTarget {
                            id: id.clone(),
                            display_name: format!("{} 疑似卸载残留目录", agent.display_name),
                            risk: CacheRiskLevel::OrphanResidue,
                            hardlink_heavy: false,
                            dirs,
                        });
                        continue;
                    }
                }
            }
        }

        failed_items.push(CleanFailureItem {
            path: id.clone(),
            reason: "未在内置规则中找到对应缓存项".to_string(),
        });
    }

    Ok((resolved_targets, failed_items))
}

/// 只读预览缓存清理清单（Dry-Run）：
/// 严格执行与 `clean_cache_items` 相同的安全保护校验，列出准确目录路径与预计释放空间，绝不写入或删除任何文件。
pub fn preview_cache_clean(
    ids: &[String],
    cache_rules: &CachesRuleSet,
    agent_rules: &AgentsRuleSet,
    platform: &dyn PlatformAdapter,
) -> Result<CacheCleanPreviewReport> {
    let (resolved_targets, skipped_items) =
        resolve_cache_targets(ids, cache_rules, agent_rules, platform)?;
    let norms = ProtectionNorms::from_rules(cache_rules, agent_rules);

    let mut items = Vec::new();
    let mut estimated_free_bytes = 0u64;
    let mut total_files = 0u64;
    let mut total_paths = 0usize;

    for target in resolved_targets {
        let mut path_entries = Vec::new();
        let mut item_bytes = 0u64;
        let mut item_files = 0u64;

        for dir in target.dirs {
            if let Some(reason) = norms.check_dir_block_reason(&dir, target.risk) {
                path_entries.push(CachePreviewPathEntry {
                    path: dir.display().to_string(),
                    size_bytes: 0,
                    file_count: 0,
                    blocked_reason: Some(reason),
                });
                continue;
            }
            let (bytes, files) =
                measure_dirs_bytes(std::slice::from_ref(&dir), target.hardlink_heavy, platform);
            item_bytes = item_bytes.saturating_add(bytes);
            item_files = item_files.saturating_add(files);
            total_paths += 1;
            path_entries.push(CachePreviewPathEntry {
                path: dir.display().to_string(),
                size_bytes: bytes,
                file_count: files,
                blocked_reason: None,
            });
        }

        estimated_free_bytes = estimated_free_bytes.saturating_add(item_bytes);
        total_files = total_files.saturating_add(item_files);
        items.push(CachePreviewItem {
            id: target.id,
            display_name: target.display_name,
            risk_level: target.risk,
            hardlink_deduped: target.hardlink_heavy,
            total_bytes: item_bytes,
            total_files: item_files,
            paths: path_entries,
        });
    }

    Ok(CacheCleanPreviewReport {
        items,
        skipped_items,
        estimated_free_bytes,
        total_files,
        total_paths,
    })
}

/// 按缓存规则 ID 安全移入回收站/隔离区：
/// 1. 后端强制二次校验风险等级，拒绝任何 ProtectedAsset / Restricted
/// 2. 孤儿 ID 强制通过实时扫盘确认为 OrphanResidue 且限定 config_dir，保护 agent data_dirs
/// 3. 优先整目录移入回收站；若整目录因局部占用失败，则按顶层子项批量调用安全移入并跳过占用文件
/// 4. 写入「操作审计记录」留痕
pub fn clean_cache_items(
    ids: &[String],
    cache_rules: &CachesRuleSet,
    agent_rules: &AgentsRuleSet,
    platform: &dyn PlatformAdapter,
) -> Result<CleanCacheReport> {
    let (resolved_targets, mut failed_items) =
        resolve_cache_targets(ids, cache_rules, agent_rules, platform)?;
    let norms = ProtectionNorms::from_rules(cache_rules, agent_rules);

    let mut freed_bytes = 0u64;
    let mut cleaned_ids = Vec::new();
    let mut moved_paths_log = Vec::new();
    let mut fps: Vec<TargetFingerprint> = Vec::new();

    for target in resolved_targets {
        let id = target.id;
        let risk = target.risk;
        let hardlink_heavy = target.hardlink_heavy;
        let mut id_moved_any = false;
        for dir in target.dirs {
            if let Some(reason) = norms.check_dir_block_reason(&dir, risk) {
                failed_items.push(CleanFailureItem {
                    path: dir.display().to_string(),
                    reason,
                });
                continue;
            }

            let (bytes, _files) =
                measure_dirs_bytes(std::slice::from_ref(&dir), hardlink_heavy, platform);
            fps.push(compute_text_fingerprint(
                format!("trash://{}", dir.display()),
                &format!("{bytes}"),
            ));

            // 1. 优先尝试整目录一次移入回收站，避免万级文件卡顿
            let is_reparse_or_symlink = fs::symlink_metadata(&dir)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
                || platform.read_skill_link_target(&dir).is_some();
            match platform.move_to_safe_trash(&dir) {
                Ok(quarantine_opt) => {
                    freed_bytes += bytes;
                    id_moved_any = true;
                    let note = match quarantine_opt {
                        Some(q) => format!("{} -> 隔离区 {}", dir.display(), q.display()),
                        None => format!("{} -> 系统回收站", dir.display()),
                    };
                    moved_paths_log.push(note);
                }
                Err(top_err) => {
                    // 若目标本身是符号链接/Junction，严禁穿透目录展开其子项清理
                    if is_reparse_or_symlink {
                        failed_items.push(CleanFailureItem {
                            path: dir.display().to_string(),
                            reason: format!("链接目录清理失败（禁止穿透子项）: {top_err}"),
                        });
                        continue;
                    }
                    // 2. 若因目录下某个子文件被占用导致整目录失败，按顶层子项批量移入安全位置并跳过占用项
                    if let Ok(rd) = fs::read_dir(&dir) {
                        let children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                        if children.is_empty() {
                            failed_items.push(CleanFailureItem {
                                path: dir.display().to_string(),
                                reason: format!("文件被占用或无权移动: {top_err}"),
                            });
                            continue;
                        }

                        if platform.move_many_to_safe_trash(&children).is_ok() {
                            freed_bytes += bytes;
                            id_moved_any = true;
                            moved_paths_log.push(format!(
                                "{} (批量清理 {} 个子项 -> 系统回收站/隔离区)",
                                dir.display(),
                                children.len()
                            ));
                        } else {
                            let mut sub_freed = 0u64;
                            let mut sub_moved_count = 0usize;
                            for child in children {
                                let (cb, _) = if child.is_dir() {
                                    measure_dirs_bytes(
                                        std::slice::from_ref(&child),
                                        false,
                                        platform,
                                    )
                                } else {
                                    (fs::metadata(&child).map(|m| m.len()).unwrap_or(0), 1)
                                };
                                match platform.move_to_safe_trash(&child) {
                                    Ok(_) => {
                                        sub_freed += cb;
                                        sub_moved_count += 1;
                                        id_moved_any = true;
                                    }
                                    Err(ce) => {
                                        failed_items.push(CleanFailureItem {
                                            path: child.display().to_string(),
                                            reason: format!("正被其他进程占用或受限: {ce}"),
                                        });
                                    }
                                }
                            }
                            if sub_moved_count > 0 {
                                freed_bytes += sub_freed;
                                moved_paths_log.push(format!(
                                    "{} (部分移入回收站 {} 项，跳过被占用项)",
                                    dir.display(),
                                    sub_moved_count
                                ));
                            }
                        }
                    } else {
                        failed_items.push(CleanFailureItem {
                            path: dir.display().to_string(),
                            reason: format!("文件被占用或无法读取: {top_err}"),
                        });
                    }
                }
            }
        }
        if id_moved_any {
            cleaned_ids.push(id);
        }
    }

    let snapshot_id = if !moved_paths_log.is_empty() {
        let diff = FileDiff {
            target_uri: "trash://safe-cleanup".to_string(),
            value_kind_hint: Some("系统回收站 / 隔离区".to_string()),
            before: moved_paths_log.join("\n"),
            after: String::new(),
            existed: Some(true),
        };
        let receipt = create_snapshot_with_diffs(
            "cache_trash",
            &format!(
                "安全清理 {} 项缓存（释放 {:.1} MB）",
                cleaned_ids.len(),
                freed_bytes as f64 / (1024.0 * 1024.0)
            ),
            fps,
            &[],
            &[diff],
        )?;
        receipt.snapshot_id().to_string()
    } else {
        String::new()
    };

    Ok(CleanCacheReport {
        snapshot_id,
        cleaned_ids,
        freed_bytes,
        failed_items,
    })
}

/// 安全终止进程：
/// 1. 拦截 PID <= 4、EnvPulse 自身与祖先进程、以及系统核心进程
/// 2. 校验 PID、进程名及可选 start_time 一致，防止 PID 复用误杀
/// 3. 按需递归终止派生子进程树（仅终止启动时间 >= 父进程的后代，叶节点先杀）并记录审计快照
pub fn terminate_process(
    pid: u32,
    expected_name: &str,
    include_children: bool,
) -> Result<TerminateProcessReport> {
    terminate_process_checked(pid, expected_name, None, include_children)
}

pub fn terminate_process_checked(
    pid: u32,
    expected_name: &str,
    expected_start_time: Option<u64>,
    include_children: bool,
) -> Result<TerminateProcessReport> {
    if pid <= 4 {
        anyhow::bail!("安全拦截：禁止终止内核或系统保留进程 (PID {pid})");
    }
    if pid == std::process::id() {
        anyhow::bail!("安全拦截：禁止终止 EnvPulse 自身进程 (PID {pid})");
    }
    if is_protected_process_name(expected_name) {
        anyhow::bail!("安全拦截：禁止终止系统核心进程「{expected_name}」");
    }

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut self_ancestors = HashSet::new();
    let mut cur_self = Some(Pid::from_u32(std::process::id()));
    while let Some(p) = cur_self {
        if !self_ancestors.insert(p) {
            break;
        }
        cur_self = sys.process(p).and_then(|pr| pr.parent());
    }

    let target_pid = Pid::from_u32(pid);
    if self_ancestors.contains(&target_pid) {
        anyhow::bail!("安全拦截：禁止终止 EnvPulse 自身及其祖先进程 (PID {pid})");
    }

    let Some(proc_info) = sys.process(target_pid) else {
        anyhow::bail!("进程 PID {pid} 已不存在");
    };

    let actual_name = proc_info.name().to_string_lossy().to_string();
    if is_protected_process_name(&actual_name) {
        anyhow::bail!("安全拦截：PID {pid} 为系统核心进程「{actual_name}」，禁止终止");
    }
    if !actual_name.eq_ignore_ascii_case(expected_name.trim()) {
        anyhow::bail!(
            "PID 复用保护拦截：PID {pid} 当前为「{actual_name}」，与预期「{expected_name}」不一致"
        );
    }
    if let Some(exp_st) = expected_start_time {
        if proc_info.start_time() != exp_st {
            anyhow::bail!(
                "PID 复用保护拦截：PID {pid} 启动时间戳与扫描期不一致（可能已被系统复用）"
            );
        }
    }

    let mut terminated_pids = Vec::new();
    if include_children {
        let mut descendants: Vec<(Pid, usize)> = Vec::new();
        let mut visited: HashSet<Pid> = HashSet::new();
        visited.insert(target_pid);
        let mut queue: VecDeque<(Pid, u64, usize)> = VecDeque::new();
        queue.push_back((target_pid, proc_info.start_time(), 0));

        while let Some((parent_pid, parent_start, depth)) = queue.pop_front() {
            for (cpid, cproc) in sys.processes() {
                if cproc.parent() == Some(parent_pid) && !visited.contains(cpid) {
                    let c_u32 = cpid.as_u32();
                    let cname = cproc.name().to_string_lossy();
                    if c_u32 <= 4
                        || self_ancestors.contains(cpid)
                        || is_protected_process_name(&cname)
                        || cproc.start_time() < parent_start
                    {
                        continue;
                    }
                    visited.insert(*cpid);
                    let child_depth = depth + 1;
                    descendants.push((*cpid, child_depth));
                    queue.push_back((*cpid, cproc.start_time(), child_depth));
                }
            }
        }

        // 先终止最深层子进程，再逐级向上
        descendants.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (cpid, _) in descendants {
            if let Some(cp) = sys.process(cpid) {
                if cp.kill() {
                    terminated_pids.push(cpid.as_u32());
                }
            }
        }
    }

    let target_killed = proc_info.kill();
    if target_killed {
        terminated_pids.push(pid);
    }

    if !terminated_pids.is_empty() {
        let desc = if target_killed {
            format!(
                "终止进程 {actual_name} (PID {pid}) 等 {} 个进程",
                terminated_pids.len()
            )
        } else {
            format!(
                "部分终止 {actual_name} (PID {pid}) 的 {} 个子进程（主进程终止失败）",
                terminated_pids.len()
            )
        };
        let _ = create_snapshot_with_diffs(
            "process_terminate",
            &desc,
            vec![compute_text_fingerprint(
                format!("proc://{pid}/{actual_name}"),
                &format!("{terminated_pids:?}"),
            )],
            &[],
            &[],
        );
    }

    if !target_killed {
        anyhow::bail!("终止进程 {actual_name} (PID {pid}) 失败，请检查权限或进程状态");
    }

    Ok(TerminateProcessReport {
        message: format!(
            "已安全终止 {actual_name} (PID {pid}) 等 {} 个进程",
            terminated_pids.len()
        ),
        terminated_pids,
    })
}
