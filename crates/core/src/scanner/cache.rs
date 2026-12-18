use crate::model::{
    CacheHealthReport, CacheItemReport, CacheRiskLevel, Confidence, Evidence, Finding, Severity,
};
use crate::platform::PlatformAdapter;
use crate::rules::{expand_path_vars, AgentsRuleSet, CachesRuleSet};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

enum CacheEntry {
    InProgress(Arc<(Mutex<bool>, Condvar)>),
    Ready((u64, u64)),
}

struct InProgressGuard<'a> {
    inner: &'a Mutex<HashMap<(PathBuf, bool), CacheEntry>>,
    key: (PathBuf, bool),
    notify: Arc<(Mutex<bool>, Condvar)>,
    completed: bool,
}

impl Drop for InProgressGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            if let Ok(mut guard) = self.inner.lock() {
                if matches!(guard.get(&self.key), Some(CacheEntry::InProgress(_))) {
                    guard.remove(&self.key);
                }
            }
            let (lock, cvar) = &*self.notify;
            if let Ok(mut done) = lock.lock() {
                *done = true;
                cvar.notify_all();
            }
        }
    }
}

/// 单次扫描周期内共享的目录大小与文件数缓存（支持 Single-Flight 去重，并发扫描不重复遍历）
#[derive(Default)]
pub struct DirMeasureCache {
    inner: Mutex<HashMap<(PathBuf, bool), CacheEntry>>,
}

impl DirMeasureCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn normalize_key(dir: &Path, hardlink_heavy: bool) -> (PathBuf, bool) {
        let s = dir.to_string_lossy();
        let norm = if cfg!(windows) {
            s.replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        } else {
            s.trim_end_matches('/').to_string()
        };
        (PathBuf::from(norm), hardlink_heavy)
    }

    pub fn get_or_measure<F>(&self, dir: &Path, hardlink_heavy: bool, compute: F) -> (u64, u64)
    where
        F: FnOnce() -> (u64, u64),
    {
        let key = Self::normalize_key(dir, hardlink_heavy);
        let notify = loop {
            let wait_pair = {
                let Ok(mut guard) = self.inner.lock() else {
                    return compute();
                };
                match guard.get(&key) {
                    Some(CacheEntry::Ready(stats)) => return *stats,
                    Some(CacheEntry::InProgress(pair)) => Some(Arc::clone(pair)),
                    None => {
                        let pair = Arc::new((Mutex::new(false), Condvar::new()));
                        guard.insert(key.clone(), CacheEntry::InProgress(pair.clone()));
                        break pair;
                    }
                }
            };
            if let Some(pair) = wait_pair {
                let (lock, cvar) = &*pair;
                if let Ok(mut done) = lock.lock() {
                    while !*done {
                        let Ok(g) = cvar.wait(done) else {
                            break;
                        };
                        done = g;
                    }
                }
            }
        };

        let mut panic_guard = InProgressGuard {
            inner: &self.inner,
            key: key.clone(),
            notify: Arc::clone(&notify),
            completed: false,
        };
        let stats = compute();
        if let Ok(mut guard) = self.inner.lock() {
            guard.insert(key, CacheEntry::Ready(stats));
        }
        let (lock, cvar) = &*notify;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cvar.notify_all();
        }
        panic_guard.completed = true;
        stats
    }
}

pub fn norm_path_str(p: &Path) -> String {
    use std::path::Component;
    let raw = p.to_string_lossy();
    let cleaned = if cfg!(windows) {
        raw.strip_prefix(r"\\?\").unwrap_or(&raw).replace('/', "\\")
    } else {
        raw.to_string()
    };

    // 词法级折叠 `.` 与 `..`，防止 `a/b/../c` 绕过前缀包含判定
    let mut stack: Vec<String> = Vec::new();
    let mut prefix_str: Option<String> = None;
    let mut has_root = false;
    for comp in Path::new(&cleaned).components() {
        match comp {
            Component::Prefix(pr) => {
                prefix_str = Some(pr.as_os_str().to_string_lossy().to_string());
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !stack.is_empty() && stack.last().is_some_and(|s| s != "..") {
                    stack.pop();
                } else if !has_root {
                    stack.push("..".to_string());
                }
            }
            Component::Normal(seg) => {
                stack.push(seg.to_string_lossy().to_string());
            }
        }
    }

    let sep = if cfg!(windows) { '\\' } else { '/' };
    let mut out = String::new();
    if let Some(pr) = prefix_str {
        out.push_str(&pr);
    }
    if has_root {
        out.push(sep);
    }
    for (idx, seg) in stack.iter().enumerate() {
        if idx > 0 {
            out.push(sep);
        }
        out.push_str(seg);
    }

    let base = if cfg!(windows) {
        out.to_ascii_lowercase()
    } else {
        out
    };
    let trimmed = base.trim_end_matches(sep);
    if trimmed.is_empty() && !base.is_empty() {
        sep.to_string()
    } else {
        trimmed.to_string()
    }
}

/// 剪枝嵌套路径：去除重复项及已被祖先目录包含的后代目录，防止空间统计重复叠加
pub fn prune_nested_dirs(dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut pairs: Vec<(String, PathBuf)> = Vec::with_capacity(dirs.len());
    for d in dirs {
        let norm = norm_path_str(&d);
        if !norm.is_empty() {
            pairs.push((norm, d));
        }
    }
    pairs.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
    let mut kept_norms: Vec<String> = Vec::new();
    let mut kept_paths: Vec<PathBuf> = Vec::new();
    for (norm, path) in pairs {
        if kept_norms
            .iter()
            .any(|anc| path_is_same_or_under_norm(&norm, anc))
        {
            continue;
        }
        kept_norms.push(norm);
        kept_paths.push(path);
    }
    kept_paths
}

pub fn path_is_same_or_under_norm(child_norm: &str, parent_norm: &str) -> bool {
    if child_norm == parent_norm {
        return true;
    }
    let sep = if cfg!(windows) { '\\' } else { '/' };
    if let Some(rest) = child_norm.strip_prefix(parent_norm) {
        return parent_norm.ends_with(sep) || rest.starts_with(sep);
    }
    false
}

pub fn measure_dirs_bytes(
    dirs: &[PathBuf],
    hardlink_heavy: bool,
    platform: &dyn PlatformAdapter,
) -> (u64, u64) {
    measure_dirs_bytes_excluding(dirs, &[], hardlink_heavy, platform)
}

pub fn measure_dirs_bytes_cached(
    dirs: &[PathBuf],
    hardlink_heavy: bool,
    platform: &dyn PlatformAdapter,
    cache: &DirMeasureCache,
) -> (u64, u64) {
    if dirs.is_empty() {
        return (0, 0);
    }
    let dirs = prune_nested_dirs(dirs.to_vec());
    if dirs.is_empty() {
        return (0, 0);
    }

    // 非硬链接密集目录可直接逐个命中单目录缓存并并行累加，彻底避免重复遍历
    if !hardlink_heavy || dirs.len() == 1 {
        let (total_bytes, total_files) = dirs
            .par_iter()
            .filter(|d| d.exists())
            .map(|d| {
                cache.get_or_measure(d, hardlink_heavy, || {
                    measure_dirs_bytes_excluding(
                        std::slice::from_ref(d),
                        &[],
                        hardlink_heavy,
                        platform,
                    )
                })
            })
            .reduce(
                || (0, 0),
                |(a, b), (c, d)| (a.saturating_add(c), b.saturating_add(d)),
            );
        return (total_bytes, total_files);
    }

    measure_dirs_bytes_excluding(&dirs, &[], true, platform)
}

fn walk_dir_fast_bytes(
    dir: &Path,
    exclude_norms: &[String],
    platform: &dyn PlatformAdapter,
) -> (u64, u64) {
    if !exclude_norms.is_empty() {
        let dn = norm_path_str(dir);
        if exclude_norms
            .iter()
            .any(|ex| path_is_same_or_under_norm(&dn, ex))
        {
            return (0, 0);
        }
    }
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!("walk_dir_fast_bytes read_dir failed {}: {e}", dir.display());
            return (0, 0);
        }
    };
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut bytes = 0u64;
    let mut files = 0u64;
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if platform.is_metadata_cloud_placeholder(&meta) {
            continue;
        }
        if ft.is_dir() {
            let p = entry.path();
            if exclude_norms.is_empty() {
                subdirs.push(p);
            } else {
                let pn = norm_path_str(&p);
                if !exclude_norms
                    .iter()
                    .any(|ex| path_is_same_or_under_norm(&pn, ex))
                {
                    subdirs.push(p);
                }
            }
        } else if ft.is_file() {
            bytes = bytes.saturating_add(meta.len());
            files = files.saturating_add(1);
        }
    }
    if subdirs.is_empty() {
        return (bytes, files);
    }
    let (sub_bytes, sub_files) = subdirs
        .par_iter()
        .map(|sd| walk_dir_fast_bytes(sd, exclude_norms, platform))
        .reduce(
            || (0, 0),
            |(a, b), (c, d)| (a.saturating_add(c), b.saturating_add(d)),
        );
    (
        bytes.saturating_add(sub_bytes),
        files.saturating_add(sub_files),
    )
}

fn walk_dir_fast_candidates(
    dir: &Path,
    exclude_norms: &[String],
    platform: &dyn PlatformAdapter,
) -> Vec<(PathBuf, u64)> {
    if !exclude_norms.is_empty() {
        let dn = norm_path_str(dir);
        if exclude_norms
            .iter()
            .any(|ex| path_is_same_or_under_norm(&dn, ex))
        {
            return Vec::new();
        }
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if platform.is_metadata_cloud_placeholder(&meta) {
            continue;
        }
        if ft.is_dir() {
            let p = entry.path();
            if exclude_norms.is_empty() {
                subdirs.push(p);
            } else {
                let pn = norm_path_str(&p);
                if !exclude_norms
                    .iter()
                    .any(|ex| path_is_same_or_under_norm(&pn, ex))
                {
                    subdirs.push(p);
                }
            }
        } else if ft.is_file() {
            files.push((entry.path(), meta.len()));
        }
    }
    if !subdirs.is_empty() {
        let sub_lists: Vec<Vec<(PathBuf, u64)>> = subdirs
            .par_iter()
            .map(|sd| walk_dir_fast_candidates(sd, exclude_norms, platform))
            .collect();
        for mut sl in sub_lists {
            files.append(&mut sl);
        }
    }
    files
}

pub fn measure_dirs_bytes_excluding(
    dirs: &[PathBuf],
    exclude_dirs: &[PathBuf],
    hardlink_heavy: bool,
    platform: &dyn PlatformAdapter,
) -> (u64, u64) {
    let exclude_norms: Vec<String> = exclude_dirs.iter().map(|p| norm_path_str(p)).collect();
    let mut valid_roots: Vec<PathBuf> = Vec::new();

    for dir in prune_nested_dirs(dirs.to_vec()) {
        let dir_norm = norm_path_str(&dir);
        if exclude_norms
            .iter()
            .any(|ex| path_is_same_or_under_norm(&dir_norm, ex))
        {
            continue;
        }
        let Ok(root_meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if root_meta.file_type().is_symlink()
            || platform.read_skill_link_target(&dir).is_some()
            || platform.is_metadata_cloud_placeholder(&root_meta)
        {
            continue;
        }
        if !dir.is_dir() {
            continue;
        }
        valid_roots.push(dir.clone());
    }

    if valid_roots.is_empty() {
        return (0, 0);
    }

    if !hardlink_heavy {
        return valid_roots
            .par_iter()
            .map(|root| walk_dir_fast_bytes(root, &exclude_norms, platform))
            .reduce(
                || (0, 0),
                |(a, b), (c, d)| (a.saturating_add(c), b.saturating_add(d)),
            );
    }

    // 优先走平台级无句柄目录元数据通道（如 Windows FileIdBothDirectoryInfo）
    let mut total_bytes = 0u64;
    let mut file_count = 0u64;
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut fallback_roots: Vec<PathBuf> = Vec::new();

    type FastHardlinkEntries = Option<Vec<(u64, u64, u64)>>;
    let fast_results: Vec<(PathBuf, FastHardlinkEntries)> = valid_roots
        .par_iter()
        .map(|root| {
            (
                root.clone(),
                platform.collect_hardlink_entries_fast(root, &exclude_norms),
            )
        })
        .collect();

    for (root, res_opt) in fast_results {
        match res_opt {
            Some(entries) => {
                for (vol, fid, len) in entries {
                    if !seen_inodes.insert((vol, fid)) {
                        continue;
                    }
                    total_bytes = total_bytes.saturating_add(len);
                    file_count = file_count.saturating_add(1);
                }
            }
            None => fallback_roots.push(root),
        }
    }

    if !fallback_roots.is_empty() {
        let candidates: Vec<(PathBuf, u64)> = fallback_roots
            .par_iter()
            .flat_map(|root| walk_dir_fast_candidates(root, &exclude_norms, platform))
            .collect();
        let mut size_counts: HashMap<u64, usize> = HashMap::with_capacity(candidates.len());
        for &(_, len) in &candidates {
            *size_counts.entry(len).or_insert(0) += 1;
        }
        let mut dup_candidates = Vec::new();
        for (path, len) in candidates {
            // 仅出现 1 次的文件大小不可能与当前集合内任何其他文件互为硬链接，免打开句柄
            if size_counts.get(&len).copied().unwrap_or(0) <= 1 {
                total_bytes = total_bytes.saturating_add(len);
                file_count = file_count.saturating_add(1);
            } else {
                dup_candidates.push((path, len));
            }
        }
        if !dup_candidates.is_empty() {
            let resolved: Vec<(Option<(u64, u64)>, u64)> = dup_candidates
                .par_iter()
                .map(|(path, len)| (platform.file_unique_id(path).ok(), *len))
                .collect();
            for (uid_opt, len) in resolved {
                if let Some(uid) = uid_opt {
                    if !seen_inodes.insert(uid) {
                        continue;
                    }
                }
                total_bytes = total_bytes.saturating_add(len);
                file_count = file_count.saturating_add(1);
            }
        }
    }

    (total_bytes, file_count)
}

pub fn is_unsafe_orphan_dir(
    dir: &Path,
    owner_tool_id: &str,
    cache_rules: &CachesRuleSet,
    agent_rules: Option<&AgentsRuleSet>,
) -> bool {
    let dir_norm = norm_path_str(dir);

    for target in &cache_rules.cache_target {
        if matches!(
            target.risk_level,
            CacheRiskLevel::ProtectedAsset | CacheRiskLevel::Restricted
        ) {
            for raw in target.current_dirs() {
                let p_norm = norm_path_str(&expand_path_vars(raw));
                if path_is_same_or_under_norm(&dir_norm, &p_norm)
                    || path_is_same_or_under_norm(&p_norm, &dir_norm)
                {
                    return true;
                }
            }
        }
    }

    if let Some(agents) = agent_rules {
        if let Some(owner) = agents.agent.iter().find(|a| a.id == owner_tool_id) {
            if owner.allow_orphan_cleanup == Some(false) {
                return true;
            }
            for d in owner.effective_data_dirs() {
                let d_norm = norm_path_str(&d);
                if path_is_same_or_under_norm(&dir_norm, &d_norm)
                    || path_is_same_or_under_norm(&d_norm, &dir_norm)
                {
                    return true;
                }
            }
        }

        for other in &agents.agent {
            if other.id == owner_tool_id {
                continue;
            }
            for p in other.declared_owned_paths() {
                let p_norm = norm_path_str(&p);
                // 只要目标目录与任何其他工具的声明路径相同或包含其他工具的子路径（哪怕子目录尚未建全），一律禁止整目录清理
                if dir_norm == p_norm || path_is_same_or_under_norm(&p_norm, &dir_norm) {
                    return true;
                }
            }
        }
    }

    false
}

pub fn scan_caches(
    rules: &CachesRuleSet,
    tools: &[crate::model::ToolInstance],
    platform: &dyn PlatformAdapter,
) -> (CacheHealthReport, Vec<Finding>) {
    let dir_cache = DirMeasureCache::new();
    scan_caches_with_agent_rules(rules, None, tools, platform, &dir_cache)
}

pub fn scan_caches_with_cache(
    rules: &CachesRuleSet,
    tools: &[crate::model::ToolInstance],
    platform: &dyn PlatformAdapter,
    dir_cache: &DirMeasureCache,
) -> (CacheHealthReport, Vec<Finding>) {
    scan_caches_with_agent_rules(rules, None, tools, platform, dir_cache)
}

pub fn scan_caches_with_agent_rules(
    rules: &CachesRuleSet,
    agent_rules: Option<&AgentsRuleSet>,
    tools: &[crate::model::ToolInstance],
    platform: &dyn PlatformAdapter,
    dir_cache: &DirMeasureCache,
) -> (CacheHealthReport, Vec<Finding>) {
    let mut items: Vec<CacheItemReport> = std::thread::scope(|s| {
        let handles: Vec<_> = rules
            .cache_target
            .iter()
            .filter_map(|target| {
                let mut seen_target_dirs = HashSet::new();
                let expanded_dirs: Vec<PathBuf> = target
                    .current_dirs()
                    .iter()
                    .map(|d| expand_path_vars(d))
                    .filter(|p| p.exists() && seen_target_dirs.insert(norm_path_str(p)))
                    .collect();

                if expanded_dirs.is_empty() {
                    return None;
                }

                Some(s.spawn(move || {
                    let (size_bytes, file_count) = measure_dirs_bytes_cached(
                        &expanded_dirs,
                        target.hardlink_heavy,
                        platform,
                        dir_cache,
                    );
                    CacheItemReport {
                        id: target.id.clone(),
                        display_name: target.display_name.clone(),
                        owner_tool: target.owner_tool.clone(),
                        risk_level: target.risk_level,
                        paths: expanded_dirs,
                        size_bytes,
                        file_count,
                        hardlink_deduped: target.hardlink_heavy,
                        description: target.description.clone(),
                    }
                }))
            })
            .collect();

        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    // 统一统计口径：将孤儿残留工具目录与未被缓存规则覆盖的受保护工具数据纳入存储分布
    let covered_norms: Vec<String> = items
        .iter()
        .flat_map(|i| i.paths.iter().map(|p| norm_path_str(p)))
        .collect();

    for tool in tools {
        if tool.run_state == crate::model::ToolRunState::OrphanResidue {
            if let Some(ref cfg) = tool.config_dir {
                if is_unsafe_orphan_dir(cfg, &tool.tool_id, rules, agent_rules) {
                    continue;
                }
                let cfg_norm = norm_path_str(cfg);
                if !covered_norms.iter().any(|p_norm| {
                    path_is_same_or_under_norm(&cfg_norm, p_norm)
                        || path_is_same_or_under_norm(p_norm, &cfg_norm)
                }) {
                    let total = tool.disk_usage.core_bytes
                        + tool.disk_usage.safe_cache_bytes
                        + tool.disk_usage.protected_data_bytes;
                    if total > 0 {
                        let (_, file_count) = measure_dirs_bytes_cached(
                            std::slice::from_ref(cfg),
                            false,
                            platform,
                            dir_cache,
                        );
                        items.push(CacheItemReport {
                            id: format!("orphan_{}", tool.tool_id),
                            display_name: format!("{} 疑似卸载残留目录", tool.display_name),
                            owner_tool: tool.tool_id.clone(),
                            risk_level: CacheRiskLevel::OrphanResidue,
                            paths: vec![cfg.clone()],
                            size_bytes: total,
                            file_count,
                            hardlink_deduped: false,
                            description: format!(
                                "未检测到 {} 主程序，但仍保留本地配置或缓存目录；如确认不再使用可勾选移入回收站。",
                                tool.display_name
                            ),
                        });
                    }
                }
            }
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));

    let mut total_safe_cache_bytes = 0u64;
    let mut total_protected_bytes = 0u64;
    let mut total_orphan_bytes = 0u64;
    let mut findings = Vec::new();

    for item in &items {
        match item.risk_level {
            CacheRiskLevel::SafeCache => {
                total_safe_cache_bytes = total_safe_cache_bytes.saturating_add(item.size_bytes);
            }
            CacheRiskLevel::ProtectedAsset => {
                total_protected_bytes = total_protected_bytes.saturating_add(item.size_bytes);
            }
            CacheRiskLevel::OrphanResidue => {
                total_orphan_bytes = total_orphan_bytes.saturating_add(item.size_bytes);
            }
            CacheRiskLevel::Restricted => {}
        }
    }

    if total_safe_cache_bytes >= 512 * 1024 * 1024 {
        let mb = total_safe_cache_bytes as f64 / (1024.0 * 1024.0);
        let top_names: Vec<String> = items
            .iter()
            .filter(|i| i.risk_level == CacheRiskLevel::SafeCache && i.size_bytes > 0)
            .take(3)
            .map(|i| {
                format!(
                    "{} ({:.1} MB)",
                    i.display_name,
                    i.size_bytes as f64 / (1024.0 * 1024.0)
                )
            })
            .collect();

        findings.push(Finding {
            id: "finding_cache_reclaimable".to_string(),
            rule_code: "CACHE_SAFE_RECLAIMABLE".to_string(),
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            title: format!("有约 {mb:.1} MB 可安全释放的包缓存与临时日志"),
            explanation: "所列项目均为可再生下载缓存或运行日志（已按硬盘硬链接去重计算实际占用）。移入回收站不会影响已安装的依赖、模型权重或任何对话历史。".to_string(),
            affected_tools: items
                .iter()
                .filter(|i| i.risk_level == CacheRiskLevel::SafeCache && i.size_bytes > 0)
                .map(|i| i.owner_tool.clone())
                .collect(),
            evidences: vec![Evidence {
                source: "scanner:cache".to_string(),
                summary: format!("占用前三项：{}", top_names.join("、")),
                raw_detail: items
                    .iter()
                    .filter(|i| i.risk_level == CacheRiskLevel::SafeCache && i.size_bytes > 0)
                    .map(|i| {
                        let dirs = i
                            .paths
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!(
                            "{}：{:.1} MB（{}）",
                            i.display_name,
                            i.size_bytes as f64 / (1024.0 * 1024.0),
                            dirs
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    (
        CacheHealthReport {
            items,
            total_safe_cache_bytes,
            total_protected_bytes,
            total_orphan_bytes,
        },
        findings,
    )
}
