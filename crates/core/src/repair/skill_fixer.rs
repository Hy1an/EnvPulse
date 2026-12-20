use crate::model::{FileDiff, FixPlan, TargetFingerprint, VerifyStatus};
use crate::platform::{
    current_platform, is_path_cloud_placeholder_native, PlatformAdapter, PlatformKind,
};
use crate::repair::guard::{
    assert_fingerprints_unchanged, compute_text_fingerprint, SafeFixer, SnapshotReceipt,
};
use crate::repair::snapshot::{
    copy_dir_recursive, is_link_like_with_platform, record_after_fingerprints_in,
    rollback_snapshot_with_platform_force_in,
};
use crate::rules::{app_data_dir, expand_path_vars, AgentRule, AgentsRuleSet};
use anyhow::{Context, Result};
use jwalk::WalkDir;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 默认共享 Skill 源库目录
pub fn default_shared_skills_dir() -> PathBuf {
    app_data_dir().join("skills")
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// 校验 Skill 名称合法性，阻断路径遍历、内置 .system 目录与非法 Windows 文件名/保留设备名
pub fn validate_skill_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.eq_ignore_ascii_case(".system")
        || name.ends_with('.')
        || name.ends_with(' ')
        || is_windows_reserved_device_name(name)
        || name.chars().any(|c| {
            matches!(
                c,
                '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*' | '\0'
            ) || (c as u32) < 0x20
        })
    {
        anyhow::bail!(
            "非法的 Skill 名称（禁止包含路径分隔符、Windows 非法字符/保留名、控制字符、'.system' 或 '..'）: {name}"
        );
    }
    Ok(())
}

/// 判断路径是否位于只读的 `.system` 内置技能目录下
pub fn is_builtin_system_skill_path(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(".system")
    })
}

fn ensure_writable_skill_path(path: &Path, label: &str) -> Result<()> {
    if is_builtin_system_skill_path(path) {
        anyhow::bail!(
            "安全拦截：{label} 位于只读的内置技能目录（.system），禁止修改或导入: {}",
            path.display()
        );
    }
    Ok(())
}

/// 计算目录确定性内容指纹（按排序后的相对路径 + 文件字节计算 SHA-256，忽略 .git / .DS_Store / __pycache__，跳过符号链接与云盘占位）
pub fn compute_dir_content_sha256(dir: &Path) -> Option<String> {
    let plat = current_platform();
    let md = fs::symlink_metadata(dir).ok()?;
    if is_link_like_with_platform(Some(plat.as_ref()), dir)
        || !md.is_dir()
        || is_path_cloud_placeholder_native(dir)
    {
        return None;
    }
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let walker = WalkDir::new(dir)
        .follow_links(false)
        .skip_hidden(false)
        .process_read_dir(|_depth, _path, _state, children| {
            children.retain(|res| match res {
                Ok(entry) => {
                    let name = entry.file_name().to_string_lossy();
                    if name == ".git" || name == ".DS_Store" || name == "__pycache__" {
                        return false;
                    }
                    !entry.file_type().is_symlink()
                        && !is_path_cloud_placeholder_native(&entry.path())
                }
                Err(_) => false,
            });
        });

    for entry in walker.into_iter().flatten() {
        if entry.file_type().is_file() {
            let p = entry.path();
            if is_path_cloud_placeholder_native(&p) {
                continue;
            }
            if let Ok(rel) = p.strip_prefix(dir) {
                let rel_norm = rel.to_string_lossy().replace('\\', "/");
                files.push((rel_norm, p));
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    for (rel, path) in files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let bytes = fs::read(&path).ok()?;
        hasher.update(&bytes);
        hasher.update(b"\n");
    }
    Some(format!("{:x}", hasher.finalize()))
}

pub(crate) fn compute_dir_target_fingerprint(
    platform: &dyn PlatformAdapter,
    path: &Path,
) -> TargetFingerprint {
    let uri = format!("dir://{}", path.display());
    if let Some(target) = platform.read_skill_link_target(path) {
        let resolved = resolve_link_target(path, &target);
        return compute_text_fingerprint(uri, &format!("link->{}", resolved.display()));
    }
    if let Some(sha) = compute_dir_content_sha256(path) {
        return compute_text_fingerprint(uri, &format!("dir:{sha}"));
    }
    if fs::symlink_metadata(path).is_ok() {
        return compute_text_fingerprint(uri, "broken_link");
    }
    compute_text_fingerprint(uri, "absent")
}

fn resolve_link_target(link_path: &Path, raw_target: &Path) -> PathBuf {
    if raw_target.is_relative() {
        if let Some(parent) = link_path.parent() {
            return parent.join(raw_target);
        }
    }
    raw_target.to_path_buf()
}

fn paths_equivalent(a: &Path, b: &Path) -> bool {
    let ca = fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    #[cfg(windows)]
    {
        ca.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .trim_end_matches(['\\', '/'])
            .eq_ignore_ascii_case(
                cb.to_string_lossy()
                    .trim_start_matches(r"\\?\")
                    .trim_end_matches(['\\', '/']),
            )
    }
    #[cfg(not(windows))]
    {
        ca == cb
    }
}

#[derive(Debug, Clone)]
pub enum SkillSyncOp {
    /// 将现有独立 Skill 提升复制进共享源库
    Promote {
        source_dir: PathBuf,
        skill_name: String,
    },
    /// 将共享源库 Skill 链接到目标 Agent（若目标存在实体副本则先快照备份再安全移出建链）
    Link {
        skill_name: String,
        target_agent_id: String,
        target_agent_name: String,
        target_link_path: PathBuf,
    },
    /// 安全解除目标 Agent 下的链接（严禁 remove_dir_all）
    Unlink {
        skill_name: String,
        target_agent_id: String,
        target_agent_name: String,
        target_link_path: PathBuf,
    },
}

/// 由规则与操作参数构建 SkillSyncOp（供 CLI 与桌面 IPC 复用）
pub fn build_skill_sync_op(
    op_kind: &str,
    skill_name: &str,
    target_agent_id: Option<&str>,
    source_dir: Option<&str>,
    rules: &AgentsRuleSet,
) -> Result<SkillSyncOp> {
    build_skill_sync_op_with_target(
        op_kind,
        skill_name,
        target_agent_id,
        source_dir,
        None,
        rules,
    )
}

/// 带可选目标路径身份校验的 SkillSyncOp 构建函数：
/// 当调用方传入 `expected_target_path` 时，强制校验其非 `.system` 内置目录且与该 Agent 的默认 `skills_dir/<skill_name>` 完全等价，
/// 防止将 `global_skills/demo` 或 `.system/demo` 误按默认 `skills/demo` 执行建链/拆链。
pub fn build_skill_sync_op_with_target(
    op_kind: &str,
    skill_name: &str,
    target_agent_id: Option<&str>,
    source_dir: Option<&str>,
    expected_target_path: Option<&str>,
    rules: &AgentsRuleSet,
) -> Result<SkillSyncOp> {
    validate_skill_name(skill_name)?;
    match op_kind {
        "promote" => {
            let src = source_dir
                .filter(|s| !s.trim().is_empty())
                .context("缺少 source_dir")?;
            let expanded_src = expand_path_vars(src);
            ensure_writable_skill_path(&expanded_src, "源 Skill 目录")?;
            Ok(SkillSyncOp::Promote {
                source_dir: expanded_src,
                skill_name: skill_name.to_string(),
            })
        }
        "link" | "unlink" => {
            let aid = target_agent_id
                .filter(|s| !s.trim().is_empty())
                .context("缺少 target_agent_id")?;
            let ag = rules
                .agent
                .iter()
                .find(|a| a.id == aid)
                .with_context(|| format!("未找到目标 Agent: {aid}"))?;
            let target_link_path = SkillSyncFixer::resolve_agent_skill_path(ag, skill_name)?;
            if let Some(raw_expected) = expected_target_path.filter(|s| !s.trim().is_empty()) {
                let expected = expand_path_vars(raw_expected);
                ensure_writable_skill_path(&expected, "目标 Skill 路径")?;
                if !paths_equivalent(&expected, &target_link_path) {
                    anyhow::bail!(
                        "目标路径与 {} 默认 skills_dir 不一致（非默认路径仅只读，拒绝误操作）：期望 {}, 默认解析为 {}",
                        ag.display_name,
                        expected.display(),
                        target_link_path.display()
                    );
                }
            }
            if op_kind == "link" {
                Ok(SkillSyncOp::Link {
                    skill_name: skill_name.to_string(),
                    target_agent_id: ag.id.clone(),
                    target_agent_name: ag.display_name.clone(),
                    target_link_path,
                })
            } else {
                Ok(SkillSyncOp::Unlink {
                    skill_name: skill_name.to_string(),
                    target_agent_id: ag.id.clone(),
                    target_agent_name: ag.display_name.clone(),
                    target_link_path,
                })
            }
        }
        other => anyhow::bail!("未知 Skill 操作类型: {other}"),
    }
}

pub struct SkillSyncFixer<'a> {
    platform: &'a dyn PlatformAdapter,
    shared_root: PathBuf,
    snapshots_root: PathBuf,
    op: SkillSyncOp,
}

impl<'a> SkillSyncFixer<'a> {
    pub fn new(
        platform: &'a dyn PlatformAdapter,
        shared_root: PathBuf,
        snapshots_root: PathBuf,
        op: SkillSyncOp,
    ) -> Self {
        Self {
            platform,
            shared_root,
            snapshots_root,
            op,
        }
    }

    pub fn resolve_agent_skill_path(agent: &AgentRule, skill_name: &str) -> Result<PathBuf> {
        validate_skill_name(skill_name)?;
        let skills_dir = agent
            .effective_skills_dir()
            .with_context(|| format!("Agent「{}」未声明 skills_dir", agent.display_name))?;
        Ok(skills_dir.join(skill_name))
    }

    pub fn target_dirs_to_backup(&self) -> Vec<PathBuf> {
        match &self.op {
            SkillSyncOp::Promote {
                source_dir,
                skill_name,
            } => {
                if validate_skill_name(skill_name).is_err() {
                    return Vec::new();
                }
                let dest = self.shared_root.join(skill_name);
                if paths_equivalent(source_dir, &dest) {
                    return Vec::new();
                }
                if let Ok(meta) = fs::symlink_metadata(&dest) {
                    if meta.is_dir() && !is_link_like_with_platform(Some(self.platform), &dest) {
                        return vec![dest];
                    }
                }
                Vec::new()
            }
            SkillSyncOp::Link {
                target_link_path, ..
            } => {
                if let Ok(meta) = fs::symlink_metadata(target_link_path) {
                    if meta.is_dir()
                        && !is_link_like_with_platform(Some(self.platform), target_link_path)
                    {
                        return vec![target_link_path.clone()];
                    }
                }
                Vec::new()
            }
            SkillSyncOp::Unlink { .. } => Vec::new(),
        }
    }

    pub fn created_links_for_snapshot(&self) -> Vec<PathBuf> {
        match &self.op {
            SkillSyncOp::Link {
                skill_name,
                target_link_path,
                ..
            } => {
                if validate_skill_name(skill_name).is_err() {
                    return Vec::new();
                }
                let source_dir = self.shared_root.join(skill_name);
                if let Some(existing_target) =
                    self.platform.read_skill_link_target(target_link_path)
                {
                    let resolved = resolve_link_target(target_link_path, &existing_target);
                    if paths_equivalent(&resolved, &source_dir) {
                        return Vec::new();
                    }
                }
                vec![target_link_path.clone()]
            }
            _ => Vec::new(),
        }
    }

    fn compute_target_fingerprint(&self, path: &Path) -> TargetFingerprint {
        compute_dir_target_fingerprint(self.platform, path)
    }

    fn rollback_failed_apply(&self, receipt: &SnapshotReceipt, reason: &str) -> VerifyStatus {
        match rollback_snapshot_with_platform_force_in(
            &self.snapshots_root,
            receipt.snapshot_id(),
            self.platform,
            true,
        ) {
            Ok(rep) if rep.verified && !rep.needs_confirmation => {
                VerifyStatus::FailedAndRolledBack {
                    reason: reason.to_string(),
                }
            }
            Ok(rep) => VerifyStatus::RollbackFailed {
                reason: format!("{reason}；且自动回滚回读未通过: {}", rep.message),
                snapshot_id: receipt.snapshot_id().to_string(),
            },
            Err(rb_err) => VerifyStatus::RollbackFailed {
                reason: format!("{reason}；且回滚失败: {rb_err}"),
                snapshot_id: receipt.snapshot_id().to_string(),
            },
        }
    }
}

impl SafeFixer for SkillSyncFixer<'_> {
    fn plan(&self) -> Result<(FixPlan, Vec<TargetFingerprint>)> {
        let link_kind = match self.platform.platform_kind() {
            PlatformKind::Windows => "NTFS Junction",
            PlatformKind::Linux => "POSIX Symlink",
        };

        match &self.op {
            SkillSyncOp::Promote {
                source_dir,
                skill_name,
            } => {
                validate_skill_name(skill_name)?;
                ensure_writable_skill_path(source_dir, "源 Skill 目录")?;
                if !source_dir.is_dir() {
                    anyhow::bail!("源 Skill 目录不存在: {}", source_dir.display());
                }
                let dest = self.shared_root.join(skill_name);
                if paths_equivalent(source_dir, &dest) {
                    anyhow::bail!("源目录已在共享源库中，无需重复导入: {}", dest.display());
                }
                let fp = self.compute_target_fingerprint(&dest);
                let existed = dest.exists();
                let diff = FileDiff {
                    target_uri: format!("dir://{}", dest.display()),
                    value_kind_hint: Some("共享 Skill 源库".to_string()),
                    before: if existed {
                        format!("已有共享目录 ({})", dest.display())
                    } else {
                        "（不存在）".to_string()
                    },
                    after: format!(
                        "从 {} 导入至共享源库 {}",
                        source_dir.display(),
                        dest.display()
                    ),
                    existed: Some(existed),
                };
                Ok((
                    FixPlan {
                        plan_id: format!(
                            "plan_skill_promote_{}",
                            &uuid::Uuid::new_v4().to_string()[..8]
                        ),
                        finding_id: format!("SKILL_PROMOTE_{skill_name}"),
                        summary: format!("提升 Skill「{skill_name}」至共享源库"),
                        impact: Some(
                            if existed {
                                "将覆盖共享源库已有同名目录，原目录将先自动备份至快照并支持回滚。"
                            } else {
                                "将基准 Skill 复制到共享源库作为唯一真源，原目录内容不受任何影响。"
                            }
                            .to_string(),
                        ),
                        diffs: vec![diff],
                        requires_elevation: false,
                        can_rollback: existed,
                    },
                    vec![fp],
                ))
            }
            SkillSyncOp::Link {
                skill_name,
                target_agent_id,
                target_agent_name,
                target_link_path,
            } => {
                validate_skill_name(skill_name)?;
                ensure_writable_skill_path(target_link_path, "目标 Skill 路径")?;
                let source_dir = self.shared_root.join(skill_name);
                if !source_dir.is_dir() {
                    anyhow::bail!(
                        "共享源库中找不到 Skill「{}」（{}），请先导入共享库",
                        skill_name,
                        source_dir.display()
                    );
                }
                let fp = self.compute_target_fingerprint(target_link_path);
                let already_linked = self
                    .platform
                    .read_skill_link_target(target_link_path)
                    .is_some_and(|t| {
                        let resolved = resolve_link_target(target_link_path, &t);
                        paths_equivalent(&resolved, &source_dir)
                    });

                let before_desc = if already_linked {
                    format!("已链接至共享源库 ({})", source_dir.display())
                } else if !self.target_dirs_to_backup().is_empty() {
                    format!(
                        "存在独立实体副本 ({}) —— 将先备份原目录至快照，再安全移入回收站并建链",
                        target_link_path.display()
                    )
                } else if fs::symlink_metadata(target_link_path).is_ok() {
                    format!("已存在指向其他位置的链接 ({})", target_link_path.display())
                } else {
                    "（未接入）".to_string()
                };

                let diff = FileDiff {
                    target_uri: format!("dir://{}", target_link_path.display()),
                    value_kind_hint: Some(link_kind.to_string()),
                    before: before_desc,
                    after: format!("{} -> {}", target_link_path.display(), source_dir.display()),
                    existed: Some(fs::symlink_metadata(target_link_path).is_ok()),
                };

                Ok((
                    FixPlan {
                        plan_id: format!(
                            "plan_skill_link_{}_{}",
                            target_agent_id,
                            &uuid::Uuid::new_v4().to_string()[..8]
                        ),
                        finding_id: format!("SKILL_LINK_{skill_name}_{target_agent_id}"),
                        summary: format!(
                            "通过 {link_kind} 分发 Skill「{skill_name}」→ {target_agent_name}"
                        ),
                        impact: Some(
                            "建立目录联接指向共享源库，已有同名旧目录将先移入回收站并支持快照回滚。"
                                .to_string(),
                        ),
                        diffs: vec![diff],
                        requires_elevation: false,
                        can_rollback: true,
                    },
                    vec![fp],
                ))
            }
            SkillSyncOp::Unlink {
                skill_name,
                target_agent_id,
                target_agent_name,
                target_link_path,
            } => {
                validate_skill_name(skill_name)?;
                ensure_writable_skill_path(target_link_path, "目标 Skill 路径")?;
                let _meta = fs::symlink_metadata(target_link_path)
                    .with_context(|| format!("目标链接不存在: {}", target_link_path.display()))?;
                if !is_link_like_with_platform(Some(self.platform), target_link_path) {
                    anyhow::bail!(
                        "安全拦截：{} 是独立实体目录而非链接，请勿通过拆链删除",
                        target_link_path.display()
                    );
                }
                let fp = self.compute_target_fingerprint(target_link_path);
                let target_txt = self
                    .platform
                    .read_skill_link_target(target_link_path)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "未知目标".to_string());
                let diff = FileDiff {
                    target_uri: format!("dir://{}", target_link_path.display()),
                    value_kind_hint: Some(format!("{link_kind} 安全拆链")),
                    before: format!("{} -> {}", target_link_path.display(), target_txt),
                    after: "（安全移除链接点，共享源库保持 100% 完好）".to_string(),
                    existed: Some(true),
                };
                Ok((
                    FixPlan {
                        plan_id: format!(
                            "plan_skill_unlink_{}_{}",
                            target_agent_id,
                            &uuid::Uuid::new_v4().to_string()[..8]
                        ),
                        finding_id: format!("SKILL_UNLINK_{skill_name}_{target_agent_id}"),
                        summary: format!(
                            "解除 {target_agent_name} 中的 Skill 链接「{skill_name}」"
                        ),
                        impact: Some(
                            "仅移除该 Agent 目录下的链接点，共享源库内的 Skill 源文件完整保留。"
                                .to_string(),
                        ),
                        diffs: vec![diff],
                        requires_elevation: false,
                        can_rollback: false,
                    },
                    vec![fp],
                ))
            }
        }
    }

    fn apply_verified(&self, receipt: &SnapshotReceipt) -> Result<VerifyStatus> {
        match &self.op {
            SkillSyncOp::Promote {
                source_dir,
                skill_name,
            } => {
                validate_skill_name(skill_name)?;
                ensure_writable_skill_path(source_dir, "源 Skill 目录")?;
                let dest = self.shared_root.join(skill_name);
                if paths_equivalent(source_dir, &dest) {
                    anyhow::bail!("源目录已在共享源库中，无需重复导入: {}", dest.display());
                }
                let cur_fp = self.compute_target_fingerprint(&dest);
                assert_fingerprints_unchanged(receipt.fingerprints(), &[cur_fp])?;
                let expected_sha = compute_dir_content_sha256(source_dir).with_context(|| {
                    format!("无法读取源 Skill 目录内容: {}", source_dir.display())
                })?;

                if fs::symlink_metadata(&dest).is_ok() {
                    if is_link_like_with_platform(Some(self.platform), &dest) {
                        self.platform.delete_skill_link(&dest)?;
                    } else {
                        self.platform.move_to_safe_trash(&dest)?;
                    }
                }
                if let Err(e) = copy_dir_recursive(source_dir, &dest) {
                    return Ok(self.rollback_failed_apply(
                        receipt,
                        &format!("复制 Skill 到共享源库失败: {e}"),
                    ));
                }
                if compute_dir_content_sha256(&dest).as_deref() == Some(expected_sha.as_str()) {
                    let after_fp = self.compute_target_fingerprint(&dest);
                    let _ = record_after_fingerprints_in(
                        &self.snapshots_root,
                        receipt.snapshot_id(),
                        vec![after_fp],
                    );
                    Ok(VerifyStatus::Passed {
                        message: format!(
                            "已将 Skill「{}」导入共享源库 {}（SHA-256 一致性校验通过）",
                            skill_name,
                            dest.display()
                        ),
                    })
                } else {
                    Ok(self.rollback_failed_apply(
                        receipt,
                        "导入共享源库后目录 SHA-256 校验不一致，已自动回滚",
                    ))
                }
            }
            SkillSyncOp::Link {
                skill_name,
                target_agent_name,
                target_link_path,
                ..
            } => {
                validate_skill_name(skill_name)?;
                ensure_writable_skill_path(target_link_path, "目标 Skill 路径")?;
                let source_dir = self.shared_root.join(skill_name);
                let cur_fp = self.compute_target_fingerprint(target_link_path);
                assert_fingerprints_unchanged(receipt.fingerprints(), &[cur_fp])?;

                // 幂等检查：已指向相同源目录则直接跳过
                if let Some(existing_target) =
                    self.platform.read_skill_link_target(target_link_path)
                {
                    let resolved = resolve_link_target(target_link_path, &existing_target);
                    if paths_equivalent(&resolved, &source_dir) {
                        return Ok(VerifyStatus::Passed {
                            message: format!(
                                "{target_agent_name} 的「{skill_name}」已链接至同一共享源库（幂等跳过）"
                            ),
                        });
                    }
                    // 指向其他目标的旧链接：先安全拆链
                    self.platform.delete_skill_link(target_link_path)?;
                } else if let Ok(meta) = fs::symlink_metadata(target_link_path) {
                    if is_link_like_with_platform(Some(self.platform), target_link_path) {
                        // 断链的 Junction/Symlink：安全拆除
                        self.platform.delete_skill_link(target_link_path)?;
                    } else if meta.is_dir() {
                        // 独立实体目录已在 create_snapshot_full_in 备份至 snapshots/，此处安全移入回收站（严禁 remove_dir_all）
                        self.platform.move_to_safe_trash(target_link_path)?;
                    }
                }

                if let Err(e) = self
                    .platform
                    .create_skill_link(&source_dir, target_link_path)
                {
                    return Ok(self.rollback_failed_apply(
                        receipt,
                        &format!("创建目录链接失败: {e}，已尝试回滚原状态"),
                    ));
                }

                let verified = self
                    .platform
                    .read_skill_link_target(target_link_path)
                    .is_some_and(|t| {
                        let resolved = resolve_link_target(target_link_path, &t);
                        paths_equivalent(&resolved, &source_dir)
                    });

                if verified {
                    let after_fp = self.compute_target_fingerprint(target_link_path);
                    let _ = record_after_fingerprints_in(
                        &self.snapshots_root,
                        receipt.snapshot_id(),
                        vec![after_fp],
                    );
                    Ok(VerifyStatus::Passed {
                        message: format!(
                            "已安全建立链接 {} -> {}",
                            target_link_path.display(),
                            source_dir.display()
                        ),
                    })
                } else {
                    Ok(self
                        .rollback_failed_apply(receipt, "链接建立后指向校验失败，已自动回滚原状态"))
                }
            }
            SkillSyncOp::Unlink {
                skill_name,
                target_agent_name,
                target_link_path,
                ..
            } => {
                validate_skill_name(skill_name)?;
                ensure_writable_skill_path(target_link_path, "目标 Skill 路径")?;
                let cur_fp = self.compute_target_fingerprint(target_link_path);
                assert_fingerprints_unchanged(receipt.fingerprints(), &[cur_fp])?;

                self.platform.delete_skill_link(target_link_path)?;
                if fs::symlink_metadata(target_link_path).is_err() {
                    Ok(VerifyStatus::Passed {
                        message: format!(
                            "已安全解除 {target_agent_name} 中的「{skill_name}」链接，共享源库完好无损"
                        ),
                    })
                } else {
                    anyhow::bail!(
                        "拆链后路径仍然存在，未能解除链接: {}",
                        target_link_path.display()
                    )
                }
            }
        }
    }
}

pub struct UnifySkillPlan {
    pub plan: FixPlan,
    pub fingerprints: Vec<TargetFingerprint>,
    pub dirs_to_backup: Vec<PathBuf>,
    pub created_links: Vec<PathBuf>,
}

/// 校验统一操作中各目标 Agent 的期望路径均与默认 `skills_dir/<skill_name>` 一致且非 `.system`
pub fn validate_unify_target_paths(
    skill_name: &str,
    target_agents: &[&AgentRule],
    expected_target_paths: Option<&BTreeMap<String, String>>,
) -> Result<()> {
    validate_skill_name(skill_name)?;
    let Some(expected_map) = expected_target_paths else {
        return Ok(());
    };
    for ag in target_agents {
        let resolved = SkillSyncFixer::resolve_agent_skill_path(ag, skill_name)?;
        ensure_writable_skill_path(&resolved, "目标 Skill 路径")?;
        if let Some(raw_exp) = expected_map.get(&ag.id) {
            let exp_path = expand_path_vars(raw_exp);
            ensure_writable_skill_path(&exp_path, "目标 Skill 路径")?;
            if !paths_equivalent(&exp_path, &resolved) {
                anyhow::bail!(
                    "统一目标路径与 {} 默认 skills_dir 不一致（非默认路径仅只读，拒绝误操作）：期望 {}, 默认解析为 {}",
                    ag.display_name,
                    exp_path.display(),
                    resolved.display()
                );
            }
        }
    }
    Ok(())
}

/// 批量统一多端 Skill 为共享链接（先预演全部备份与建链清单，再原子快照+执行）
pub fn unify_skill_plan(
    platform: &dyn PlatformAdapter,
    shared_root: &Path,
    skill_name: &str,
    baseline_source_dir: &Path,
    target_agents: &[&AgentRule],
) -> Result<UnifySkillPlan> {
    validate_skill_name(skill_name)?;
    ensure_writable_skill_path(baseline_source_dir, "基准 Skill 目录")?;
    if !baseline_source_dir.is_dir() {
        anyhow::bail!("基准 Skill 目录不存在: {}", baseline_source_dir.display());
    }

    let shared_dest = shared_root.join(skill_name);
    let snapshots_root = app_data_dir().join("snapshots");
    let mut diffs = Vec::new();
    let mut fps = Vec::new();
    let mut dirs_to_backup = Vec::new();
    let mut created_links = Vec::new();

    if !paths_equivalent(baseline_source_dir, &shared_dest) {
        let helper = SkillSyncFixer::new(
            platform,
            shared_root.to_path_buf(),
            snapshots_root.clone(),
            SkillSyncOp::Promote {
                source_dir: baseline_source_dir.to_path_buf(),
                skill_name: skill_name.to_string(),
            },
        );
        fps.push(helper.compute_target_fingerprint(&shared_dest));
        if let Ok(md) = fs::symlink_metadata(&shared_dest) {
            if md.is_dir() && !is_link_like_with_platform(Some(platform), &shared_dest) {
                dirs_to_backup.push(shared_dest.clone());
            }
        }
        let existed = shared_dest.exists();
        diffs.push(FileDiff {
            target_uri: format!("dir://{}", shared_dest.display()),
            value_kind_hint: Some("提升至共享源库".to_string()),
            before: if existed {
                format!("已有共享目录 ({})", shared_dest.display())
            } else {
                "（新建共享源库条目）".to_string()
            },
            after: format!("从 {} 复制为基准共享源", baseline_source_dir.display()),
            existed: Some(existed),
        });
    }

    let mut seen_agents = HashSet::new();
    for ag in target_agents {
        if !seen_agents.insert(ag.id.as_str()) {
            continue;
        }
        let target_link_path = SkillSyncFixer::resolve_agent_skill_path(ag, skill_name)?;
        let fixer = SkillSyncFixer::new(
            platform,
            shared_root.to_path_buf(),
            snapshots_root.clone(),
            SkillSyncOp::Link {
                skill_name: skill_name.to_string(),
                target_agent_id: ag.id.clone(),
                target_agent_name: ag.display_name.clone(),
                target_link_path: target_link_path.clone(),
            },
        );
        fps.push(fixer.compute_target_fingerprint(&target_link_path));

        let is_already_same = platform
            .read_skill_link_target(&target_link_path)
            .is_some_and(|t| {
                let resolved = resolve_link_target(&target_link_path, &t);
                paths_equivalent(&resolved, &shared_dest)
            });
        if is_already_same {
            continue;
        }

        if let Ok(meta) = fs::symlink_metadata(&target_link_path) {
            if meta.is_dir() && !is_link_like_with_platform(Some(platform), &target_link_path) {
                dirs_to_backup.push(target_link_path.clone());
            }
        }
        created_links.push(target_link_path.clone());

        let link_kind = match platform.platform_kind() {
            PlatformKind::Windows => "NTFS Junction",
            PlatformKind::Linux => "POSIX Symlink",
        };
        diffs.push(FileDiff {
            target_uri: format!("dir://{}", target_link_path.display()),
            value_kind_hint: Some(link_kind.to_string()),
            before: if dirs_to_backup.contains(&target_link_path) {
                format!("待备份独立副本 ({})", target_link_path.display())
            } else {
                "（未链接）".to_string()
            },
            after: format!(
                "{} -> {}",
                target_link_path.display(),
                shared_dest.display()
            ),
            existed: Some(fs::symlink_metadata(&target_link_path).is_ok()),
        });
    }

    Ok(UnifySkillPlan {
        plan: FixPlan {
            plan_id: format!(
                "plan_skill_unify_{}",
                &uuid::Uuid::new_v4().to_string()[..8]
            ),
            finding_id: format!("SKILL_UNIFY_{skill_name}"),
            summary: format!(
                "统一 Skill「{}」为共享链接（{} 个目标 Agent）",
                skill_name,
                seen_agents.len()
            ),
            impact: Some(
                "统一各 Agent 指向共享源库以消除版本漂移，旧副本将移入回收站并支持快照回滚。"
                    .to_string(),
            ),
            diffs,
            requires_elevation: false,
            can_rollback: true,
        },
        fingerprints: fps,
        dirs_to_backup,
        created_links,
    })
}

pub fn unify_skill_apply(
    platform: &dyn PlatformAdapter,
    shared_root: &Path,
    snapshots_root: &Path,
    skill_name: &str,
    baseline_source_dir: &Path,
    target_agents: &[&AgentRule],
    receipt: &SnapshotReceipt,
) -> Result<VerifyStatus> {
    validate_skill_name(skill_name)?;
    ensure_writable_skill_path(baseline_source_dir, "基准 Skill 目录")?;
    if !baseline_source_dir.is_dir() {
        anyhow::bail!("基准 Skill 目录不存在: {}", baseline_source_dir.display());
    }
    let baseline_sha = compute_dir_content_sha256(baseline_source_dir).with_context(|| {
        format!(
            "无法读取基准 Skill 目录内容: {}",
            baseline_source_dir.display()
        )
    })?;

    let shared_dest = shared_root.join(skill_name);
    let mut cur_fps = Vec::new();
    if !paths_equivalent(baseline_source_dir, &shared_dest) {
        let helper = SkillSyncFixer::new(
            platform,
            shared_root.to_path_buf(),
            snapshots_root.to_path_buf(),
            SkillSyncOp::Promote {
                source_dir: baseline_source_dir.to_path_buf(),
                skill_name: skill_name.to_string(),
            },
        );
        cur_fps.push(helper.compute_target_fingerprint(&shared_dest));
    }

    let mut seen_agents = HashSet::new();
    let mut unique_agents = Vec::new();
    for &ag in target_agents {
        if seen_agents.insert(ag.id.clone()) {
            unique_agents.push(ag);
        }
    }

    for &ag in &unique_agents {
        let p = SkillSyncFixer::resolve_agent_skill_path(ag, skill_name)?;
        let fixer = SkillSyncFixer::new(
            platform,
            shared_root.to_path_buf(),
            snapshots_root.to_path_buf(),
            SkillSyncOp::Link {
                skill_name: skill_name.to_string(),
                target_agent_id: ag.id.clone(),
                target_agent_name: ag.display_name.clone(),
                target_link_path: p.clone(),
            },
        );
        cur_fps.push(fixer.compute_target_fingerprint(&p));
    }
    assert_fingerprints_unchanged(receipt.fingerprints(), &cur_fps)?;

    let rollback_with = |reason: String| -> VerifyStatus {
        match rollback_snapshot_with_platform_force_in(
            snapshots_root,
            receipt.snapshot_id(),
            platform,
            true,
        ) {
            Ok(rep) if rep.verified && !rep.needs_confirmation => {
                VerifyStatus::FailedAndRolledBack { reason }
            }
            Ok(rep) => VerifyStatus::RollbackFailed {
                reason: format!("{reason}；且自动回滚校验未通过: {}", rep.message),
                snapshot_id: receipt.snapshot_id().to_string(),
            },
            Err(rb_err) => VerifyStatus::RollbackFailed {
                reason: format!("{reason}；且回滚失败: {rb_err}"),
                snapshot_id: receipt.snapshot_id().to_string(),
            },
        }
    };

    // 2. 若基准目录不在共享源库内，先复制进共享源库（严禁在移入回收站前覆盖自身）
    if !paths_equivalent(baseline_source_dir, &shared_dest) {
        if fs::symlink_metadata(&shared_dest).is_ok() {
            if is_link_like_with_platform(Some(platform), &shared_dest) {
                platform.delete_skill_link(&shared_dest)?;
            } else {
                platform.move_to_safe_trash(&shared_dest)?;
            }
        }
        if let Err(e) = copy_dir_recursive(baseline_source_dir, &shared_dest) {
            return Ok(rollback_with(format!("复制基准目录至共享源库失败: {e}")));
        }
        if compute_dir_content_sha256(&shared_dest).as_deref() != Some(baseline_sha.as_str()) {
            return Ok(rollback_with(
                "共享源库写入后 SHA-256 校验不一致，已自动回滚".to_string(),
            ));
        }
    }

    // 3. 逐个建链并验证
    for ag in &unique_agents {
        let target_link_path = SkillSyncFixer::resolve_agent_skill_path(ag, skill_name)?;
        if let Some(existing) = platform.read_skill_link_target(&target_link_path) {
            let resolved = resolve_link_target(&target_link_path, &existing);
            if paths_equivalent(&resolved, &shared_dest) {
                continue;
            }
            if let Err(e) = platform.delete_skill_link(&target_link_path) {
                return Ok(rollback_with(format!(
                    "拆除 {} 旧链接失败: {e}",
                    ag.display_name
                )));
            }
        } else if let Ok(meta) = fs::symlink_metadata(&target_link_path) {
            if is_link_like_with_platform(Some(platform), &target_link_path) {
                if let Err(e) = platform.delete_skill_link(&target_link_path) {
                    return Ok(rollback_with(format!(
                        "拆除 {} 断链失败: {e}",
                        ag.display_name
                    )));
                }
            } else if meta.is_dir() {
                if let Err(e) = platform.move_to_safe_trash(&target_link_path) {
                    return Ok(rollback_with(format!(
                        "移出 {} 原目录失败: {e}",
                        ag.display_name
                    )));
                }
            }
        }
        if let Err(e) = platform.create_skill_link(&shared_dest, &target_link_path) {
            return Ok(rollback_with(format!(
                "为 {} 建立共享链接失败: {e}",
                ag.display_name
            )));
        }
        let ok = platform
            .read_skill_link_target(&target_link_path)
            .is_some_and(|t| {
                let resolved = resolve_link_target(&target_link_path, &t);
                paths_equivalent(&resolved, &shared_dest)
            });
        if !ok {
            return Ok(rollback_with(format!(
                "为 {} 建立链接后指向校验失败，已自动回滚",
                ag.display_name
            )));
        }
    }

    let mut after_fps = Vec::new();
    if !paths_equivalent(baseline_source_dir, &shared_dest) {
        after_fps.push(compute_dir_target_fingerprint(platform, &shared_dest));
    }
    for ag in &unique_agents {
        if let Ok(p) = SkillSyncFixer::resolve_agent_skill_path(ag, skill_name) {
            after_fps.push(compute_dir_target_fingerprint(platform, &p));
        }
    }
    if !after_fps.is_empty() {
        let _ = record_after_fingerprints_in(snapshots_root, receipt.snapshot_id(), after_fps);
    }

    Ok(VerifyStatus::Passed {
        message: format!(
            "已将「{}」统一为共享源库链接，并安全同步至 {} 个 Agent",
            skill_name,
            unique_agents.len()
        ),
    })
}
