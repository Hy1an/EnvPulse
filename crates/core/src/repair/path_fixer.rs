use crate::model::{FileDiff, FixPlan, TargetFingerprint, VerifyStatus};
use crate::platform::{PathScope, PlatformAdapter, PlatformKind};
use crate::repair::guard::{
    assert_fingerprints_unchanged, compute_text_fingerprint, SafeFixer, SnapshotReceipt,
};
use crate::repair::snapshot::{
    record_after_fingerprints_in, rollback_snapshot_with_platform_force_in,
};
use crate::rules::{app_data_dir, expand_path_vars};
use anyhow::Result;
use std::collections::HashSet;
use std::path::PathBuf;

/// 用户级 PATH 去重、跨作用域冗余消除、失效路径清理与 REG_EXPAND_SZ 恢复器
/// （严格仅操作用户级 HKCU\Environment\Path 或 Linux 托管块，绝不触碰系统级 HKLM）
pub struct PathCleanupFixer<'a> {
    platform: &'a dyn PlatformAdapter,
    snapshots_root: PathBuf,
}

struct UserPathPlanState {
    before_entries: Vec<String>,
    after_entries: Vec<String>,
    removed_missing: usize,
    removed_dup: usize,
    needs_expand_sz_repair: bool,
}

impl<'a> PathCleanupFixer<'a> {
    pub fn new(platform: &'a dyn PlatformAdapter) -> Self {
        Self {
            platform,
            snapshots_root: app_data_dir().join("snapshots"),
        }
    }

    pub fn with_snapshots_root(platform: &'a dyn PlatformAdapter, snapshots_root: PathBuf) -> Self {
        Self {
            platform,
            snapshots_root,
        }
    }

    fn target_uri(&self) -> &'static str {
        match self.platform.platform_kind() {
            PlatformKind::Windows => "reg://HKCU/Environment/Path",
            PlatformKind::Linux => "file://~/.profile#envpulse-path",
        }
    }

    fn value_kind_hint(&self) -> Option<String> {
        match self.platform.platform_kind() {
            PlatformKind::Windows => Some("REG_EXPAND_SZ".to_string()),
            PlatformKind::Linux => Some("Shell 托管块".to_string()),
        }
    }

    /// 判重键：展开环境变量 + 去除末尾斜杠 + Windows 大小写不敏感
    fn norm_key(&self, raw_or_expanded: &str) -> String {
        let expanded = expand_path_vars(raw_or_expanded);
        let trimmed = expanded
            .to_string_lossy()
            .trim()
            .trim_end_matches(['\\', '/'])
            .to_string();
        if self.platform.platform_kind() == PlatformKind::Windows {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed
        }
    }

    fn read_managed_or_user_entries(&self) -> Result<Vec<String>> {
        if self.platform.platform_kind() == PlatformKind::Linux {
            if let Some(managed) = self.platform.read_managed_user_path()? {
                return Ok(managed);
            }
        }
        Ok(self
            .platform
            .read_static_path()?
            .into_iter()
            .filter(|e| e.scope == PathScope::User)
            .map(|e| e.raw)
            .collect())
    }

    fn compute_user_path_state(&self) -> Result<UserPathPlanState> {
        let static_entries = self.platform.read_static_path()?;
        let sys_norms: HashSet<String> = static_entries
            .iter()
            .filter(|e| e.scope == PathScope::System)
            .map(|e| self.norm_key(&e.raw))
            .collect();

        let managed_linux = if self.platform.platform_kind() == PlatformKind::Linux {
            self.platform.read_managed_user_path()?
        } else {
            None
        };

        let mut before_entries = Vec::new();
        let mut after_entries = Vec::new();
        let mut seen_user = HashSet::new();
        let mut removed_missing = 0usize;
        let mut removed_dup = 0usize;

        if let Some(managed) = managed_linux {
            for raw in managed {
                let norm = self.norm_key(&raw);
                let expanded = expand_path_vars(&raw);
                let exp_str = expanded.to_string_lossy();
                let has_unexpanded_var = exp_str.contains('$') || exp_str.contains('%');
                let exists = has_unexpanded_var || expanded.exists();
                before_entries.push(raw.clone());
                if !exists {
                    removed_missing += 1;
                } else if !seen_user.insert(norm.clone()) || sys_norms.contains(&norm) {
                    removed_dup += 1;
                } else {
                    after_entries.push(raw);
                }
            }
        } else {
            for e in static_entries {
                if e.scope != PathScope::User {
                    continue;
                }
                before_entries.push(e.raw.clone());
                let norm = self.norm_key(&e.raw);
                if !e.exists {
                    removed_missing += 1;
                } else if !seen_user.insert(norm.clone()) || sys_norms.contains(&norm) {
                    removed_dup += 1;
                } else {
                    // 严格保留原始未展开变量（如 %USERPROFILE%）
                    after_entries.push(e.raw);
                }
            }
        }

        let needs_expand_sz_repair = self.platform.user_path_is_expand_sz() == Some(false);
        Ok(UserPathPlanState {
            before_entries,
            after_entries,
            removed_missing,
            removed_dup,
            needs_expand_sz_repair,
        })
    }
}

impl SafeFixer for PathCleanupFixer<'_> {
    fn plan(&self) -> Result<(FixPlan, Vec<TargetFingerprint>)> {
        let st = self.compute_user_path_state()?;
        let target_uri = self.target_uri().to_string();
        let raw_before = st.before_entries.join(";");
        let fp = compute_text_fingerprint(target_uri.clone(), &raw_before);

        if st.removed_missing == 0 && st.removed_dup == 0 && !st.needs_expand_sz_repair {
            anyhow::bail!("用户级 PATH 中没有可清理的重复/失效目录（若问题仅存在于系统级 HKLM，请使用管理员权限在系统环境变量中处理）");
        }

        let plan_id = format!("plan_path_{}", &uuid::Uuid::new_v4().to_string()[..8]);
        let mut parts = Vec::new();
        if st.removed_missing > 0 {
            parts.push(format!("移除 {} 条失效目录", st.removed_missing));
        }
        if st.removed_dup > 0 {
            parts.push(format!("移除 {} 条重复/跨层冗余目录", st.removed_dup));
        }
        if st.needs_expand_sz_repair {
            parts.push("恢复 REG_EXPAND_SZ 类型".to_string());
        }
        let summary = format!(
            "清理用户级 PATH：{}（保留原始未展开变量与系统 PATH）",
            parts.join("、")
        );

        let diff = FileDiff {
            target_uri,
            value_kind_hint: self.value_kind_hint(),
            before: st.before_entries.join("\n"),
            after: st.after_entries.join("\n"),
            existed: Some(true),
        };

        Ok((
            FixPlan {
                plan_id,
                finding_id: "PATH_CLEANUP".to_string(),
                summary,
                impact: Some(
                    "精简用户级 PATH 中的无效与重复项并保持 REG_EXPAND_SZ 类型，新开终端即刻生效。"
                        .to_string(),
                ),
                diffs: vec![diff],
                requires_elevation: false,
                can_rollback: true,
            },
            vec![fp],
        ))
    }

    fn apply_verified(&self, receipt: &SnapshotReceipt) -> Result<VerifyStatus> {
        let st = self.compute_user_path_state()?;
        let target_uri = self.target_uri();
        let current_fp = compute_text_fingerprint(target_uri, &st.before_entries.join(";"));

        // 1. TOCTOU 并发防覆盖校验
        assert_fingerprints_unchanged(receipt.fingerprints(), &[current_fp])?;

        // 2. 写入用户级 PATH（Windows 保持 REG_EXPAND_SZ + WM_SETTINGCHANGE）
        if let Err(write_err) = self.platform.write_user_path(&st.after_entries) {
            return match rollback_snapshot_with_platform_force_in(
                &self.snapshots_root,
                receipt.snapshot_id(),
                self.platform,
                true,
            ) {
                Ok(rep) if rep.verified && !rep.needs_confirmation => {
                    Ok(VerifyStatus::FailedAndRolledBack {
                        reason: format!("写入用户级 PATH 失败（{write_err}），已自动回滚原值"),
                    })
                }
                Ok(rep) => Ok(VerifyStatus::RollbackFailed {
                    reason: format!("写入失败（{write_err}）且回滚校验未通过: {}", rep.message),
                    snapshot_id: receipt.snapshot_id().to_string(),
                }),
                Err(e) => Ok(VerifyStatus::RollbackFailed {
                    reason: format!("写入失败（{write_err}）且自动回滚失败: {e}"),
                    snapshot_id: receipt.snapshot_id().to_string(),
                }),
            };
        }

        // 3. 写后回读 Verify
        let reread_entries = self.read_managed_or_user_entries()?;

        let expand_sz_ok = self.platform.user_path_is_expand_sz() != Some(false);
        if reread_entries == st.after_entries && expand_sz_ok {
            let after_fp = compute_text_fingerprint(target_uri, &reread_entries.join(";"));
            let _ = record_after_fingerprints_in(
                &self.snapshots_root,
                receipt.snapshot_id(),
                vec![after_fp],
            );
            return Ok(VerifyStatus::Passed {
                message: format!(
                    "已安全更新用户级 PATH（保留 {} 条有效条目）并广播环境变量生效，新打开终端立即生效",
                    st.after_entries.len()
                ),
            });
        }

        // 4. 校验失败自动回滚
        match rollback_snapshot_with_platform_force_in(
            &self.snapshots_root,
            receipt.snapshot_id(),
            self.platform,
            true,
        ) {
            Ok(rep) if rep.verified && !rep.needs_confirmation => {
                Ok(VerifyStatus::FailedAndRolledBack {
                    reason: "写后回读 PATH 与预期不一致或 REG_EXPAND_SZ 受损，已自动回滚原值"
                        .to_string(),
                })
            }
            Ok(rep) => Ok(VerifyStatus::RollbackFailed {
                reason: format!("写后校验失败且自动回滚校验未通过: {}", rep.message),
                snapshot_id: receipt.snapshot_id().to_string(),
            }),
            Err(e) => Ok(VerifyStatus::RollbackFailed {
                reason: format!("写后校验失败且自动回滚失败: {e}"),
                snapshot_id: receipt.snapshot_id().to_string(),
            }),
        }
    }
}
