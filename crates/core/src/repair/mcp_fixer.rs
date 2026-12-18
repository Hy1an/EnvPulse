use crate::model::{
    CanonicalMcpSpec, FileDiff, FixPlan, SupportLevel, TargetFingerprint, VerifyStatus,
};
use crate::platform::current_platform;
use crate::repair::guard::{
    assert_fingerprints_unchanged, compute_file_fingerprint, GuardError, SafeFixer, SnapshotReceipt,
};
use crate::repair::mcp_codec::{
    patch_mcp_env, read_mcp_spec, redact_sensitive_diff, remove_mcp, upsert_mcp, validate_syntax,
    McpDialect,
};
use crate::repair::snapshot::{
    atomic_write_bytes, record_after_fingerprints_in, rollback_snapshot_with_platform_force_in,
};
use crate::rules::{app_data_dir, AgentRule};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpSyncOp {
    Enable {
        spec: CanonicalMcpSpec,
    },
    Disable {
        mcp_name: String,
    },
    PatchEnv {
        mcp_name: String,
        env_updates: BTreeMap<String, String>,
    },
}

pub struct McpSyncFixer {
    target_agent_id: String,
    target_agent_name: String,
    dialect: McpDialect,
    config_path: PathBuf,
    op: McpSyncOp,
    snapshots_root: PathBuf,
}

impl McpSyncFixer {
    pub fn from_agent_rule(agent: &AgentRule, op: McpSyncOp) -> Result<Self> {
        if agent.support_level != SupportLevel::Full {
            anyhow::bail!(
                "安全拦截：「{}」兼容等级为 {:?}，仅对 Full 支持等级的 Agent 开放 MCP 写入",
                agent.display_name,
                agent.support_level
            );
        }
        let schema = agent
            .mcp_schema
            .as_deref()
            .with_context(|| format!("Agent「{}」未声明 mcp_schema", agent.display_name))?;
        let dialect = McpDialect::from_schema(schema)
            .with_context(|| format!("不支持的 MCP 方言: {schema}"))?;
        let config_path = agent
            .effective_mcp_config()
            .with_context(|| format!("Agent「{}」未声明 mcp_config 路径", agent.display_name))?;

        Ok(Self {
            target_agent_id: agent.id.clone(),
            target_agent_name: agent.display_name.clone(),
            dialect,
            config_path,
            op,
            snapshots_root: app_data_dir().join("snapshots"),
        })
    }

    pub fn with_path(
        target_agent_id: impl Into<String>,
        target_agent_name: impl Into<String>,
        dialect: McpDialect,
        config_path: PathBuf,
        op: McpSyncOp,
        snapshots_root: PathBuf,
    ) -> Self {
        Self {
            target_agent_id: target_agent_id.into(),
            target_agent_name: target_agent_name.into(),
            dialect,
            config_path,
            op,
            snapshots_root,
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    fn compute_next_content(&self, current_content: &str) -> Result<String> {
        match &self.op {
            McpSyncOp::Enable { spec } => upsert_mcp(self.dialect, current_content, spec),
            McpSyncOp::Disable { mcp_name } => remove_mcp(self.dialect, current_content, mcp_name),
            McpSyncOp::PatchEnv {
                mcp_name,
                env_updates,
            } => patch_mcp_env(self.dialect, current_content, mcp_name, env_updates),
        }
    }

    fn current_fingerprint(&self) -> Result<(bool, String, TargetFingerprint)> {
        let uri = format!("file://{}", self.config_path.display());
        match fs::read(&self.config_path) {
            Ok(bytes) => {
                let mut hasher = Sha256::new();
                hasher.update(&bytes);
                let content_sha256 = format!("{:x}", hasher.finalize());
                let modified_epoch_ms = fs::metadata(&self.config_path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64);
                let content = String::from_utf8(bytes).with_context(|| {
                    format!(
                        "配置文件不是有效的 UTF-8 文本: {}",
                        self.config_path.display()
                    )
                })?;
                Ok((
                    true,
                    content,
                    TargetFingerprint {
                        target_uri: uri,
                        content_sha256,
                        modified_epoch_ms,
                    },
                ))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok((
                false,
                String::new(),
                TargetFingerprint {
                    target_uri: uri,
                    content_sha256: "__ENVPULSE_FILE_ABSENT__".to_string(),
                    modified_epoch_ms: None,
                },
            )),
            Err(e) => Err(GuardError::FingerprintReadFailed {
                target_uri: uri,
                source: e,
            }
            .into()),
        }
    }

    fn mcp_name(&self) -> &str {
        match &self.op {
            McpSyncOp::Enable { spec } => &spec.name,
            McpSyncOp::Disable { mcp_name } | McpSyncOp::PatchEnv { mcp_name, .. } => mcp_name,
        }
    }
}

impl SafeFixer for McpSyncFixer {
    fn plan(&self) -> Result<(FixPlan, Vec<TargetFingerprint>)> {
        let (existed, before_content, fp) = self.current_fingerprint()?;

        if existed {
            validate_syntax(self.dialect, &before_content)?;
        }

        let after_content = self.compute_next_content(&before_content)?;
        let action_desc = match &self.op {
            McpSyncOp::Enable { spec } => {
                format!("同步 MCP「{}」→ {}", spec.name, self.target_agent_name)
            }
            McpSyncOp::Disable { mcp_name } => {
                format!("从 {} 移除 MCP「{}」", self.target_agent_name, mcp_name)
            }
            McpSyncOp::PatchEnv { mcp_name, .. } => {
                format!(
                    "补全 {} 中 MCP「{}」环境变量",
                    self.target_agent_name, mcp_name
                )
            }
        };

        let plan_id = format!(
            "plan_mcp_{}_{}",
            self.target_agent_id,
            &uuid::Uuid::new_v4().to_string()[..8]
        );
        let target_uri = format!("file://{}", self.config_path.display());

        let diff = FileDiff {
            target_uri,
            value_kind_hint: Some(match self.dialect {
                McpDialect::CodexToml => "TOML (toml_edit 无损)".to_string(),
                McpDialect::OpenCodeJsonc => "JSONC (CST 无损)".to_string(),
                McpDialect::ClaudeJson | McpDialect::StandardJson => "JSON (CST 无损)".to_string(),
            }),
            // 预览 Diff 隐藏敏感环境变量值
            before: redact_sensitive_diff(&before_content),
            after: redact_sensitive_diff(&after_content),
            existed: Some(existed),
        };

        Ok((
            FixPlan {
                plan_id,
                finding_id: format!("MCP_SYNC_{}", self.mcp_name()),
                summary: action_desc,
                impact: Some(
                    "将无损更新对应 Agent 的 MCP 配置文件并保留原注释，重开或刷新宿主即生效。"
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
        let (existed, before_content, current_fp) = self.current_fingerprint()?;

        // 1. TOCTOU 并发防覆盖校验
        assert_fingerprints_unchanged(receipt.fingerprints(), &[current_fp])?;

        // 1.5 Disable 时若目标文件原本不存在，直接作为幂等无动作完成，避免凭空创建空配置文件
        if matches!(self.op, McpSyncOp::Disable { .. }) && !existed {
            return Ok(VerifyStatus::Passed {
                message: format!(
                    "{} 的配置文件尚不存在，无需移除 MCP「{}」",
                    self.target_agent_name,
                    self.mcp_name()
                ),
            });
        }

        // 2. 再次校验原语法与计算写入内容（写入真实完整 env 值）
        if !before_content.trim().is_empty() {
            validate_syntax(self.dialect, &before_content)?;
        }
        let next_content = self.compute_next_content(&before_content)?;

        // 3. 原子写入目标文件
        atomic_write_bytes(&self.config_path, next_content.as_bytes())?;

        // 4. 写后回读并用 Codec 重新解析验证（标准 JSON 额外要求严格 serde_json 语法通过）
        let verify_ok = match fs::read_to_string(&self.config_path) {
            Ok(reread) => {
                let strict_json_ok = match self.dialect {
                    McpDialect::StandardJson | McpDialect::ClaudeJson => {
                        serde_json::from_str::<serde_json::Value>(
                            reread.trim_start_matches('\u{feff}'),
                        )
                        .is_ok()
                    }
                    _ => true,
                };
                if !strict_json_ok {
                    false
                } else {
                    match read_mcp_spec(self.dialect, &reread, self.mcp_name()) {
                        Ok(found_opt) => match &self.op {
                            McpSyncOp::Enable { spec } => found_opt.as_ref().is_some_and(|f| {
                                f.name == spec.name
                                    && f.enabled == spec.enabled
                                    && f.transport == spec.transport
                            }),
                            McpSyncOp::Disable { .. } => found_opt.is_none(),
                            McpSyncOp::PatchEnv { env_updates, .. } => {
                                found_opt.as_ref().is_some_and(|f| {
                                    if let crate::model::CanonicalMcpTransport::Stdio {
                                        ref env,
                                        ..
                                    } = f.transport
                                    {
                                        env_updates.iter().all(|(k, v)| env.get(k) == Some(v))
                                    } else {
                                        false
                                    }
                                })
                            }
                        },
                        Err(_) => false,
                    }
                }
            }
            Err(_) => false,
        };

        if verify_ok {
            if let Ok(after_fp) = compute_file_fingerprint(&self.config_path) {
                let _ = record_after_fingerprints_in(
                    &self.snapshots_root,
                    receipt.snapshot_id(),
                    vec![after_fp],
                );
            }
            return Ok(VerifyStatus::Passed {
                message: format!(
                    "已安全同步 {} 的 MCP「{}」配置（保留原注释与格式），回读校验通过",
                    self.target_agent_name,
                    self.mcp_name()
                ),
            });
        }

        // 5. 失败自动回滚并核验回滚状态
        let platform = current_platform();
        match rollback_snapshot_with_platform_force_in(
            &self.snapshots_root,
            receipt.snapshot_id(),
            platform.as_ref(),
            true,
        ) {
            Ok(rep) if rep.verified && !rep.needs_confirmation => {
                Ok(VerifyStatus::FailedAndRolledBack {
                    reason: "写后回读 Codec 解析校验未通过，已自动回滚原配置".to_string(),
                })
            }
            Ok(rep) => Ok(VerifyStatus::RollbackFailed {
                reason: format!("写后校验失败，且自动回滚回读未通过: {}", rep.message),
                snapshot_id: receipt.snapshot_id().to_string(),
            }),
            Err(e) => Ok(VerifyStatus::RollbackFailed {
                reason: format!("写后校验失败且自动回滚失败: {e}"),
                snapshot_id: receipt.snapshot_id().to_string(),
            }),
        }
    }
}
