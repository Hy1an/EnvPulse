use crate::model::{FixPlan, TargetFingerprint, VerifyStatus};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GuardError {
    #[error("目标 {target_uri} 在预览后已被外部程序修改，已中止写入，请重新体检并预览 Diff")]
    ConcurrentModification { target_uri: String },

    #[error("无法读取目标指纹 {target_uri}: {source}")]
    FingerprintReadFailed {
        target_uri: String,
        #[source]
        source: std::io::Error,
    },
}

/// 写前快照凭据（Typestate 护栏）
/// 字段全部私有，仅允许同 crate 内的 snapshot 模块在备份成功落盘后构造
#[derive(Debug, Clone)]
pub struct SnapshotReceipt {
    snapshot_id: String,
    fingerprints: Vec<TargetFingerprint>,
    planned_diffs_after: BTreeMap<String, String>,
}

impl SnapshotReceipt {
    /// 仅限 `repair::snapshot` 模块内部调用
    pub(crate) fn issue(
        snapshot_id: String,
        fingerprints: Vec<TargetFingerprint>,
        planned_diffs_after: BTreeMap<String, String>,
    ) -> Self {
        Self {
            snapshot_id,
            fingerprints,
            planned_diffs_after,
        }
    }

    pub fn snapshot_id(&self) -> &str {
        &self.snapshot_id
    }

    pub fn fingerprints(&self) -> &[TargetFingerprint] {
        &self.fingerprints
    }

    /// 返回写前快照中对应目标 URI 的已预览 `diff.after`（若快照未附带该 Diff 则返回 None）
    pub fn planned_diff_after(&self, target_uri: &str) -> Option<&str> {
        self.planned_diffs_after.get(target_uri).map(String::as_str)
    }
}

/// 计算本地文件的当前内容指纹（SHA-256 + mtime）
pub fn compute_file_fingerprint(path: &Path) -> Result<TargetFingerprint, GuardError> {
    let target_uri = format!("file://{}", path.display());
    let bytes = fs::read(path).map_err(|source| GuardError::FingerprintReadFailed {
        target_uri: target_uri.clone(),
        source,
    })?;

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let content_sha256 = format!("{:x}", hasher.finalize());

    let modified_epoch_ms = fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64);

    Ok(TargetFingerprint {
        target_uri,
        content_sha256,
        modified_epoch_ms,
    })
}

/// 计算任意字符串内容（如注册表键值）的指纹
pub fn compute_text_fingerprint(target_uri: impl Into<String>, content: &str) -> TargetFingerprint {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    TargetFingerprint {
        target_uri: target_uri.into(),
        content_sha256: format!("{:x}", hasher.finalize()),
        modified_epoch_ms: None,
    }
}

/// TOCTOU 并发防覆盖校验：写入前复核当前指纹与预览期指纹是否严格一致
pub fn assert_fingerprints_unchanged(
    expected: &[TargetFingerprint],
    current: &[TargetFingerprint],
) -> Result<(), GuardError> {
    if expected.is_empty() && !current.is_empty() {
        return Err(GuardError::ConcurrentModification {
            target_uri: current[0].target_uri.clone(),
        });
    }
    for exp in expected {
        let matched = current.iter().find(|cur| cur.target_uri == exp.target_uri);

        match matched {
            Some(cur) if cur.content_sha256 == exp.content_sha256 => continue,
            _ => {
                return Err(GuardError::ConcurrentModification {
                    target_uri: exp.target_uri.clone(),
                });
            }
        }
    }
    for cur in current {
        if !expected.iter().any(|exp| exp.target_uri == cur.target_uri) {
            return Err(GuardError::ConcurrentModification {
                target_uri: cur.target_uri.clone(),
            });
        }
    }
    Ok(())
}

/// 所有白名单修复器必须实现的统一契约
pub trait SafeFixer: Send + Sync {
    /// 阶段 1：只读计算精确 Diff 与目标写前指纹
    fn plan(&self) -> Result<(FixPlan, Vec<TargetFingerprint>)>;

    /// 阶段 2：必须持有写前快照凭据才能执行；内部须调用 assert_fingerprints_unchanged 并在写后执行 Verify
    fn apply_verified(&self, receipt: &SnapshotReceipt) -> Result<VerifyStatus>;
}
