use crate::model::{
    enrich_finding, Confidence, Evidence, ExternalLookupLink, FileDiff, Finding, FixPlan,
    FullScanReport, IssueTier, NetworkHealthReport, ReadinessReport, Severity, TargetFingerprint,
    WebRtcLeakStatus,
};
use crate::platform::{current_platform, PathScope, PlatformAdapter};
use crate::repair::guard::{compute_file_fingerprint, compute_text_fingerprint, SnapshotReceipt};
use crate::rules::app_data_dir;
use crate::scanner::cache::norm_path_str;
use anyhow::{Context, Result};
use chrono::{Local, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_PLAN_TTL_SECS: i64 = 900;
static LATEST_SCAN_LOCK: Mutex<()> = Mutex::new(());

pub fn validate_safe_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        anyhow::bail!("非法的标识符格式: {id}");
    }
    Ok(())
}

pub fn compute_action_hash<T: Serialize>(payload: &T) -> Result<String> {
    let raw = serde_json::to_vec(payload)?;
    let mut hasher = Sha256::new();
    hasher.update(&raw);
    Ok(format!("{:x}", hasher.finalize()))
}

fn file_sha256_hex(path: &Path) -> Result<String> {
    let bytes = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(format!("{:x}", hasher.finalize()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFileBackup {
    pub original_path: PathBuf,
    pub backup_filename: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDirBackup {
    pub original_path: PathBuf,
    pub backup_dirname: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub snapshot_id: String,
    pub created_at: String,
    pub description: String,
    #[serde(default)]
    pub kind: String,
    pub fingerprints: Vec<TargetFingerprint>,
    #[serde(default)]
    pub after_fingerprints: Vec<TargetFingerprint>,
    pub file_backups: Vec<SnapshotFileBackup>,
    #[serde(default)]
    pub created_files: Vec<PathBuf>,
    #[serde(default)]
    pub dir_backups: Vec<SnapshotDirBackup>,
    #[serde(default)]
    pub created_links: Vec<PathBuf>,
    #[serde(default)]
    pub diffs: Vec<FileDiff>,
    #[serde(default)]
    pub rolled_back_at: Option<String>,
}

impl SnapshotMeta {
    pub fn is_audit_only(&self) -> bool {
        matches!(
            self.kind.as_str(),
            "cache_trash" | "plugin_trash" | "process_terminate"
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackReport {
    pub meta: SnapshotMeta,
    pub verified: bool,
    #[serde(default)]
    pub needs_confirmation: bool,
    #[serde(default)]
    pub conflict_diff: Option<SnapshotDiffDetail>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPlan {
    pub plan: FixPlan,
    pub fingerprints: Vec<TargetFingerprint>,
    pub created_at_epoch_secs: i64,
    pub ttl_secs: i64,
    #[serde(default)]
    pub action_tag: Option<String>,
    #[serde(default)]
    pub action_hash: Option<String>,
}

pub fn save_latest_scan(report: &FullScanReport) -> Result<()> {
    let _guard = LATEST_SCAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let scans_dir = app_data_dir().join("scans");
    fs::create_dir_all(&scans_dir)?;
    let latest_path = scans_dir.join("latest.json");
    let json = serde_json::to_string_pretty(report)?;
    atomic_write_bytes(&latest_path, json.as_bytes())?;

    let hist_name = format!("scan_{}.json", Local::now().format("%Y%m%d_%H%M%S"));
    let _ = atomic_write_bytes(&scans_dir.join(hist_name), json.as_bytes());
    prune_old_entries(&scans_dir, "scan_", 20);
    Ok(())
}

pub fn update_latest_scan_only(report: &FullScanReport) -> Result<()> {
    let _guard = LATEST_SCAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let scans_dir = app_data_dir().join("scans");
    fs::create_dir_all(&scans_dir)?;
    let latest_path = scans_dir.join("latest.json");
    let json = serde_json::to_string_pretty(report)?;
    atomic_write_bytes(&latest_path, json.as_bytes())?;
    Ok(())
}

pub fn current_host_fingerprint() -> String {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default();
    let home = dirs::home_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"|");
    hasher.update(host.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(home.trim().to_ascii_lowercase().as_bytes());
    format!("{:x}", hasher.finalize())
}

pub fn load_latest_scan() -> Option<FullScanReport> {
    let _guard = LATEST_SCAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = app_data_dir().join("scans").join("latest.json");
    let raw = fs::read_to_string(path).ok()?;
    let report: FullScanReport = serde_json::from_str(&raw).ok()?;
    // 防止便携包误带 ./data/ 到另一台电脑后展示上一台机器的缓存扫描结果
    let cur_fp = current_host_fingerprint();
    if report.snapshot.host_fingerprint.as_deref() != Some(cur_fp.as_str()) {
        return None;
    }
    Some(report)
}

pub fn build_webrtc_leak_finding(status: &WebRtcLeakStatus) -> Option<Finding> {
    let WebRtcLeakStatus::WebRtcUdpLeak {
        exposed_ip,
        exposed_country,
        proxy_country,
    } = status
    else {
        return None;
    };
    let mut f = Finding {
        id: "finding_net_webrtc_leak".to_string(),
        rule_code: "NET_WEBRTC_LEAK".to_string(),
        severity: Severity::Warning,
        confidence: Confidence::Confirmed,
        title: format!("检测到 WebRTC / UDP 公网泄露（暴露 {exposed_country} 真实 IP）"),
        explanation: "浏览器 / Electron WebRTC STUN 探测穿透代理暴露了真实公网 IP，说明 UDP 流量未经过代理或 TUN 接管。".to_string(),
        affected_tools: vec!["WebView / Browser".to_string(), "Electron Apps".to_string()],
        evidences: vec![Evidence {
            source: "probe:webrtc".to_string(),
            summary: format!("srflx_ip={exposed_ip} ({exposed_country}) vs proxy={proxy_country:?}"),
            raw_detail: format!("WebRTC srflx={exposed_ip} ({exposed_country})"),
        }],
        fix_plan_id: None,
        ..Default::default()
    };
    enrich_finding(&mut f);
    Some(f)
}

#[derive(Debug, Clone)]
pub struct WebRtcPatchBinding {
    pub expected_scan_id: String,
    pub expected_refresh_id: Option<String>,
    pub expected_host_fingerprint: String,
    pub patch_history: bool,
}

fn sort_findings_in_place(findings: &mut [Finding]) {
    findings.sort_by_key(|f| {
        let tier_rank = match f.issue_tier {
            IssueTier::ActionRequired => 0,
            IssueTier::Optional => 1,
        };
        let sev_rank = match f.severity {
            Severity::Blocker => 0,
            Severity::Warning => 1,
            Severity::Info => 2,
        };
        (tier_rank, sev_rank)
    });
}

fn apply_webrtc_patch_to_report(
    report: &mut FullScanReport,
    status: &WebRtcLeakStatus,
    finding: &Option<Finding>,
) {
    report.snapshot.network.leak_report.webrtc = status.clone();
    let mut next_findings: Vec<Finding> = report
        .snapshot
        .findings
        .drain(..)
        .filter(|f| f.rule_code != "NET_WEBRTC_LEAK")
        .collect();
    if let Some(ref f) = finding {
        next_findings.insert(0, f.clone());
    }
    sort_findings_in_place(&mut next_findings);
    report.snapshot.findings = next_findings;
}

/// 生成网络刷新唯一标识（复用 core 的 uuid 依赖，避免在桌面壳新增依赖）
pub fn new_refresh_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// 单独网络刷新合并参数对象
pub struct NetworkRefreshMerge<'a> {
    pub expected_scan_id: &'a str,
    pub expected_host_fp: &'a str,
    pub refresh_id: &'a str,
    pub network: &'a NetworkHealthReport,
    pub egress_lookup_links: &'a [ExternalLookupLink],
    pub net_findings: &'a [Finding],
    pub readiness_report: Option<&'a ReadinessReport>,
    pub readiness_findings: Option<&'a [Finding]>,
    pub offline_mode: bool,
}

/// 在 `LATEST_SCAN_LOCK` 保护下，将一次单独网络刷新的结果合并回 `latest.json`：
/// 仅当磁盘上的 `latest.json` 与发起刷新时的 `scan_id` 和当前主机指纹完全一致时才落盘，
/// 防止晚返回的网络刷新覆盖新的全盘扫描或跨主机缓存；且绝不修改任何历史 `scan_*.json`。
pub fn merge_network_refresh_into_latest(merge: &NetworkRefreshMerge<'_>) -> Result<bool> {
    let _guard = LATEST_SCAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let scans_dir = app_data_dir().join("scans");
    merge_network_refresh_into_latest_in(&scans_dir, merge)
}

pub fn merge_network_refresh_into_latest_in(
    scans_dir: &Path,
    merge: &NetworkRefreshMerge<'_>,
) -> Result<bool> {
    if merge.offline_mode {
        return Ok(false);
    }
    let latest_path = scans_dir.join("latest.json");
    let Ok(raw) = fs::read_to_string(&latest_path) else {
        return Ok(false);
    };
    let Ok(mut cached) = serde_json::from_str::<FullScanReport>(&raw) else {
        return Ok(false);
    };
    if cached.snapshot.host_fingerprint.as_deref() != Some(merge.expected_host_fp) {
        return Ok(false);
    }
    if cached.snapshot.scan_id != merge.expected_scan_id {
        return Ok(false);
    }
    cached.offline_mode = false;
    cached.egress_lookup_links = merge.egress_lookup_links.to_vec();
    cached.snapshot.network = merge.network.clone();
    cached.snapshot.network_refresh_id = Some(merge.refresh_id.to_string());
    if let Some(rep) = merge.readiness_report {
        cached.readiness_report = rep.clone();
    }
    let non_net: Vec<Finding> = cached
        .snapshot
        .findings
        .into_iter()
        .filter(|f| {
            !f.rule_code.starts_with("NET_")
                && (merge.readiness_findings.is_none() || !f.rule_code.starts_with("READINESS_"))
        })
        .collect();
    let mut merged = merge.net_findings.to_vec();
    if let Some(rf) = merge.readiness_findings {
        merged.extend(rf.iter().cloned());
    }
    merged.extend(non_net);
    sort_findings_in_place(&mut merged);
    cached.snapshot.findings = merged;
    let json = serde_json::to_string_pretty(&cached)?;
    atomic_write_bytes(&latest_path, json.as_bytes())?;
    Ok(true)
}

pub fn patch_latest_scan_webrtc_bound(
    status: &WebRtcLeakStatus,
    binding: &WebRtcPatchBinding,
) -> Result<(Option<Finding>, bool)> {
    let _guard = LATEST_SCAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let scans_dir = app_data_dir().join("scans");
    patch_latest_scan_webrtc_bound_in(&scans_dir, status, binding)
}

/// 将异步 WebRTC 结果绑定回发起它的扫描或网络刷新：
/// - 必须匹配主机指纹、`scan_id` 与 `network_refresh_id`，防止旧请求覆盖新扫描或跨主机误写；
/// - 仅当 `patch_history == true` 且非单独网络刷新（`expected_refresh_id.is_none()`）时，
///   才原地读取并仅修补对应历史归档中的 `webrtc` 与 `NET_WEBRTC_LEAK` 字段，严禁用 `latest.json` 整份覆盖历史。
pub fn patch_latest_scan_webrtc_bound_in(
    scans_dir: &Path,
    status: &WebRtcLeakStatus,
    binding: &WebRtcPatchBinding,
) -> Result<(Option<Finding>, bool)> {
    let finding = build_webrtc_leak_finding(status);
    let latest_path = scans_dir.join("latest.json");
    let Ok(raw) = fs::read_to_string(&latest_path) else {
        return Ok((finding, false));
    };
    let Ok(mut cached) = serde_json::from_str::<FullScanReport>(&raw) else {
        return Ok((finding, false));
    };
    if cached.snapshot.host_fingerprint.as_deref()
        != Some(binding.expected_host_fingerprint.as_str())
    {
        return Ok((finding, false));
    }
    if cached.snapshot.scan_id != binding.expected_scan_id {
        return Ok((finding, false));
    }
    if cached.snapshot.network_refresh_id.as_deref() != binding.expected_refresh_id.as_deref() {
        return Ok((finding, false));
    }
    if cached.offline_mode && !matches!(status, WebRtcLeakStatus::Offline) {
        return Ok((finding, false));
    }

    apply_webrtc_patch_to_report(&mut cached, status, &finding);
    let latest_json = serde_json::to_string_pretty(&cached)?;
    atomic_write_bytes(&latest_path, latest_json.as_bytes())?;

    // 仅本次全扫（无 network_refresh_id）允许原地补丁对应历史归档的 WebRTC 字段，绝不整份覆盖
    if binding.patch_history
        && binding.expected_refresh_id.is_none()
        && cached.snapshot.network_refresh_id.is_none()
    {
        if let Ok(entries) = fs::read_dir(scans_dir) {
            let mut hist_files: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|ent| ent.path()))
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("scan_") && n.ends_with(".json"))
                })
                .collect();
            hist_files.sort();
            for hist_path in hist_files.into_iter().rev() {
                let Ok(h_raw) = fs::read_to_string(&hist_path) else {
                    continue;
                };
                let Ok(mut h_report) = serde_json::from_str::<FullScanReport>(&h_raw) else {
                    continue;
                };
                if h_report.snapshot.host_fingerprint.as_deref()
                    != Some(binding.expected_host_fingerprint.as_str())
                {
                    continue;
                }
                if h_report.snapshot.scan_id != binding.expected_scan_id {
                    continue;
                }
                if h_report.snapshot.scanned_at_epoch_ms != cached.snapshot.scanned_at_epoch_ms {
                    continue;
                }
                if h_report.snapshot.network_refresh_id.is_some() {
                    continue;
                }
                if h_report.offline_mode && !matches!(status, WebRtcLeakStatus::Offline) {
                    break;
                }
                apply_webrtc_patch_to_report(&mut h_report, status, &finding);
                if let Ok(h_json) = serde_json::to_string_pretty(&h_report) {
                    let _ = atomic_write_bytes(&hist_path, h_json.as_bytes());
                }
                break;
            }
        }
    }
    Ok((finding, true))
}

pub fn patch_latest_scan_webrtc(status: &WebRtcLeakStatus) -> Result<Option<Finding>> {
    let _guard = LATEST_SCAN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let scans_dir = app_data_dir().join("scans");
    patch_latest_scan_webrtc_in(&scans_dir, status)
}

/// 兼容旧签名的无绑定补丁：仅在 `latest.json` 非离线且未发生网络刷新时更新 `latest.json`，绝不触碰历史归档。
pub fn patch_latest_scan_webrtc_in(
    scans_dir: &Path,
    status: &WebRtcLeakStatus,
) -> Result<Option<Finding>> {
    let finding = build_webrtc_leak_finding(status);
    let latest_path = scans_dir.join("latest.json");
    let Ok(raw) = fs::read_to_string(&latest_path) else {
        return Ok(finding);
    };
    let Ok(mut cached) = serde_json::from_str::<FullScanReport>(&raw) else {
        return Ok(finding);
    };
    if cached.offline_mode && !matches!(status, WebRtcLeakStatus::Offline) {
        return Ok(finding);
    }
    if cached.snapshot.network_refresh_id.is_some() {
        return Ok(finding);
    }
    apply_webrtc_patch_to_report(&mut cached, status, &finding);
    let json = serde_json::to_string_pretty(&cached)?;
    atomic_write_bytes(&latest_path, json.as_bytes())?;
    Ok(finding)
}

pub fn save_plan(plan: &FixPlan, fingerprints: &[TargetFingerprint]) -> Result<PathBuf> {
    save_plan_in(
        &app_data_dir().join("plans"),
        plan,
        fingerprints,
        None,
        None,
    )
}

pub fn save_plan_with_action(
    plan: &FixPlan,
    fingerprints: &[TargetFingerprint],
    action_tag: &str,
    action_hash: &str,
) -> Result<PathBuf> {
    save_plan_in(
        &app_data_dir().join("plans"),
        plan,
        fingerprints,
        Some(action_tag),
        Some(action_hash),
    )
}

pub fn save_plan_with_action_in(
    plans_dir: &Path,
    plan: &FixPlan,
    fingerprints: &[TargetFingerprint],
    action_tag: &str,
    action_hash: &str,
) -> Result<PathBuf> {
    save_plan_in(
        plans_dir,
        plan,
        fingerprints,
        Some(action_tag),
        Some(action_hash),
    )
}

fn save_plan_in(
    plans_dir: &Path,
    plan: &FixPlan,
    fingerprints: &[TargetFingerprint],
    action_tag: Option<&str>,
    action_hash: Option<&str>,
) -> Result<PathBuf> {
    validate_safe_id(&plan.plan_id)?;
    fs::create_dir_all(plans_dir)?;
    let now = Utc::now().timestamp();
    prune_expired_plans(plans_dir, now);
    let stored = StoredPlan {
        plan: plan.clone(),
        fingerprints: fingerprints.to_vec(),
        created_at_epoch_secs: now,
        ttl_secs: MAX_PLAN_TTL_SECS,
        action_tag: action_tag.map(|s| s.to_string()),
        action_hash: action_hash.map(|s| s.to_string()),
    };
    let path = plans_dir.join(format!("{}.json", plan.plan_id));
    let json = serde_json::to_string_pretty(&stored)?;
    atomic_write_bytes(&path, json.as_bytes())?;
    Ok(path)
}

pub fn load_plan(plan_id: &str) -> Result<StoredPlan> {
    load_plan_in(&app_data_dir().join("plans"), plan_id)
}

pub fn load_plan_in(plans_dir: &Path, plan_id: &str) -> Result<StoredPlan> {
    validate_safe_id(plan_id)?;
    let path = plans_dir.join(format!("{plan_id}.json"));
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("找不到修复计划 {plan_id}，请重新执行体检并预览 Diff"))?;
    let stored: StoredPlan = serde_json::from_str(&raw)?;
    let now = Utc::now().timestamp();
    if stored.created_at_epoch_secs > now + 5 {
        anyhow::bail!("修复计划 {plan_id} 的时间戳异常（晚于当前系统时间），请重新预览 Diff");
    }
    let effective_ttl = stored.ttl_secs.clamp(1, MAX_PLAN_TTL_SECS);
    if now.saturating_sub(stored.created_at_epoch_secs) > effective_ttl {
        let _ = fs::remove_file(&path);
        anyhow::bail!("修复计划 {plan_id} 已超过 15 分钟有效期，请重新预览 Diff");
    }
    Ok(stored)
}

pub fn verify_and_consume_plan(
    plan_id: &str,
    expected_action_tag: &str,
    expected_action_hash: Option<&str>,
) -> Result<StoredPlan> {
    verify_and_consume_plan_in(
        &app_data_dir().join("plans"),
        plan_id,
        expected_action_tag,
        expected_action_hash,
    )
}

pub fn verify_and_consume_plan_in(
    plans_dir: &Path,
    plan_id: &str,
    expected_action_tag: &str,
    expected_action_hash: Option<&str>,
) -> Result<StoredPlan> {
    validate_safe_id(plan_id)?;
    let path = plans_dir.join(format!("{plan_id}.json"));
    let claim_path = plans_dir.join(format!("{plan_id}.claiming.{}.json", uuid::Uuid::new_v4()));
    // 原子重命名抢占消费权，防止并发重复读取同一个一次性 Plan
    fs::rename(&path, &claim_path).with_context(|| {
        format!("找不到或已被消费修复计划 {plan_id}，请重新执行体检并预览 Diff")
    })?;

    let read_res = (|| -> Result<StoredPlan> {
        let raw = fs::read_to_string(&claim_path)
            .with_context(|| format!("读取修复计划 {plan_id} 失败"))?;
        let stored: StoredPlan = serde_json::from_str(&raw)?;
        let now = Utc::now().timestamp();
        if stored.created_at_epoch_secs > now + 5 {
            anyhow::bail!("修复计划 {plan_id} 的时间戳异常（晚于当前系统时间），请重新预览 Diff");
        }
        let effective_ttl = stored.ttl_secs.clamp(1, MAX_PLAN_TTL_SECS);
        if now.saturating_sub(stored.created_at_epoch_secs) > effective_ttl {
            anyhow::bail!("修复计划 {plan_id} 已超过 15 分钟有效期，请重新预览 Diff");
        }
        if stored.action_tag.as_deref() != Some(expected_action_tag) {
            let _ = fs::rename(&claim_path, &path);
            anyhow::bail!(
                "修复计划 {plan_id} 与当前操作类型不匹配（期望 {expected_action_tag}，实际 {:?}）",
                stored.action_tag
            );
        }
        match (expected_action_hash, stored.action_hash.as_deref()) {
            (Some(expected), Some(actual)) if expected == actual => {}
            (None, None) => {}
            _ => {
                let _ = fs::rename(&claim_path, &path);
                anyhow::bail!(
                    "修复计划 {plan_id} 的参数摘要与当前提交的操作不一致，请重新预览 Diff"
                );
            }
        }
        Ok(stored)
    })();

    let _ = fs::remove_file(&claim_path);
    read_res
}

fn prune_expired_plans(plans_dir: &Path, now: i64) {
    let Ok(rd) = fs::read_dir(plans_dir) else {
        return;
    };
    let mut valid_entries: Vec<(i64, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() || p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let expired = match fs::read_to_string(&p)
            .ok()
            .and_then(|raw| serde_json::from_str::<StoredPlan>(&raw).ok())
        {
            Some(st) => {
                let ttl = st.ttl_secs.clamp(1, MAX_PLAN_TTL_SECS);
                if st.created_at_epoch_secs > now + 5
                    || now.saturating_sub(st.created_at_epoch_secs) > ttl
                {
                    true
                } else {
                    valid_entries.push((st.created_at_epoch_secs, p.clone()));
                    false
                }
            }
            None => true,
        };
        if expired {
            let _ = fs::remove_file(&p);
        }
    }
    if valid_entries.len() > 50 {
        valid_entries.sort_by_key(|(ts, _)| *ts);
        let remove_count = valid_entries.len() - 50;
        for (_, old_path) in valid_entries.into_iter().take(remove_count) {
            let _ = fs::remove_file(old_path);
        }
    }
}

pub fn create_snapshot(
    description: &str,
    fingerprints: Vec<TargetFingerprint>,
    files_to_backup: &[&Path],
) -> Result<SnapshotReceipt> {
    create_snapshot_with_diffs_in(
        &app_data_dir().join("snapshots"),
        "generic",
        description,
        fingerprints,
        files_to_backup,
        &[],
    )
}

pub fn create_snapshot_in(
    snapshots_root: &Path,
    description: &str,
    fingerprints: Vec<TargetFingerprint>,
    files_to_backup: &[&Path],
) -> Result<SnapshotReceipt> {
    create_snapshot_with_diffs_in(
        snapshots_root,
        "generic",
        description,
        fingerprints,
        files_to_backup,
        &[],
    )
}

pub fn create_snapshot_with_diffs(
    kind: &str,
    description: &str,
    fingerprints: Vec<TargetFingerprint>,
    files_to_backup: &[&Path],
    diffs: &[FileDiff],
) -> Result<SnapshotReceipt> {
    create_snapshot_with_diffs_in(
        &app_data_dir().join("snapshots"),
        kind,
        description,
        fingerprints,
        files_to_backup,
        diffs,
    )
}

pub fn create_snapshot_with_diffs_in(
    snapshots_root: &Path,
    kind: &str,
    description: &str,
    fingerprints: Vec<TargetFingerprint>,
    files_to_backup: &[&Path],
    diffs: &[FileDiff],
) -> Result<SnapshotReceipt> {
    create_snapshot_full_in(
        snapshots_root,
        kind,
        description,
        fingerprints,
        files_to_backup,
        &[],
        &[],
        diffs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn create_snapshot_full_in(
    snapshots_root: &Path,
    kind: &str,
    description: &str,
    fingerprints: Vec<TargetFingerprint>,
    files_to_backup: &[&Path],
    dirs_to_backup: &[&Path],
    created_links: &[PathBuf],
    diffs: &[FileDiff],
) -> Result<SnapshotReceipt> {
    fs::create_dir_all(snapshots_root)?;

    let short_id = &uuid::Uuid::new_v4().to_string()[..8];
    let snapshot_id = format!("snap_{}_{}", Utc::now().format("%Y%m%d_%H%M%S"), short_id);
    let snap_dir = snapshots_root.join(&snapshot_id);
    fs::create_dir_all(&snap_dir)?;

    let mut file_backups = Vec::new();
    let mut backed_up_norms = HashSet::new();
    let mut created_files = Vec::new();
    let mut created_norms = HashSet::new();
    for (idx, path) in files_to_backup.iter().enumerate() {
        let norm = norm_path_str(path);
        if path.is_file() {
            if !backed_up_norms.insert(norm) {
                continue;
            }
            let name = format!("file_{idx}.bak");
            fs::copy(path, snap_dir.join(&name))
                .with_context(|| format!("备份原文件失败: {}", path.display()))?;
            file_backups.push(SnapshotFileBackup {
                original_path: (*path).to_path_buf(),
                backup_filename: name,
            });
        } else if !backed_up_norms.contains(&norm) && created_norms.insert(norm) {
            created_files.push((*path).to_path_buf());
        }
    }

    for d in diffs {
        if d.existed == Some(false) {
            if let Some(p_str) = d.target_uri.strip_prefix("file://") {
                let p = PathBuf::from(p_str);
                let norm = norm_path_str(&p);
                if !backed_up_norms.contains(&norm) && created_norms.insert(norm) {
                    created_files.push(p);
                }
            }
        }
    }

    let mut dir_backups = Vec::new();
    for (idx, dir) in dirs_to_backup.iter().enumerate() {
        if dir.is_dir() {
            let dirname = format!("dir_{idx}");
            let dest = snap_dir.join(&dirname);
            copy_dir_recursive(dir, &dest)
                .with_context(|| format!("备份原目录失败: {}", dir.display()))?;
            dir_backups.push(SnapshotDirBackup {
                original_path: (*dir).to_path_buf(),
                backup_dirname: dirname,
            });
        }
    }

    let meta = SnapshotMeta {
        snapshot_id: snapshot_id.clone(),
        created_at: Utc::now().to_rfc3339(),
        description: description.to_string(),
        kind: kind.to_string(),
        fingerprints: fingerprints.clone(),
        after_fingerprints: Vec::new(),
        file_backups,
        created_files,
        dir_backups,
        created_links: created_links.to_vec(),
        diffs: diffs.to_vec(),
        rolled_back_at: None,
    };

    let meta_json = serde_json::to_string_pretty(&meta)?;
    atomic_write_bytes(&snap_dir.join("meta.json"), meta_json.as_bytes())?;
    let keep = snapshots_root
        .parent()
        .map(load_snapshot_retention_in)
        .unwrap_or(DEFAULT_SNAPSHOT_RETENTION);
    prune_old_entries(snapshots_root, "snap_", keep);

    let planned_diffs_after = meta
        .diffs
        .iter()
        .map(|d| (d.target_uri.clone(), d.after.clone()))
        .collect();
    Ok(SnapshotReceipt::issue(
        snapshot_id,
        fingerprints,
        planned_diffs_after,
    ))
}

pub(crate) fn is_link_like_with_platform(
    platform: Option<&dyn PlatformAdapter>,
    path: &Path,
) -> bool {
    if platform.is_some_and(|p| p.read_skill_link_target(path).is_some()) {
        return true;
    }
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    let plat = current_platform();
    fs::create_dir_all(dst)?;
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if file_type.is_symlink() || is_link_like_with_platform(Some(plat.as_ref()), &src_path) {
            continue;
        }
        if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

pub fn record_after_fingerprints_in(
    snapshots_root: &Path,
    snapshot_id: &str,
    after_fingerprints: Vec<TargetFingerprint>,
) -> Result<()> {
    validate_safe_id(snapshot_id)?;
    let meta_path = snapshots_root.join(snapshot_id).join("meta.json");
    if !meta_path.is_file() {
        return Ok(());
    }
    let raw = fs::read_to_string(&meta_path)?;
    let mut meta: SnapshotMeta = serde_json::from_str(&raw)?;
    meta.after_fingerprints = after_fingerprints;
    let updated = serde_json::to_string_pretty(&meta)?;
    atomic_write_bytes(&meta_path, updated.as_bytes())?;
    Ok(())
}

pub fn update_snapshot_audit_in(
    snapshots_root: &Path,
    snapshot_id: &str,
    description: &str,
    diffs: &[FileDiff],
) -> Result<()> {
    validate_safe_id(snapshot_id)?;
    let meta_path = snapshots_root.join(snapshot_id).join("meta.json");
    if !meta_path.is_file() {
        anyhow::bail!("找不到待更新的审计快照: {snapshot_id}");
    }
    let raw = fs::read_to_string(&meta_path)?;
    let mut meta: SnapshotMeta = serde_json::from_str(&raw)?;
    meta.description = description.to_string();
    meta.diffs = diffs.to_vec();
    let updated = serde_json::to_string_pretty(&meta)?;
    atomic_write_bytes(&meta_path, updated.as_bytes())?;
    Ok(())
}

pub fn update_snapshot_audit(
    snapshot_id: &str,
    description: &str,
    diffs: &[FileDiff],
) -> Result<()> {
    update_snapshot_audit_in(
        &app_data_dir().join("snapshots"),
        snapshot_id,
        description,
        diffs,
    )
}

pub fn list_snapshots() -> Result<Vec<SnapshotMeta>> {
    let snapshots_root = app_data_dir().join("snapshots");
    if !snapshots_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut metas = Vec::new();
    for entry in fs::read_dir(&snapshots_root)?.flatten() {
        let meta_path = entry.path().join("meta.json");
        if let Ok(raw) = fs::read_to_string(&meta_path) {
            if let Ok(meta) = serde_json::from_str::<SnapshotMeta>(&raw) {
                metas.push(meta);
            }
        }
    }
    metas.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(metas)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDiffItem {
    pub original_path: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unified_diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDiffDetail {
    pub snapshot_id: String,
    pub diffs: Vec<SnapshotDiffItem>,
}

fn build_diff_item(label: &str, before: &str, after: &str) -> SnapshotDiffItem {
    let text_diff = similar::TextDiff::from_lines(before, after);
    let mut added = 0usize;
    let mut removed = 0usize;
    for change in text_diff.iter_all_changes() {
        match change.tag() {
            similar::ChangeTag::Insert => added += 1,
            similar::ChangeTag::Delete => removed += 1,
            similar::ChangeTag::Equal => {}
        }
    }
    let unified = text_diff
        .unified_diff()
        .header("before", "after")
        .to_string();
    SnapshotDiffItem {
        original_path: label.to_string(),
        added_lines: added,
        removed_lines: removed,
        unified_diff: unified,
    }
}

pub fn read_snapshot_diff(snapshot_id: &str) -> Result<SnapshotDiffDetail> {
    validate_safe_id(snapshot_id)?;
    let snap_dir = app_data_dir().join("snapshots").join(snapshot_id);
    let meta_path = snap_dir.join("meta.json");
    let raw = fs::read_to_string(&meta_path)
        .with_context(|| format!("找不到快照元数据: {snapshot_id}"))?;
    let meta: SnapshotMeta = serde_json::from_str(&raw)?;

    let mut diffs = Vec::new();
    for d in &meta.diffs {
        diffs.push(build_diff_item(&d.target_uri, &d.before, &d.after));
    }

    if diffs.is_empty() {
        for backup in &meta.file_backups {
            let bak_file = snap_dir.join(&backup.backup_filename);
            let before = fs::read_to_string(&bak_file).unwrap_or_default();
            let after = fs::read_to_string(&backup.original_path).unwrap_or_default();
            diffs.push(build_diff_item(
                &backup.original_path.display().to_string(),
                &before,
                &after,
            ));
        }
    }

    Ok(SnapshotDiffDetail {
        snapshot_id: meta.snapshot_id,
        diffs,
    })
}

pub fn rollback_snapshot(snapshot_id: &str) -> Result<SnapshotMeta> {
    let platform = current_platform();
    let report = rollback_snapshot_with_platform_force_in(
        &app_data_dir().join("snapshots"),
        snapshot_id,
        platform.as_ref(),
        true,
    )?;
    Ok(report.meta)
}

pub fn rollback_snapshot_verified(snapshot_id: &str, force: bool) -> Result<RollbackReport> {
    let platform = current_platform();
    rollback_snapshot_with_platform_force_in(
        &app_data_dir().join("snapshots"),
        snapshot_id,
        platform.as_ref(),
        force,
    )
}

pub fn rollback_snapshot_in(snapshots_root: &Path, snapshot_id: &str) -> Result<SnapshotMeta> {
    let platform = current_platform();
    let report = rollback_snapshot_with_platform_force_in(
        snapshots_root,
        snapshot_id,
        platform.as_ref(),
        true,
    )?;
    Ok(report.meta)
}

pub fn rollback_snapshot_with_platform_in(
    snapshots_root: &Path,
    snapshot_id: &str,
    platform: &dyn PlatformAdapter,
) -> Result<RollbackReport> {
    rollback_snapshot_with_platform_force_in(snapshots_root, snapshot_id, platform, false)
}

pub(crate) fn path_entries_equivalent(a: &[String], b: &[String]) -> bool {
    if a == b {
        return true;
    }
    let a_empty = a.is_empty() || (a.len() == 1 && a[0].is_empty());
    let b_empty = b.is_empty() || (b.len() == 1 && b[0].is_empty());
    a_empty && b_empty
}

pub(crate) fn read_user_path_for_uri(
    platform: &dyn PlatformAdapter,
    target_uri: &str,
) -> Result<Vec<String>> {
    if target_uri == "file://~/.profile#envpulse-path" {
        if let Some(managed) = platform.read_managed_user_path()? {
            return Ok(managed);
        }
    } else if target_uri == "reg://HKCU/Environment/Path" {
        if let Some(raw) = platform.read_raw_user_path()? {
            return Ok(raw.split(';').map(str::to_string).collect());
        }
    }
    Ok(platform
        .read_static_path()?
        .into_iter()
        .filter(|e| e.scope == PathScope::User)
        .map(|e| e.raw)
        .collect())
}

fn verify_dir_restored_recursive(bak_dir: &Path, target_dir: &Path) -> bool {
    let plat = current_platform();
    let Ok(rd_bak) = fs::read_dir(bak_dir) else {
        return false;
    };
    let mut expected_names = HashSet::new();
    for entry in rd_bak.flatten() {
        let Ok(ft) = entry.file_type() else {
            return false;
        };
        let bak_path = entry.path();
        if ft.is_symlink() || is_link_like_with_platform(Some(plat.as_ref()), &bak_path) {
            continue;
        }
        let name = entry.file_name();
        expected_names.insert(name.clone());
        let target_path = target_dir.join(&name);
        if ft.is_dir() {
            if !target_path.is_dir() || !verify_dir_restored_recursive(&bak_path, &target_path) {
                return false;
            }
        } else if ft.is_file() {
            match (file_sha256_hex(&bak_path), file_sha256_hex(&target_path)) {
                (Ok(a), Ok(b)) if a == b => {}
                _ => return false,
            }
        }
    }
    // 双向校验：目标目录不得残留备份中不存在的多余文件/目录/符号链接
    let Ok(rd_tgt) = fs::read_dir(target_dir) else {
        return false;
    };
    for entry in rd_tgt.flatten() {
        if !expected_names.contains(&entry.file_name()) {
            return false;
        }
    }
    true
}

pub fn rollback_snapshot_with_platform_force_in(
    snapshots_root: &Path,
    snapshot_id: &str,
    platform: &dyn PlatformAdapter,
    force: bool,
) -> Result<RollbackReport> {
    validate_safe_id(snapshot_id)?;
    let snap_dir = snapshots_root.join(snapshot_id);
    let meta_path = snap_dir.join("meta.json");
    let raw = fs::read_to_string(&meta_path)
        .with_context(|| format!("找不到快照元数据: {snapshot_id}"))?;
    let mut meta: SnapshotMeta = serde_json::from_str(&raw)?;

    if meta.rolled_back_at.is_some() {
        anyhow::bail!("快照 {snapshot_id} 已执行过回滚，禁止重复覆盖");
    }

    if meta.is_audit_only() {
        anyhow::bail!(
            "该条记录为只读操作审计日志，不支持回滚（清理类目录请直接前往系统回收站恢复）"
        );
    }

    // 1. 完整性校验：确保声明的所有文件与目录备份均完整存在
    for backup in &meta.file_backups {
        let bak_file = snap_dir.join(&backup.backup_filename);
        if !bak_file.is_file() {
            anyhow::bail!("快照备份文件损坏或缺失: {}", bak_file.display());
        }
    }
    for db in &meta.dir_backups {
        let bak_dir = snap_dir.join(&db.backup_dirname);
        if !bak_dir.is_dir() {
            anyhow::bail!("快照目录备份损坏或缺失: {}", bak_dir.display());
        }
    }

    // 2. 回滚前外部修改防覆盖检查（比对 current_fingerprint 与 after_fingerprints）
    if !force && !meta.after_fingerprints.is_empty() {
        let mut conflict_items = Vec::new();

        for expected in &meta.after_fingerprints {
            if expected.target_uri == "reg://HKCU/Environment/Path"
                || expected.target_uri == "file://~/.profile#envpulse-path"
            {
                let current_entries = read_user_path_for_uri(platform, &expected.target_uri)?;
                let current_fp = compute_text_fingerprint(
                    expected.target_uri.clone(),
                    &current_entries.join(";"),
                );
                if current_fp.content_sha256 != expected.content_sha256 {
                    let orig_before = meta
                        .diffs
                        .iter()
                        .find(|d| d.target_uri == expected.target_uri)
                        .map(|d| d.before.as_str())
                        .unwrap_or("");
                    conflict_items.push(build_diff_item(
                        &format!("{} (当前系统值 vs 快照原值)", expected.target_uri),
                        &current_entries.join("\n"),
                        orig_before,
                    ));
                }
            } else if let Some(path_str) = expected.target_uri.strip_prefix("file://") {
                let p = Path::new(path_str);
                let bak_txt = meta
                    .file_backups
                    .iter()
                    .find(|b| {
                        b.original_path == p || norm_path_str(&b.original_path) == norm_path_str(p)
                    })
                    .and_then(|b| fs::read_to_string(snap_dir.join(&b.backup_filename)).ok())
                    .unwrap_or_default();
                match compute_file_fingerprint(p) {
                    Ok(cur_fp) => {
                        if cur_fp.content_sha256 != expected.content_sha256 {
                            let cur_txt = fs::read_to_string(p).unwrap_or_default();
                            conflict_items.push(build_diff_item(path_str, &cur_txt, &bak_txt));
                        }
                    }
                    Err(_) => {
                        conflict_items.push(build_diff_item(
                            path_str,
                            "(文件在快照应用后已被外部删除或无法读取)",
                            &bak_txt,
                        ));
                    }
                }
            } else if let Some(dir_str) = expected.target_uri.strip_prefix("dir://") {
                let p = Path::new(dir_str);
                let cur_fp =
                    crate::repair::skill_fixer::compute_dir_target_fingerprint(platform, p);
                if cur_fp.content_sha256 != expected.content_sha256 {
                    conflict_items.push(build_diff_item(
                        dir_str,
                        "(目录或链接在快照应用后已被外部修改)",
                        "(快照应用完成时的目录状态)",
                    ));
                }
            }
        }

        if !conflict_items.is_empty() {
            return Ok(RollbackReport {
                meta,
                verified: false,
                needs_confirmation: true,
                conflict_diff: Some(SnapshotDiffDetail {
                    snapshot_id: snapshot_id.to_string(),
                    diffs: conflict_items,
                }),
                message: "检测到目标在快照应用后曾被外部手动修改，直接回滚将覆盖新配置，请核对 Diff 后决定是否强制回滚".to_string(),
            });
        }
    }

    let mut restored_items = 0usize;
    let mut expected_backup_hashes: Vec<(PathBuf, String)> = Vec::new();

    // 3. 还原文件备份 + 清理本次新建的文件（若已被修改或无未篡改证明则安全移入回收站/隔离区）
    for backup in &meta.file_backups {
        let bak_file = snap_dir.join(&backup.backup_filename);
        let bytes = fs::read(&bak_file)?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        expected_backup_hashes.push((
            backup.original_path.clone(),
            format!("{:x}", hasher.finalize()),
        ));
        atomic_write_bytes(&backup.original_path, &bytes)?;
        restored_items += 1;
    }

    for created in &meta.created_files {
        if let Ok(md) = fs::symlink_metadata(created) {
            if !md.file_type().is_symlink() && md.is_file() {
                let created_norm = norm_path_str(created);
                let expected_after = meta.after_fingerprints.iter().find(|fp| {
                    fp.target_uri
                        .strip_prefix("file://")
                        .map(|s| norm_path_str(Path::new(s)) == created_norm)
                        .unwrap_or(false)
                });
                let untouched = match (expected_after, compute_file_fingerprint(created)) {
                    (Some(exp), Ok(cur)) => exp.content_sha256 == cur.content_sha256,
                    _ => false,
                };
                if untouched {
                    fs::remove_file(created).with_context(|| {
                        format!("回滚移除未修改的新建文件失败: {}", created.display())
                    })?;
                } else {
                    platform.move_to_safe_trash(created).with_context(|| {
                        format!(
                            "回滚将该新建文件安全移入回收站/隔离区失败: {}",
                            created.display()
                        )
                    })?;
                }
            }
        }
        restored_items += 1;
    }

    // 3.5 安全拆除本次新建的 Skill 链接 + 还原覆盖前备份的独立目录
    for link_path in &meta.created_links {
        if fs::symlink_metadata(link_path).is_ok() {
            if is_link_like_with_platform(Some(platform), link_path) {
                platform.delete_skill_link(link_path)?;
            } else {
                platform.move_to_safe_trash(link_path)?;
            }
        }
        restored_items += 1;
    }

    for db in &meta.dir_backups {
        let bak_dir = snap_dir.join(&db.backup_dirname);
        let is_link = is_link_like_with_platform(Some(platform), &db.original_path);
        if is_link {
            platform.delete_skill_link(&db.original_path)?;
        } else if db.original_path.exists() {
            // 先将现存目录安全移入回收站/隔离区，防止回滚后残留多余文件
            platform.move_to_safe_trash(&db.original_path)?;
        }
        copy_dir_recursive(&bak_dir, &db.original_path)?;
        restored_items += 1;
    }

    // 4. 还原注册表或托管块 Diff（例如 HKCU\Environment\Path 或 ~/.profile 托管块）
    let mut verified = true;
    let mut restored_reg_path = false;
    for d in &meta.diffs {
        if d.target_uri == "reg://HKCU/Environment/Path"
            || d.target_uri == "file://~/.profile#envpulse-path"
        {
            let entries: Vec<String> = if d.target_uri == "reg://HKCU/Environment/Path" {
                // Windows 原值严格保留空项（含尾部分号）、引号与原始空白；兼容无尾空项的旧快照
                d.before
                    .split('\n')
                    .map(|s| s.strip_suffix('\r').unwrap_or(s).to_string())
                    .collect()
            } else {
                d.before
                    .lines()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            };
            platform.write_user_path(&entries)?;
            restored_items += 1;
            if d.target_uri == "reg://HKCU/Environment/Path" {
                restored_reg_path = true;
            }

            let current_user_entries = read_user_path_for_uri(platform, &d.target_uri)?;
            if !path_entries_equivalent(&current_user_entries, &entries)
                || (d.target_uri == "reg://HKCU/Environment/Path"
                    && platform.user_path_is_expand_sz() == Some(false))
            {
                verified = false;
            }
        }
    }

    // 5. 全量回读 Verify（文件 SHA-256、新建文件/链接已移除、目录备份一致）
    for (orig_path, exp_hash) in &expected_backup_hashes {
        match file_sha256_hex(orig_path) {
            Ok(actual) if actual == *exp_hash => {}
            _ => verified = false,
        }
    }
    for created in &meta.created_files {
        if fs::symlink_metadata(created).is_ok() {
            verified = false;
        }
    }
    for link_path in &meta.created_links {
        let link_norm = norm_path_str(link_path);
        let was_backed_up_dir = meta
            .dir_backups
            .iter()
            .any(|db| norm_path_str(&db.original_path) == link_norm);
        if was_backed_up_dir {
            let still_link = platform.read_skill_link_target(link_path).is_some()
                || fs::symlink_metadata(link_path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
            if still_link {
                verified = false;
            }
        } else if fs::symlink_metadata(link_path).is_ok() {
            verified = false;
        }
    }
    for db in &meta.dir_backups {
        let bak_dir = snap_dir.join(&db.backup_dirname);
        if !verify_dir_restored_recursive(&bak_dir, &db.original_path) {
            verified = false;
        }
    }

    if restored_items == 0 {
        anyhow::bail!("该快照未包含可回滚的目标数据");
    }

    meta.rolled_back_at = Some(Utc::now().to_rfc3339());
    let updated_json = serde_json::to_string_pretty(&meta)?;
    atomic_write_bytes(&meta_path, updated_json.as_bytes())?;

    let message = if verified {
        if restored_reg_path {
            format!(
                "已成功回滚快照 {snapshot_id}（已保留 REG_EXPAND_SZ 并广播生效），写后回读校验通过"
            )
        } else {
            format!("已成功回滚快照 {snapshot_id}，写后回读 SHA-256 与存在性校验通过")
        }
    } else {
        format!("已还原快照 {snapshot_id}，但写后回读校验发现目标与备份状态存在差异")
    };

    Ok(RollbackReport {
        meta,
        verified,
        needs_confirmation: false,
        conflict_diff: None,
        message,
    })
}

pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    let existing_perms = fs::metadata(target).ok().map(|m| m.permissions());
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    #[cfg(unix)]
    if let Some(perms) = existing_perms {
        let _ = tmp.as_file().set_permissions(perms);
    }
    tmp.persist(target)
        .map_err(|e| anyhow::anyhow!("原子写入 {} 失败: {}", target.display(), e.error))?;
    Ok(())
}

pub fn load_ignored_findings_in(data_dir: &Path) -> Vec<String> {
    let path = data_dir.join("ignored_findings.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default()
}

pub fn save_ignored_findings_in(data_dir: &Path, codes: &[String]) -> Result<()> {
    fs::create_dir_all(data_dir)?;
    let mut deduped = Vec::new();
    for c in codes {
        let trimmed = c.trim();
        if !trimmed.is_empty() && !deduped.iter().any(|x| x == trimmed) {
            deduped.push(trimmed.to_string());
        }
    }
    let json = serde_json::to_string_pretty(&deduped)?;
    atomic_write_bytes(&data_dir.join("ignored_findings.json"), json.as_bytes())?;
    Ok(())
}

pub const DEFAULT_SNAPSHOT_RETENTION: usize = 30;
pub const MIN_SNAPSHOT_RETENTION: usize = 5;
pub const MAX_SNAPSHOT_RETENTION: usize = 200;

pub fn clamp_snapshot_retention(limit: usize) -> usize {
    limit.clamp(MIN_SNAPSHOT_RETENTION, MAX_SNAPSHOT_RETENTION)
}

pub fn load_snapshot_retention_in(data_dir: &Path) -> usize {
    let path = data_dir.join("snapshot_retention.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return DEFAULT_SNAPSHOT_RETENTION;
    };
    serde_json::from_str::<usize>(&raw)
        .map(clamp_snapshot_retention)
        .unwrap_or(DEFAULT_SNAPSHOT_RETENTION)
}

pub fn save_snapshot_retention_in(data_dir: &Path, limit: usize) -> Result<usize> {
    let clamped = clamp_snapshot_retention(limit);
    fs::create_dir_all(data_dir)?;
    let json = serde_json::to_string_pretty(&clamped)?;
    atomic_write_bytes(&data_dir.join("snapshot_retention.json"), json.as_bytes())?;
    prune_old_entries(&data_dir.join("snapshots"), "snap_", clamped);
    Ok(clamped)
}

pub fn load_snapshot_retention() -> usize {
    load_snapshot_retention_in(&app_data_dir())
}

pub fn save_snapshot_retention(limit: usize) -> Result<usize> {
    save_snapshot_retention_in(&app_data_dir(), limit)
}

pub fn load_ignored_findings() -> Vec<String> {
    load_ignored_findings_in(&app_data_dir())
}

pub fn save_ignored_findings(codes: &[String]) -> Result<()> {
    save_ignored_findings_in(&app_data_dir(), codes)
}

fn prune_old_entries(dir: &Path, prefix: &str, keep: usize) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().starts_with(prefix))
                .unwrap_or(false)
        })
        .collect();
    entries.sort();
    if entries.len() > keep {
        let remove_count = entries.len() - keep;
        for old in entries.into_iter().take(remove_count) {
            if old.is_file() {
                let _ = fs::remove_file(&old);
            } else if old.is_dir() {
                let _ = fs::remove_dir_all(&old);
            }
        }
    }
}
