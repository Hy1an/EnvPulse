#![forbid(unsafe_code)]

use envpulse_core::doctor::byok::{
    has_byok_api_key, save_byok_api_key, test_byok_connection, ByokTestResult,
};
use envpulse_core::doctor::redact::redact_text;
use envpulse_core::doctor::report::{generate_markdown_report, host_os_summary};
use envpulse_core::model::{
    CustomIpProvider, ExitIpInfo, ExternalLookupLink, Finding, FixPlan, FullScanReport,
    NetworkHealthReport, PluginHost, SkillHealth, VerifyStatus, WebRtcCandidate, WebRtcLeakStatus,
};
use envpulse_core::platform::current_platform;
use envpulse_core::probe::leak::{evaluate_webrtc_candidates_async, test_ip_provider_url};
use envpulse_core::repair::executor::{
    clean_cache_items, terminate_process_checked, CleanCacheReport, TerminateProcessReport,
};
use envpulse_core::repair::guard::SafeFixer;
use envpulse_core::repair::mcp_fixer::{McpSyncFixer, McpSyncOp};
use envpulse_core::repair::path_fixer::PathCleanupFixer;
use envpulse_core::repair::plugin_fixer::{
    run_dsh_plugin_cli, trash_local_plugin_path, validate_plugin_toggle_path_in_host_dir,
    DshCliResult, PluginToggleFixer,
};
use envpulse_core::repair::readiness_fixer::{apply_ps_execution_policy_fix, PathAppendFixer};
use envpulse_core::repair::skill_fixer::{
    build_skill_sync_op, default_shared_skills_dir, unify_skill_apply, unify_skill_plan,
    SkillSyncFixer,
};
use envpulse_core::repair::snapshot::{
    atomic_write_bytes, compute_action_hash, create_snapshot_full_in, create_snapshot_with_diffs,
    list_snapshots, load_ignored_findings, load_latest_scan, patch_latest_scan_webrtc,
    read_snapshot_diff, rollback_snapshot_verified, save_ignored_findings, save_latest_scan,
    save_plan_with_action, update_latest_scan_only, verify_and_consume_plan, RollbackReport,
    SnapshotDiffDetail, SnapshotMeta,
};
use envpulse_core::rules::{
    app_data_dir, app_logs_dir, expand_path_vars, init_user_rules_dir, is_portable_mode,
    LoadedRules,
};
use envpulse_core::scanner::agent::scan_agents;
use envpulse_core::scanner::mcp_skill::{hydrate_mcp_spec_from_rules, scan_custom_skills_dir};
use envpulse_core::scanner::network::{scan_network_with_tools, NetworkScanOverrides};
use envpulse_core::scanner::{run_full_scan, ScanOptions};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{LogicalSize, Manager, PhysicalSize, State, WindowEvent};
use tauri_plugin_opener::OpenerExt;
use tauri_plugin_window_state::{StateFlags, WindowExt};
use tokio::sync::Mutex;

#[derive(Serialize, Deserialize)]
struct PortableWindowState {
    width: u32,
    height: u32,
}

fn portable_window_state_path() -> PathBuf {
    app_data_dir().join("window_state.json")
}

fn load_portable_window_state() -> Option<PortableWindowState> {
    let raw = std::fs::read_to_string(portable_window_state_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_portable_window_state(width: u32, height: u32) {
    if width < 1060 || height < 680 {
        return;
    }
    let dir = app_data_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(json) = serde_json::to_string(&PortableWindowState { width, height }) {
        let _ = atomic_write_bytes(&portable_window_state_path(), json.as_bytes());
    }
}

struct GlobalOpLock(Mutex<()>);

#[derive(Serialize)]
struct NetworkRefreshPayload {
    network: NetworkHealthReport,
    egress_lookup_links: Vec<ExternalLookupLink>,
    findings: Vec<Finding>,
}

#[tauri::command]
async fn scan_environment(
    op_lock: State<'_, GlobalOpLock>,
    offline: bool,
    preferred_ip_provider: Option<String>,
    custom_ip_providers: Option<Vec<CustomIpProvider>>,
    custom_proxy_port: Option<u16>,
    probe_timeout_ms: Option<u64>,
    shared_skills_dir: Option<String>,
) -> Result<FullScanReport, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
    let platform = current_platform();
    let options = ScanOptions {
        offline,
        network_overrides: NetworkScanOverrides {
            preferred_ip_provider,
            custom_ip_providers: custom_ip_providers.unwrap_or_default(),
            custom_proxy_port,
            probe_timeout_ms,
        },
        shared_skills_dir: shared_skills_dir
            .filter(|s| !s.trim().is_empty())
            .map(|s| expand_path_vars(&s)),
        read_only_probe: false,
    };
    let report = run_full_scan(&rules, platform.as_ref(), &options).await;
    tracing::info!(
        "环境体检完成: offline={}, tools={}, findings={}, duration_ms={}",
        offline,
        report.snapshot.tools.len(),
        report.snapshot.findings.len(),
        report.snapshot.duration_ms
    );
    if !offline {
        let _ = save_latest_scan(&report);
    }
    Ok(report)
}

#[tauri::command]
async fn scan_network_only(
    op_lock: State<'_, GlobalOpLock>,
    offline: bool,
    preferred_ip_provider: Option<String>,
    custom_ip_providers: Option<Vec<CustomIpProvider>>,
    custom_proxy_port: Option<u16>,
    probe_timeout_ms: Option<u64>,
) -> Result<NetworkRefreshPayload, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
    let platform = current_platform();
    let overrides = NetworkScanOverrides {
        preferred_ip_provider,
        custom_ip_providers: custom_ip_providers.unwrap_or_default(),
        custom_proxy_port,
        probe_timeout_ms,
    };
    let tools = load_latest_scan()
        .map(|r| r.snapshot.tools)
        .unwrap_or_else(|| scan_agents(&rules.agents, platform.as_ref()).0);
    let (network, egress_lookup_links, findings) = scan_network_with_tools(
        &rules.probes,
        platform.as_ref(),
        &tools,
        offline,
        &overrides,
    )
    .await;
    if !offline {
        if let Some(mut cached) = load_latest_scan() {
            cached.offline_mode = false;
            cached.egress_lookup_links = egress_lookup_links.clone();
            cached.snapshot.network = network.clone();
            let non_net: Vec<Finding> = cached
                .snapshot
                .findings
                .into_iter()
                .filter(|f| !f.rule_code.starts_with("NET_"))
                .collect();
            let mut merged = findings.clone();
            merged.extend(non_net);
            cached.snapshot.findings = merged;
            let _ = update_latest_scan_only(&cached);
        }
    }
    Ok(NetworkRefreshPayload {
        network,
        egress_lookup_links,
        findings,
    })
}

#[derive(Serialize)]
struct WebRtcEvalPayload {
    webrtc: WebRtcLeakStatus,
    finding: Option<Finding>,
}

#[tauri::command]
async fn test_ip_provider_cmd(url: String) -> Result<ExitIpInfo, String> {
    let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
    test_ip_provider_url(&url, &rules.probes.egress_ip.ai_restricted_countries)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn evaluate_webrtc_candidates(
    candidates: Vec<WebRtcCandidate>,
    proxy_ipv4: Option<String>,
    proxy_country: Option<String>,
    offline: bool,
) -> Result<WebRtcEvalPayload, String> {
    let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
    let status = evaluate_webrtc_candidates_async(
        &candidates,
        proxy_ipv4.as_deref(),
        proxy_country.as_deref(),
        &rules.probes.egress_ip.ai_restricted_countries,
        offline,
    )
    .await;

    let finding = patch_latest_scan_webrtc(&status).map_err(|e| e.to_string())?;

    Ok(WebRtcEvalPayload {
        webrtc: status,
        finding,
    })
}

#[tauri::command]
async fn scan_custom_skills_cmd(dir: String) -> Result<Vec<SkillHealth>, String> {
    tokio::task::spawn_blocking(move || scan_custom_skills_dir(&expand_path_vars(&dir)))
        .await
        .map_err(|e| format!("后台扫描 Skills 失败: {e}"))
}

#[tauri::command]
async fn plan_path_cleanup_cmd(op_lock: State<'_, GlobalOpLock>) -> Result<FixPlan, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(|| {
        let platform = current_platform();
        let fixer = PathCleanupFixer::new(platform.as_ref());
        let (plan, fingerprints) = fixer.plan().map_err(|e| e.to_string())?;
        let action_hash = compute_action_hash(&"path_cleanup").map_err(|e| e.to_string())?;
        save_plan_with_action(&plan, &fingerprints, "path_cleanup", &action_hash)
            .map_err(|e| e.to_string())?;
        Ok(plan)
    })
    .await
    .map_err(|e| format!("后台生成修复计划异常: {e}"))?
}

#[tauri::command]
async fn apply_path_cleanup_cmd(
    op_lock: State<'_, GlobalOpLock>,
    plan_id: String,
) -> Result<VerifyStatus, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let action_hash = compute_action_hash(&"path_cleanup").map_err(|e| e.to_string())?;
        let stored = verify_and_consume_plan(&plan_id, "path_cleanup", Some(&action_hash))
            .map_err(|e| e.to_string())?;
        let receipt = create_snapshot_with_diffs(
            "path_cleanup",
            &stored.plan.summary,
            stored.fingerprints,
            &[],
            &stored.plan.diffs,
        )
        .map_err(|e| e.to_string())?;
        let platform = current_platform();
        let fixer = PathCleanupFixer::new(platform.as_ref());
        fixer.apply_verified(&receipt).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台执行 PATH 修复异常: {e}"))?
}

#[tauri::command]
async fn plan_path_append_cmd(
    op_lock: State<'_, GlobalOpLock>,
    dirs: Vec<String>,
) -> Result<FixPlan, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let action_hash = compute_action_hash(&dirs).map_err(|e| e.to_string())?;
        let platform = current_platform();
        let fixer = PathAppendFixer::new(platform.as_ref(), dirs);
        let (plan, fingerprints) = fixer.plan().map_err(|e| e.to_string())?;
        save_plan_with_action(&plan, &fingerprints, "path_append", &action_hash)
            .map_err(|e| e.to_string())?;
        Ok(plan)
    })
    .await
    .map_err(|e| format!("后台生成 PATH 追加计划异常: {e}"))?
}

#[tauri::command]
async fn apply_path_append_cmd(
    op_lock: State<'_, GlobalOpLock>,
    plan_id: String,
    dirs: Vec<String>,
) -> Result<VerifyStatus, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let action_hash = compute_action_hash(&dirs).map_err(|e| e.to_string())?;
        let stored = verify_and_consume_plan(&plan_id, "path_append", Some(&action_hash))
            .map_err(|e| e.to_string())?;
        let receipt = create_snapshot_with_diffs(
            "path_append",
            &stored.plan.summary,
            stored.fingerprints,
            &[],
            &stored.plan.diffs,
        )
        .map_err(|e| e.to_string())?;
        let platform = current_platform();
        let fixer = PathAppendFixer::new(platform.as_ref(), dirs);
        fixer.apply_verified(&receipt).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台执行 PATH 追加异常: {e}"))?
}

#[tauri::command]
async fn apply_ps_exec_policy_cmd(op_lock: State<'_, GlobalOpLock>) -> Result<String, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(|| apply_ps_execution_policy_fix().map_err(|e| e.to_string()))
        .await
        .map_err(|e| format!("后台执行失败: {e}"))?
}

#[tauri::command]
async fn clean_cache_items_cmd(
    op_lock: State<'_, GlobalOpLock>,
    ids: Vec<String>,
) -> Result<CleanCacheReport, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let platform = current_platform();
        clean_cache_items(&ids, &rules.caches, &rules.agents, platform.as_ref())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台清理任务异常: {e}"))?
}

#[tauri::command]
async fn terminate_process_cmd(
    op_lock: State<'_, GlobalOpLock>,
    pid: u32,
    expected_name: String,
    expected_start_time: Option<u64>,
    include_children: bool,
) -> Result<TerminateProcessReport, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        terminate_process_checked(pid, &expected_name, expected_start_time, include_children)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台终止进程异常: {e}"))?
}

#[tauri::command]
fn get_default_shared_skills_dir_cmd() -> String {
    let dir = default_shared_skills_dir();
    let _ = std::fs::create_dir_all(&dir);
    dir.display().to_string()
}

fn prepare_mcp_op(op: McpSyncOp, rules: &LoadedRules) -> McpSyncOp {
    match op {
        McpSyncOp::Enable { spec } => McpSyncOp::Enable {
            spec: hydrate_mcp_spec_from_rules(&rules.agents, spec),
        },
        other => other,
    }
}

#[tauri::command]
async fn plan_mcp_sync_cmd(
    op_lock: State<'_, GlobalOpLock>,
    target_agent_id: String,
    op: McpSyncOp,
) -> Result<FixPlan, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
        let hydrated_op = prepare_mcp_op(op, &rules);
        let action_hash =
            compute_action_hash(&(&target_agent_id, &hydrated_op)).map_err(|e| e.to_string())?;
        let agent = rules
            .agents
            .agent
            .iter()
            .find(|a| a.id == target_agent_id)
            .ok_or_else(|| format!("未找到目标 Agent: {target_agent_id}"))?;
        let fixer = McpSyncFixer::from_agent_rule(agent, hydrated_op).map_err(|e| e.to_string())?;
        let (plan, fingerprints) = fixer.plan().map_err(|e| e.to_string())?;
        save_plan_with_action(&plan, &fingerprints, "mcp_sync", &action_hash)
            .map_err(|e| e.to_string())?;
        Ok(plan)
    })
    .await
    .map_err(|e| format!("后台生成 MCP 同步计划异常: {e}"))?
}

#[tauri::command]
async fn apply_mcp_sync_cmd(
    op_lock: State<'_, GlobalOpLock>,
    plan_id: String,
    target_agent_id: String,
    op: McpSyncOp,
) -> Result<VerifyStatus, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
        let hydrated_op = prepare_mcp_op(op, &rules);
        let action_hash =
            compute_action_hash(&(&target_agent_id, &hydrated_op)).map_err(|e| e.to_string())?;
        let stored = verify_and_consume_plan(&plan_id, "mcp_sync", Some(&action_hash))
            .map_err(|e| e.to_string())?;
        let agent = rules
            .agents
            .agent
            .iter()
            .find(|a| a.id == target_agent_id)
            .ok_or_else(|| format!("未找到目标 Agent: {target_agent_id}"))?;
        let fixer = McpSyncFixer::from_agent_rule(agent, hydrated_op).map_err(|e| e.to_string())?;
        let cfg = fixer.config_path().to_path_buf();
        let receipt = create_snapshot_with_diffs(
            "mcp_sync",
            &stored.plan.summary,
            stored.fingerprints,
            &[cfg.as_path()],
            &stored.plan.diffs,
        )
        .map_err(|e| e.to_string())?;
        fixer.apply_verified(&receipt).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台执行 MCP 同步异常: {e}"))?
}

#[tauri::command]
async fn plan_skill_sync_cmd(
    op_lock: State<'_, GlobalOpLock>,
    op_kind: String,
    skill_name: String,
    target_agent_id: Option<String>,
    source_dir: Option<String>,
    shared_dir: Option<String>,
) -> Result<FixPlan, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let action_hash = compute_action_hash(&(
            &op_kind,
            &skill_name,
            &target_agent_id,
            &source_dir,
            &shared_dir,
        ))
        .map_err(|e| e.to_string())?;
        let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
        let platform = current_platform();
        let shared_root = shared_dir
            .filter(|s| !s.trim().is_empty())
            .map(|s| expand_path_vars(&s))
            .unwrap_or_else(default_shared_skills_dir);
        let op = build_skill_sync_op(
            &op_kind,
            &skill_name,
            target_agent_id.as_deref(),
            source_dir.as_deref(),
            &rules.agents,
        )
        .map_err(|e| e.to_string())?;
        let fixer = SkillSyncFixer::new(
            platform.as_ref(),
            shared_root,
            app_data_dir().join("snapshots"),
            op,
        );
        let (plan, fingerprints) = fixer.plan().map_err(|e| e.to_string())?;
        save_plan_with_action(&plan, &fingerprints, "skill_sync", &action_hash)
            .map_err(|e| e.to_string())?;
        Ok(plan)
    })
    .await
    .map_err(|e| format!("后台生成 Skill 同步计划异常: {e}"))?
}

#[tauri::command]
async fn apply_skill_sync_cmd(
    op_lock: State<'_, GlobalOpLock>,
    plan_id: String,
    op_kind: String,
    skill_name: String,
    target_agent_id: Option<String>,
    source_dir: Option<String>,
    shared_dir: Option<String>,
) -> Result<VerifyStatus, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let action_hash = compute_action_hash(&(
            &op_kind,
            &skill_name,
            &target_agent_id,
            &source_dir,
            &shared_dir,
        ))
        .map_err(|e| e.to_string())?;
        let stored = verify_and_consume_plan(&plan_id, "skill_sync", Some(&action_hash))
            .map_err(|e| e.to_string())?;
        let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
        let platform = current_platform();
        let shared_root = shared_dir
            .filter(|s| !s.trim().is_empty())
            .map(|s| expand_path_vars(&s))
            .unwrap_or_else(default_shared_skills_dir);
        let op = build_skill_sync_op(
            &op_kind,
            &skill_name,
            target_agent_id.as_deref(),
            source_dir.as_deref(),
            &rules.agents,
        )
        .map_err(|e| e.to_string())?;
        let fixer = SkillSyncFixer::new(
            platform.as_ref(),
            shared_root,
            app_data_dir().join("snapshots"),
            op,
        );
        let dirs_vec = fixer.target_dirs_to_backup();
        let dirs_refs: Vec<&std::path::Path> = dirs_vec.iter().map(|p| p.as_path()).collect();
        let created_links = fixer.created_links_for_snapshot();
        let snap_kind = if op_kind == "unlink" {
            "skill_unlink"
        } else if op_kind == "promote" {
            "skill_promote"
        } else {
            "skill_link"
        };
        let receipt = create_snapshot_full_in(
            &app_data_dir().join("snapshots"),
            snap_kind,
            &stored.plan.summary,
            stored.fingerprints,
            &[],
            &dirs_refs,
            &created_links,
            &stored.plan.diffs,
        )
        .map_err(|e| e.to_string())?;
        fixer.apply_verified(&receipt).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台执行 Skill 同步异常: {e}"))?
}

#[tauri::command]
async fn plan_unify_skill_cmd(
    op_lock: State<'_, GlobalOpLock>,
    skill_name: String,
    baseline_source_dir: String,
    target_agent_ids: Vec<String>,
    shared_dir: Option<String>,
) -> Result<FixPlan, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let action_hash = compute_action_hash(&(
            &skill_name,
            &baseline_source_dir,
            &target_agent_ids,
            &shared_dir,
        ))
        .map_err(|e| e.to_string())?;
        let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
        let platform = current_platform();
        let shared_root = shared_dir
            .filter(|s| !s.trim().is_empty())
            .map(|s| expand_path_vars(&s))
            .unwrap_or_else(default_shared_skills_dir);
        let agents: Vec<_> = rules
            .agents
            .agent
            .iter()
            .filter(|a| target_agent_ids.contains(&a.id))
            .collect();
        let unify = unify_skill_plan(
            platform.as_ref(),
            &shared_root,
            &skill_name,
            &expand_path_vars(&baseline_source_dir),
            &agents,
        )
        .map_err(|e| e.to_string())?;
        save_plan_with_action(
            &unify.plan,
            &unify.fingerprints,
            "skill_unify",
            &action_hash,
        )
        .map_err(|e| e.to_string())?;
        Ok(unify.plan)
    })
    .await
    .map_err(|e| format!("后台生成统一 Skill 计划异常: {e}"))?
}

#[tauri::command]
async fn apply_unify_skill_cmd(
    op_lock: State<'_, GlobalOpLock>,
    plan_id: String,
    skill_name: String,
    baseline_source_dir: String,
    target_agent_ids: Vec<String>,
    shared_dir: Option<String>,
) -> Result<VerifyStatus, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let action_hash = compute_action_hash(&(
            &skill_name,
            &baseline_source_dir,
            &target_agent_ids,
            &shared_dir,
        ))
        .map_err(|e| e.to_string())?;
        let stored = verify_and_consume_plan(&plan_id, "skill_unify", Some(&action_hash))
            .map_err(|e| e.to_string())?;
        let rules = LoadedRules::load(None).map_err(|e| e.to_string())?;
        let platform = current_platform();
        let shared_root = shared_dir
            .filter(|s| !s.trim().is_empty())
            .map(|s| expand_path_vars(&s))
            .unwrap_or_else(default_shared_skills_dir);
        let agents: Vec<_> = rules
            .agents
            .agent
            .iter()
            .filter(|a| target_agent_ids.contains(&a.id))
            .collect();
        let baseline = expand_path_vars(&baseline_source_dir);
        let unify = unify_skill_plan(
            platform.as_ref(),
            &shared_root,
            &skill_name,
            &baseline,
            &agents,
        )
        .map_err(|e| e.to_string())?;
        let dirs_refs: Vec<&std::path::Path> =
            unify.dirs_to_backup.iter().map(|p| p.as_path()).collect();
        let snap_root = app_data_dir().join("snapshots");
        let receipt = create_snapshot_full_in(
            &snap_root,
            "skill_link",
            &stored.plan.summary,
            stored.fingerprints,
            &[],
            &dirs_refs,
            &unify.created_links,
            &stored.plan.diffs,
        )
        .map_err(|e| e.to_string())?;
        unify_skill_apply(
            platform.as_ref(),
            &shared_root,
            &snap_root,
            &skill_name,
            &baseline,
            &agents,
            &receipt,
        )
        .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台执行统一 Skill 异常: {e}"))?
}

#[derive(Deserialize, Serialize)]
struct PluginToggleInput {
    host: PluginHost,
    scope: String,
    plugin_key: String,
    plugin_display: String,
    config_path: String,
    enable: bool,
}

#[tauri::command]
async fn plan_plugin_toggle_cmd(
    op_lock: State<'_, GlobalOpLock>,
    input: PluginToggleInput,
) -> Result<FixPlan, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let cfg = PathBuf::from(&input.config_path);
        validate_plugin_toggle_path_in_host_dir(input.host, &cfg).map_err(|e| e.to_string())?;
        let action_hash = compute_action_hash(&input).map_err(|e| e.to_string())?;
        let fixer = PluginToggleFixer::new(
            input.host,
            input.scope,
            input.plugin_key,
            input.plugin_display,
            cfg,
            input.enable,
        )
        .map_err(|e| e.to_string())?;
        let (plan, fps) = fixer.plan().map_err(|e| e.to_string())?;
        save_plan_with_action(&plan, &fps, "plugin_toggle", &action_hash)
            .map_err(|e| e.to_string())?;
        Ok(plan)
    })
    .await
    .map_err(|e| format!("后台生成插件切换计划异常: {e}"))?
}

#[tauri::command]
async fn apply_plugin_toggle_cmd(
    op_lock: State<'_, GlobalOpLock>,
    plan_id: String,
    input: PluginToggleInput,
) -> Result<VerifyStatus, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let cfg = PathBuf::from(&input.config_path);
        validate_plugin_toggle_path_in_host_dir(input.host, &cfg).map_err(|e| e.to_string())?;
        let action_hash = compute_action_hash(&input).map_err(|e| e.to_string())?;
        let stored = verify_and_consume_plan(&plan_id, "plugin_toggle", Some(&action_hash))
            .map_err(|e| e.to_string())?;
        let fixer = PluginToggleFixer::new(
            input.host,
            input.scope,
            input.plugin_key,
            input.plugin_display,
            cfg.clone(),
            input.enable,
        )
        .map_err(|e| e.to_string())?;
        let receipt = create_snapshot_with_diffs(
            "plugin_toggle",
            &stored.plan.summary,
            stored.fingerprints,
            &[cfg.as_path()],
            &stored.plan.diffs,
        )
        .map_err(|e| e.to_string())?;
        fixer.apply_verified(&receipt).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台执行插件切换异常: {e}"))?
}

#[tauri::command]
async fn trash_local_plugin_cmd(
    op_lock: State<'_, GlobalOpLock>,
    plugin_name: String,
    path: String,
) -> Result<String, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        let platform = current_platform();
        trash_local_plugin_path(&plugin_name, &PathBuf::from(path), platform.as_ref())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台任务异常: {e}"))?
}

#[tauri::command]
async fn run_dsh_plugin_cli_cmd(
    op_lock: State<'_, GlobalOpLock>,
    profile: String,
    args: Vec<String>,
) -> Result<DshCliResult, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    tokio::task::spawn_blocking(move || {
        run_dsh_plugin_cli(&profile, &args).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("执行 dsh plugin 异常: {e}"))?
}

#[tauri::command]
fn load_cached_scan() -> Option<FullScanReport> {
    load_latest_scan()
}

#[tauri::command]
fn export_diagnostic_markdown(report: FullScanReport, user_log: Option<String>) -> String {
    generate_markdown_report(&report, user_log.as_deref())
}

#[tauri::command]
async fn list_snapshots_cmd() -> Result<Vec<SnapshotMeta>, String> {
    tokio::task::spawn_blocking(|| list_snapshots().map_err(|e| e.to_string()))
        .await
        .map_err(|e| format!("后台读取快照列表异常: {e}"))?
}

#[tauri::command]
async fn read_snapshot_diff_cmd(snapshot_id: String) -> Result<SnapshotDiffDetail, String> {
    tokio::task::spawn_blocking(move || read_snapshot_diff(&snapshot_id).map_err(|e| e.to_string()))
        .await
        .map_err(|e| format!("后台读取快照 Diff 异常: {e}"))?
}

#[tauri::command]
async fn rollback_snapshot_cmd(
    op_lock: State<'_, GlobalOpLock>,
    snapshot_id: String,
    force: Option<bool>,
) -> Result<RollbackReport, String> {
    let _guard = op_lock
        .0
        .try_lock()
        .map_err(|_| "当前正在执行另一项扫描/修复/清理操作，请稍候完成".to_string())?;
    let force_flag = force.unwrap_or(false);
    tokio::task::spawn_blocking(move || {
        rollback_snapshot_verified(&snapshot_id, force_flag).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("后台执行回滚异常: {e}"))?
}

#[tauri::command]
fn open_recycle_bin_cmd() -> Result<(), String> {
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg("shell:RecycleBinFolder")
            .spawn()
            .map_err(|e| format!("打开系统回收站失败: {e}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg("trash:///")
            .spawn()
            .map_err(|e| format!("打开回收站失败: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
fn load_ignored_findings_cmd() -> Vec<String> {
    load_ignored_findings()
}

#[tauri::command]
fn save_ignored_findings_cmd(codes: Vec<String>) -> Result<(), String> {
    save_ignored_findings(&codes).map_err(|e| e.to_string())
}

#[tauri::command]
async fn init_rules_cmd() -> Result<String, String> {
    tokio::task::spawn_blocking(|| {
        init_user_rules_dir()
            .map(|p| p.display().to_string())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("导出规则异常: {e}"))?
}

#[derive(Serialize)]
struct AppRuntimeInfo {
    version: String,
    portable_mode: bool,
    data_dir: String,
    logs_dir: String,
    os_info: String,
    webview_version: String,
    rules_source: String,
}

#[tauri::command]
fn get_app_data_dir_cmd() -> String {
    let dir = app_data_dir();
    let _ = std::fs::create_dir_all(&dir);
    dir.display().to_string()
}

#[tauri::command]
fn get_app_runtime_info_cmd() -> AppRuntimeInfo {
    let data_dir = app_data_dir();
    let logs_dir = app_logs_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(&logs_dir);

    let rules_source = LoadedRules::load(None)
        .map(|r| redact_text(&r.source_label))
        .unwrap_or_else(|_| "embedded (built-in defaults)".to_string());

    AppRuntimeInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        portable_mode: is_portable_mode(),
        data_dir: data_dir.display().to_string(),
        logs_dir: logs_dir.display().to_string(),
        os_info: host_os_summary(),
        webview_version: tauri::webview_version().unwrap_or_else(|_| "unknown".to_string()),
        rules_source,
    }
}

#[tauri::command]
fn open_logs_dir_cmd(app: tauri::AppHandle) -> Result<(), String> {
    let dir = app_logs_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建日志目录失败: {e}"))?;
    app.opener()
        .open_path(dir.to_string_lossy().to_string(), None::<String>)
        .map_err(|e| format!("打开日志目录失败: {e}"))
}

#[tauri::command]
async fn save_byok_key_cmd(api_key: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || save_byok_api_key(&api_key).map_err(|e| e.to_string()))
        .await
        .map_err(|e| format!("保存系统凭据异常: {e}"))?
}

#[tauri::command]
async fn has_byok_key_cmd() -> bool {
    tokio::task::spawn_blocking(has_byok_api_key)
        .await
        .unwrap_or(false)
}

#[tauri::command]
async fn test_byok_cmd(
    base_url: String,
    model: String,
    unsaved_api_key: Option<String>,
) -> ByokTestResult {
    test_byok_connection(&base_url, &model, unsaved_api_key.as_deref()).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let logs_dir = app_logs_dir();
    let _ = std::fs::create_dir_all(&logs_dir);

    // 接入 tauri-plugin-log：仅记录 INFO 及以上，保留最近 5 份且强制脱敏
    let log_plugin = tauri_plugin_log::Builder::new()
        .targets([
            tauri_plugin_log::Target::new(tauri_plugin_log::TargetKind::Stdout),
            tauri_plugin_log::Target::new(tauri_plugin_log::TargetKind::Folder {
                path: logs_dir,
                file_name: Some("envpulse".to_string()),
            }),
        ])
        .level(tauri_plugin_log::log::LevelFilter::Info)
        .level_for(
            "hickory_resolver",
            tauri_plugin_log::log::LevelFilter::Error,
        )
        .max_file_size(2 * 1024 * 1024)
        .rotation_strategy(tauri_plugin_log::RotationStrategy::KeepSome(4))
        .format(|out, message, record| {
            let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
            let sanitized = redact_text(&message.to_string());
            let sanitized_target = redact_text(record.target());
            out.finish(format_args!(
                "[{now}][{}][{}] {sanitized}",
                record.level(),
                sanitized_target
            ));
        })
        .build();

    let mut builder = tauri::Builder::default()
        // 单实例运行防抢锁：必须优先注册，二次启动时唤醒已有主窗口并退出新实例
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
            }
        }))
        .plugin(log_plugin);

    // 便携模式跳过会写入 %APPDATA% 的 window-state 插件，改用 ./data/window_state.json
    if !is_portable_mode() {
        builder = builder.plugin(
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(StateFlags::SIZE | StateFlags::POSITION | StateFlags::MAXIMIZED)
                .build(),
        );
    }

    builder
        .manage(GlobalOpLock(Mutex::new(())))
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let portable = is_portable_mode();
            tracing::info!(
                "EnvPulse v{} 启动（运行模式: {}）",
                env!("CARGO_PKG_VERSION"),
                if portable { "portable" } else { "standard" }
            );

            // 若配置了 create: false，则在此按配置创建主窗口并在便携模式重定向 WebView2 数据目录
            let win = if let Some(existing) = app.get_webview_window("main") {
                Some(existing)
            } else if let Some(cfg) = app.config().app.windows.first().cloned() {
                let mut win_builder = tauri::WebviewWindowBuilder::from_config(app, &cfg)?;
                if portable {
                    let webview_dir = app_data_dir().join("webview");
                    let _ = std::fs::create_dir_all(&webview_dir);
                    win_builder = win_builder.data_directory(webview_dir);
                }
                Some(win_builder.build()?)
            } else {
                None
            };

            if let Some(win) = win {
                // 先按显示器工作区给出合理首次默认尺寸并居中，随后按模式恢复窗口状态
                let mut target_w = 1320u32;
                let mut target_h = 840u32;
                if portable {
                    if let Some(saved) = load_portable_window_state() {
                        target_w = saved.width.max(1060);
                        target_h = saved.height.max(680);
                    }
                }
                if let Ok(Some(monitor)) = win.current_monitor() {
                    let scale = monitor.scale_factor();
                    let work = monitor.work_area();
                    let max_w = ((work.size.width as f64 / scale) * 0.92).floor() as u32;
                    let max_h = ((work.size.height as f64 / scale) * 0.92).floor() as u32;
                    if max_w >= 1060 && target_w > max_w {
                        target_w = max_w;
                    }
                    if max_h >= 680 && target_h > max_h {
                        target_h = max_h;
                    }
                }
                let _ = win.set_size(LogicalSize::new(target_w, target_h));
                let _ = win.center();
                if portable {
                    let win_clone = win.clone();
                    let last_save = Arc::new(std::sync::Mutex::new(None::<Instant>));
                    win.on_window_event(move |event| match event {
                        WindowEvent::Resized(PhysicalSize { width, height }) => {
                            if *width > 0
                                && *height > 0
                                && !win_clone.is_maximized().unwrap_or(false)
                            {
                                let should_save = {
                                    let mut guard =
                                        last_save.lock().unwrap_or_else(|e| e.into_inner());
                                    let now = Instant::now();
                                    let due = guard.map_or(true, |prev| {
                                        now.duration_since(prev) >= Duration::from_millis(300)
                                    });
                                    if due {
                                        *guard = Some(now);
                                    }
                                    due
                                };
                                if should_save {
                                    let scale = win_clone
                                        .current_monitor()
                                        .ok()
                                        .flatten()
                                        .map(|m| m.scale_factor())
                                        .unwrap_or(1.0);
                                    let lw = (*width as f64 / scale).round() as u32;
                                    let lh = (*height as f64 / scale).round() as u32;
                                    save_portable_window_state(lw, lh);
                                }
                            }
                        }
                        WindowEvent::CloseRequested { .. }
                            if !win_clone.is_maximized().unwrap_or(false) =>
                        {
                            if let Ok(PhysicalSize { width, height }) = win_clone.inner_size() {
                                let scale = win_clone
                                    .current_monitor()
                                    .ok()
                                    .flatten()
                                    .map(|m| m.scale_factor())
                                    .unwrap_or(1.0);
                                let lw = (width as f64 / scale).round() as u32;
                                let lh = (height as f64 / scale).round() as u32;
                                save_portable_window_state(lw, lh);
                            }
                        }
                        _ => {}
                    });
                } else {
                    let _ = win.restore_state(
                        StateFlags::SIZE | StateFlags::POSITION | StateFlags::MAXIMIZED,
                    );
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            scan_environment,
            scan_network_only,
            test_ip_provider_cmd,
            evaluate_webrtc_candidates,
            scan_custom_skills_cmd,
            get_default_shared_skills_dir_cmd,
            plan_mcp_sync_cmd,
            apply_mcp_sync_cmd,
            plan_skill_sync_cmd,
            apply_skill_sync_cmd,
            plan_unify_skill_cmd,
            apply_unify_skill_cmd,
            plan_plugin_toggle_cmd,
            apply_plugin_toggle_cmd,
            trash_local_plugin_cmd,
            run_dsh_plugin_cli_cmd,
            plan_path_cleanup_cmd,
            apply_path_cleanup_cmd,
            plan_path_append_cmd,
            apply_path_append_cmd,
            apply_ps_exec_policy_cmd,
            clean_cache_items_cmd,
            terminate_process_cmd,
            load_cached_scan,
            export_diagnostic_markdown,
            list_snapshots_cmd,
            read_snapshot_diff_cmd,
            rollback_snapshot_cmd,
            open_recycle_bin_cmd,
            init_rules_cmd,
            load_ignored_findings_cmd,
            save_ignored_findings_cmd,
            get_app_data_dir_cmd,
            get_app_runtime_info_cmd,
            open_logs_dir_cmd,
            save_byok_key_cmd,
            has_byok_key_cmd,
            test_byok_cmd
        ])
        .run(tauri::generate_context!())
        .unwrap_or_else(|e| panic!("启动 EnvPulse 桌面端失败: {e}"));
}
