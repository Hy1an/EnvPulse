pub mod agent;
pub mod cache;
pub mod mcp_skill;
pub mod network;
pub mod path;
pub mod plugin;

use crate::model::{EnvironmentSnapshot, Finding, FullScanReport, Severity};
use crate::platform::{current_platform, PlatformAdapter};
use crate::rules::LoadedRules;
use network::NetworkScanOverrides;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub offline: bool,
    pub network_overrides: NetworkScanOverrides,
    pub shared_skills_dir: Option<PathBuf>,
    pub read_only_probe: bool,
}

pub async fn run_full_scan(
    rules: &LoadedRules,
    platform: &dyn PlatformAdapter,
    options: &ScanOptions,
) -> FullScanReport {
    let start = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();

    // 1. 最大并发启动：工具发现 + PATH 检查 + 插件扫描 + 共享 Skills + 缓存预扫描 + 本地代理上下文
    let dir_cache = Arc::new(cache::DirMeasureCache::new());
    let rules_agents = rules.clone();
    let dir_cache_agents = Arc::clone(&dir_cache);
    let skip_cache_write = options.read_only_probe;
    let agents_handle = tokio::task::spawn_blocking(move || {
        let plat = current_platform();
        agent::scan_agents_with_options(
            &rules_agents.agents,
            plat.as_ref(),
            &dir_cache_agents,
            skip_cache_write,
        )
    });

    let path_handle = tokio::task::spawn_blocking(move || {
        let plat = current_platform();
        path::scan_path(plat.as_ref())
    });

    let plugin_handle = tokio::task::spawn_blocking(move || {
        let plat = current_platform();
        plugin::scan_plugins(plat.as_ref())
    });

    let custom_shared_for_scan = options.shared_skills_dir.clone();
    let shared_skills_handle = tokio::task::spawn_blocking(move || {
        mcp_skill::scan_shared_skills(custom_shared_for_scan.as_deref())
    });

    let rules_caches = rules.clone();
    let dir_cache_caches = Arc::clone(&dir_cache);
    let caches_handle = tokio::task::spawn_blocking(move || {
        let plat = current_platform();
        cache::scan_caches_with_agent_rules(
            &rules_caches.caches,
            Some(&rules_caches.agents),
            &[],
            plat.as_ref(),
            &dir_cache_caches,
        )
    });

    // 仅探测一次本地代理与端口号，供网络基线与 Agent 出网实测复用
    let prepared_proxy =
        network::prepare_local_proxy_check(&rules.probes, platform, &options.network_overrides)
            .await;

    let net_base_fut = network::scan_network_base_with_prepared(
        &rules.probes,
        platform,
        &prepared_proxy,
        options.offline,
        &options.network_overrides,
    );

    let restricted_for_agents = rules.probes.egress_ip.ai_restricted_countries.clone();
    let offline_mode = options.offline;
    let has_net = platform.has_active_non_loopback_network();
    let lc_for_agents = prepared_proxy.local_check.clone();
    let agents_and_egress_fut = async move {
        let (tools, tool_findings) = agents_handle.await.unwrap_or_else(|_| {
            agent::scan_agents_with_options(
                &rules.agents,
                platform,
                &dir_cache,
                options.read_only_probe,
            )
        });
        let agent_egress = if offline_mode || has_net {
            crate::probe::agent_egress::probe_agents_egress(
                &tools,
                &lc_for_agents,
                &restricted_for_agents,
                offline_mode,
            )
            .await
        } else {
            Vec::new()
        };
        (tools, tool_findings, agent_egress, dir_cache)
    };

    let (
        (tools, tool_findings, agent_egress, dir_cache),
        path_res,
        plugin_res,
        shared_res,
        caches_res,
        net_base_res,
    ) = tokio::join!(
        agents_and_egress_fut,
        path_handle,
        plugin_handle,
        shared_skills_handle,
        caches_handle,
        net_base_fut
    );

    let (path_report, path_findings) = path_res.unwrap_or_else(|_| path::scan_path(platform));
    let (plugin_report, plugin_findings) =
        plugin_res.unwrap_or_else(|_| plugin::scan_plugins(platform));
    let shared_skills = shared_res
        .unwrap_or_else(|_| mcp_skill::scan_shared_skills(options.shared_skills_dir.as_deref()));
    let (mut cache_report, mut cache_findings) = caches_res.unwrap_or_else(|_| {
        cache::scan_caches_with_agent_rules(
            &rules.caches,
            Some(&rules.agents),
            &tools,
            platform,
            &dir_cache,
        )
    });

    let (direct_ip, proxy_ip, endpoints, leak_report) = net_base_res;

    // 补充汇总孤儿残留工具占用（投递至 spawn_blocking，复用 dir_cache，不阻塞异步执行器）
    if cache_report.total_orphan_bytes == 0
        && tools
            .iter()
            .any(|t| t.run_state == crate::model::ToolRunState::OrphanResidue)
    {
        let rules_caches2 = rules.caches.clone();
        let rules_agents2 = rules.agents.clone();
        let tools_for_cache = tools.clone();
        let dir_cache2 = Arc::clone(&dir_cache);
        if let Ok((recomputed_cache, recomputed_findings)) =
            tokio::task::spawn_blocking(move || {
                let plat = current_platform();
                cache::scan_caches_with_agent_rules(
                    &rules_caches2,
                    Some(&rules_agents2),
                    &tools_for_cache,
                    plat.as_ref(),
                    &dir_cache2,
                )
            })
            .await
        {
            cache_report = recomputed_cache;
            cache_findings = recomputed_findings;
        }
    }

    findings.extend(tool_findings);
    findings.extend(path_findings);
    findings.extend(cache_findings);
    findings.extend(plugin_findings);

    // 2. MCP/Skills 健康度扫描（直接复用 local_check）
    let rules_mcp = rules.clone();
    let local_check_for_mcp = prepared_proxy.local_check.clone();
    let (mcp_skill_report, mcp_findings) = tokio::task::spawn_blocking(move || {
        let plat = current_platform();
        mcp_skill::scan_mcp_and_skills(&rules_mcp.agents, &local_check_for_mcp, plat.as_ref())
    })
    .await
    .unwrap_or_else(|_| {
        mcp_skill::scan_mcp_and_skills(&rules.agents, &prepared_proxy.local_check, platform)
    });

    let (network, egress_lookup_links, net_findings) = network::finalize_network_report(
        &rules.probes,
        prepared_proxy,
        direct_ip,
        proxy_ip,
        endpoints,
        leak_report,
        agent_egress,
        options.offline,
    );

    findings.extend(net_findings);
    findings.extend(mcp_findings);

    let tools_for_ready = tools.clone();
    let path_for_ready = path_report.clone();
    let mcp_for_ready = mcp_skill_report.mcp_servers.clone();
    let egress_for_ready = network.agent_egress.clone();
    let (readiness_report, readiness_findings) = tokio::task::spawn_blocking(move || {
        crate::probe::readiness::scan_readiness(
            &tools_for_ready,
            &path_for_ready,
            &mcp_for_ready,
            &egress_for_ready,
        )
    })
    .await
    .unwrap_or_else(|_| {
        crate::probe::readiness::scan_readiness(
            &tools,
            &path_report,
            &mcp_skill_report.mcp_servers,
            &network.agent_egress,
        )
    });

    findings.extend(readiness_findings);

    for f in &mut findings {
        crate::model::enrich_finding(f);
    }

    findings.sort_by_key(|f| match f.issue_tier {
        crate::model::IssueTier::ActionRequired => match f.severity {
            Severity::Blocker => 0,
            Severity::Warning => 1,
            Severity::Info => 2,
        },
        crate::model::IssueTier::Optional => match f.severity {
            Severity::Blocker => 3,
            Severity::Warning => 4,
            Severity::Info => 5,
        },
    });

    let scanned_at_epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let snapshot = EnvironmentSnapshot {
        snapshot_version: "0.1".to_string(),
        scan_id: uuid::Uuid::new_v4().to_string(),
        platform: match platform.platform_kind() {
            crate::platform::PlatformKind::Windows => "windows".to_string(),
            crate::platform::PlatformKind::Linux => "linux".to_string(),
        },
        host_fingerprint: Some(crate::repair::snapshot::current_host_fingerprint()),
        network_refresh_id: None,
        scanned_at_epoch_ms,
        duration_ms: start.elapsed().as_millis() as u64,
        tools,
        network,
        findings,
    };

    FullScanReport {
        snapshot,
        path_report,
        mcp_skill_report,
        cache_report,
        plugin_report,
        shared_skills,
        readiness_report,
        egress_lookup_links,
        offline_mode: options.offline,
        rules_source: rules.source_label.clone(),
    }
}
