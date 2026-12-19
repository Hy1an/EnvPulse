#![forbid(unsafe_code)]

use anyhow::Result;
use clap::{Parser, Subcommand};
use envpulse_core::doctor::redact::{redact_public_ip, redact_text_with_public_ips};
use envpulse_core::doctor::report::generate_markdown_report;
use envpulse_core::model::{
    AgentEgressVerdict, AgentReadinessKind, AgentRouteKind, DnsLeakStatus, EndpointStatus,
    Ipv6LeakStatus, IssueTier, RuntimeStatusKind, Severity, SystemGuardStatus,
};
use envpulse_core::platform::current_platform;
use envpulse_core::rules::LoadedRules;
use envpulse_core::scanner::agent::scan_agents_with_options;
use envpulse_core::scanner::cache::DirMeasureCache;
use envpulse_core::scanner::network::{scan_network_with_tools, NetworkScanOverrides};
use envpulse_core::scanner::{run_full_scan, ScanOptions};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "envpulse",
    version,
    about = "EnvPulse Probe — Read-only headless diagnostic CLI for AI development environments"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 只读检查运行依赖、系统策略、MCP 启动命令、Agent 就绪度与全部诊断结论
    Doctor {
        /// 输出结构化 JSON（供 AI Agent 或自动化脚本解析）
        #[arg(long)]
        json: bool,
        /// 仅本地离线检查，不发起任何外网请求
        #[arg(long)]
        offline: bool,
        /// 对 JSON 字符串中的用户路径与公网 IP 进一步脱敏
        #[arg(long)]
        redact: bool,
        /// 指定外置 rules/ 目录覆盖内置规则
        #[arg(long)]
        rules_dir: Option<PathBuf>,
    },
    /// 只读检测代理配置、IPv6/DNS 防泄露、AI 端点可达性与本地 Agent 真实出口
    Network {
        /// 输出结构化 JSON（供 AI Agent 或自动化脚本解析）
        #[arg(long)]
        json: bool,
        /// 仅本地离线检查，不发起任何外网请求
        #[arg(long)]
        offline: bool,
        /// 对 JSON 字符串中的用户路径与公网 IP 进一步脱敏
        #[arg(long)]
        redact: bool,
        /// 指定外置 rules/ 目录覆盖内置规则
        #[arg(long)]
        rules_dir: Option<PathBuf>,
    },
    /// 输出完整只读环境体检摘要、脱敏 JSON 或 Markdown 排错报告
    Scan {
        /// 输出结构化 JSON（供 AI Agent 或自动化脚本解析）
        #[arg(long, conflicts_with = "markdown")]
        json: bool,
        /// 输出已脱敏的 Markdown 排错报告（适合贴入对话或提 Issue）
        #[arg(long, conflicts_with = "json")]
        markdown: bool,
        /// 仅本地离线检查，不发起任何外网请求
        #[arg(long)]
        offline: bool,
        /// 对 JSON 字符串中的用户路径与公网 IP 进一步脱敏
        #[arg(long)]
        redact: bool,
        /// 指定外置 rules/ 目录覆盖内置规则
        #[arg(long)]
        rules_dir: Option<PathBuf>,
    },
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn redact_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => {
            *s = redact_text_with_public_ips(s);
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                redact_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_k, v) in map {
                redact_json_value(v);
            }
        }
        _ => {}
    }
}

fn print_json<T: Serialize>(value: &T, redact: bool) -> Result<()> {
    if redact {
        let mut v = serde_json::to_value(value)?;
        redact_json_value(&mut v);
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let platform = current_platform();

    match cli.command {
        Commands::Doctor {
            json,
            offline,
            redact,
            rules_dir,
        } => {
            let rules = LoadedRules::load(rules_dir.as_deref())?;
            let report = run_full_scan(
                &rules,
                platform.as_ref(),
                &ScanOptions {
                    offline,
                    read_only_probe: true,
                    ..Default::default()
                },
            )
            .await;

            if json {
                let payload = serde_json::json!({
                    "platform": report.snapshot.platform,
                    "offline_mode": report.offline_mode,
                    "duration_ms": report.snapshot.duration_ms,
                    "readiness": report.readiness_report,
                    "findings": report.snapshot.findings,
                    "tools": report.snapshot.tools,
                });
                return print_json(&payload, redact);
            }

            let rd = &report.readiness_report;
            println!(
                "=== EnvPulse 环境体检 ({}, 耗时 {} ms) ===",
                report.snapshot.platform, report.snapshot.duration_ms
            );

            println!("\n[1] 基础运行依赖:");
            for rt in &rd.runtimes {
                let st = match rt.status {
                    RuntimeStatusKind::Ready => "就绪",
                    RuntimeStatusKind::VersionTooLow => "版本过低",
                    RuntimeStatusKind::Missing => "缺失(必需)",
                    RuntimeStatusKind::OptionalMissing => "未安装(无依赖)",
                };
                let deps = if rt.dependent_agents.is_empty() && rt.dependent_mcp_count == 0 {
                    "当前无工具依赖".to_string()
                } else {
                    format!(
                        "{}{}",
                        rt.dependent_agents.join("、"),
                        if rt.dependent_mcp_count > 0 {
                            format!(" + {} 个 MCP", rt.dependent_mcp_count)
                        } else {
                            String::new()
                        }
                    )
                };
                println!(
                    "  - {:<20} [{:<12}] 版本={:<12} | 依赖={}",
                    rt.display_name,
                    st,
                    rt.version.as_deref().unwrap_or("-"),
                    deps
                );
            }

            if !rd.system_guards.is_empty() {
                println!("\n[2] 系统执行环境:");
                for g in &rd.system_guards {
                    let st = match g.status {
                        SystemGuardStatus::Ok => "正常",
                        SystemGuardStatus::ActionRequired => "需处理",
                        SystemGuardStatus::Optional => "可选",
                        SystemGuardStatus::NotApplicable => "不适用",
                    };
                    println!(
                        "  - {:<32} [{:<6}] {} — {}",
                        g.display_name, st, g.current_value, g.summary
                    );
                }
            }

            println!("\n[3] MCP 启动命令校验 ({} 项):", rd.mcp_commands.len());
            for mc in &rd.mcp_commands {
                println!(
                    "  - {}/{} ({}) -> {}",
                    mc.agent_name,
                    mc.server_name,
                    mc.command,
                    if mc.executable {
                        "可执行"
                    } else {
                        &mc.detail
                    }
                );
            }

            println!("\n[4] Agent 综合就绪度 ({} 个):", rd.agent_summaries.len());
            for ag in &rd.agent_summaries {
                let st = match ag.status {
                    AgentReadinessKind::Ready if report.offline_mode => "本地就绪(离线)",
                    AgentReadinessKind::Ready => "就绪",
                    AgentReadinessKind::ServiceStopped => "未启动",
                    AgentReadinessKind::Blocked => "缺依赖/受阻",
                    AgentReadinessKind::MissingCredentials => "未配置凭据",
                };
                let note = if ag.reasons.is_empty() {
                    ag.credential_note.clone()
                } else {
                    ag.reasons.join("；")
                };
                println!("  - {:<20} [{:<10}] {}", ag.display_name, st, note);
            }

            if !report.snapshot.findings.is_empty() {
                println!("\n[5] 诊断结论 ({} 项):", report.snapshot.findings.len());
                for f in &report.snapshot.findings {
                    let tier = match f.issue_tier {
                        IssueTier::ActionRequired => "建议处理",
                        IssueTier::Optional => "可选优化",
                    };
                    let sev = match f.severity {
                        Severity::Blocker => "阻断",
                        Severity::Warning => "警告",
                        Severity::Info => "提示",
                    };
                    println!("  [{tier} · {sev}] {} ({})", f.title, f.rule_code);
                    for ev in f.evidences.iter().take(2) {
                        println!("    证据: {}", redact_text_with_public_ips(&ev.summary));
                    }
                }
            }
        }
        Commands::Network {
            json,
            offline,
            redact,
            rules_dir,
        } => {
            let rules = LoadedRules::load(rules_dir.as_deref())?;
            let dir_cache = DirMeasureCache::new();
            let (tools, _) =
                scan_agents_with_options(&rules.agents, platform.as_ref(), &dir_cache, true);
            let (net, _links, _findings) = scan_network_with_tools(
                &rules.probes,
                platform.as_ref(),
                &tools,
                offline,
                &NetworkScanOverrides::default(),
            )
            .await;

            if json {
                return print_json(&net, redact);
            }

            let lc = &net.local_check;
            println!(
                "代理状态: 系统代理={} ({:?}) | TUN={} | 存活端口={:?} | NO_PROXY回环={}",
                lc.system_proxy_enabled,
                lc.system_proxy_server,
                lc.tun_detected,
                lc.active_local_ports,
                lc.no_proxy_has_loopback
            );
            if let Some(ref d) = net.direct_ip {
                println!(
                    "直连出口: {} | {} | {:?} ({})",
                    redact_public_ip(&d.ip),
                    d.country_code,
                    d.ip_type,
                    d.provider
                );
            }
            if let Some(ref p) = net.proxy_ip {
                println!(
                    "代理出口: {} | {} | {:?} ({})",
                    redact_public_ip(&p.ip),
                    p.country_code,
                    p.ip_type,
                    p.provider
                );
            }

            println!("防泄露检测:");
            match &net.leak_report.ipv6 {
                Ipv6LeakStatus::Ipv6Disabled => println!("  - IPv6: 未启用/不可达"),
                Ipv6LeakStatus::Safe {
                    direct_ipv6: Some(_),
                    country_code: Some(code),
                    ..
                } if !envpulse_core::probe::leak::is_unknown_country(code) => {
                    println!("  - IPv6: 未发现泄露 ({code})");
                }
                Ipv6LeakStatus::Safe { .. } => println!("  - IPv6: 未确认"),
                Ipv6LeakStatus::Ipv6Leak {
                    direct_ipv6,
                    direct_country,
                    ..
                } => {
                    println!(
                        "  - IPv6: [泄露告警] 直连 {} ({direct_country})",
                        redact_public_ip(direct_ipv6)
                    );
                }
                Ipv6LeakStatus::CheckFailed { reason } => {
                    println!("  - IPv6: 探测失败/未知（{reason}）");
                }
                Ipv6LeakStatus::Offline => println!("  - IPv6: 离线未检测"),
            }
            match &net.leak_report.dns {
                DnsLeakStatus::FakeIpTakenOver { resolved_ip } => {
                    println!("  - DNS : Fake-IP 已接管本次解析 ({resolved_ip})");
                }
                DnsLeakStatus::Safe {
                    dns_exit_ip,
                    country_code,
                } => {
                    let has_ip = dns_exit_ip.as_deref().is_some_and(|s| !s.trim().is_empty());
                    let known_cc = country_code.as_deref().filter(|c| {
                        let norm = c.trim().to_ascii_uppercase();
                        !norm.is_empty()
                            && !matches!(norm.as_str(), "UNKNOWN" | "ZZ" | "XX" | "N/A")
                    });
                    if has_ip && known_cc.is_some() {
                        println!(
                            "  - DNS : 未发现泄露 ({} / {})",
                            redact_public_ip(dns_exit_ip.as_deref().unwrap_or_default()),
                            known_cc.unwrap_or_default()
                        );
                    } else {
                        println!(
                            "  - DNS : 未确认 ({} / {})",
                            dns_exit_ip
                                .as_deref()
                                .map(redact_public_ip)
                                .unwrap_or_else(|| "无出口IP".to_string()),
                            country_code.as_deref().unwrap_or("未知地区")
                        );
                    }
                }
                DnsLeakStatus::DnsLeak {
                    dns_exit_ip,
                    dns_country,
                    ..
                } => {
                    println!(
                        "  - DNS : [泄露告警] 出口 {} ({dns_country})",
                        redact_public_ip(dns_exit_ip)
                    );
                }
                DnsLeakStatus::CheckFailed { reason } => {
                    println!("  - DNS : 检测失败 ({reason})");
                }
                DnsLeakStatus::Offline => println!("  - DNS : 离线未检测"),
            }

            if !net.endpoints.is_empty() {
                println!("关键端点连通性 ({} 项):", net.endpoints.len());
                for ep in &net.endpoints {
                    let txt = match &ep.status {
                        EndpointStatus::DirectOk { latency_ms } => {
                            format!("直连连通 ({latency_ms} ms)")
                        }
                        EndpointStatus::ProxyOk { latency_ms } => {
                            format!("代理连通 ({latency_ms} ms)")
                        }
                        EndpointStatus::BlockedOrForbidden { status_code } => {
                            format!("被拒/风控 (HTTP {status_code})")
                        }
                        EndpointStatus::TimeoutOrFailed { reason } => {
                            format!("超时/失败 ({reason})")
                        }
                    };
                    println!("  - {:<18} {}", ep.name, txt);
                }
            }

            println!("本地 Agent 真实出口 ({} 个):", net.agent_egress.len());
            for ag in &net.agent_egress {
                let route = match ag.route_kind {
                    AgentRouteKind::AgentProxy => "Agent专属代理",
                    AgentRouteKind::EnvProxy => "环境变量代理",
                    AgentRouteKind::TunTakeover => "TUN接管",
                    AgentRouteKind::CustomRelay => "自定义中转",
                    AgentRouteKind::LocalModel => "本地模型",
                    AgentRouteKind::Direct => "直连",
                    AgentRouteKind::DirectLeak => "⚠ 漏网直连",
                };
                let verdict = match ag.verdict {
                    AgentEgressVerdict::Allowed => "放行",
                    AgentEgressVerdict::GeoBlocked403 => "地区拒访403",
                    AgentEgressVerdict::WafBlocked => "WAF拦截",
                    AgentEgressVerdict::CustomReachable => "中转连通",
                    AgentEgressVerdict::LocalReachable => "本地可达",
                    AgentEgressVerdict::TimeoutOrFailed => "超时/失败",
                    AgentEgressVerdict::Offline => "离线",
                };
                let split_tag = match (&ag.policy_group, &ag.proxy_node) {
                    (Some(g), Some(n)) => format!(" | {g}->{n}"),
                    (Some(g), None) => format!(" | {g}"),
                    _ => String::new(),
                };
                println!(
                    "  - {:<22} [{:<10}{}] 目标={} 出口={}({}) -> {} ({})",
                    ag.display_name,
                    route,
                    split_tag,
                    ag.target_host,
                    ag.exit_ip
                        .as_deref()
                        .map(redact_public_ip)
                        .unwrap_or_else(|| "-".to_string()),
                    ag.exit_country.as_deref().unwrap_or("-"),
                    verdict,
                    ag.latency_ms
                        .map(|m| format!("{m}ms"))
                        .unwrap_or_else(|| "-".to_string())
                );
            }
        }
        Commands::Scan {
            json,
            markdown,
            offline,
            redact,
            rules_dir,
        } => {
            let rules = LoadedRules::load(rules_dir.as_deref())?;
            let report = run_full_scan(
                &rules,
                platform.as_ref(),
                &ScanOptions {
                    offline,
                    read_only_probe: true,
                    ..Default::default()
                },
            )
            .await;

            if markdown {
                println!("{}", generate_markdown_report(&report, None));
                return Ok(());
            }
            if json {
                return print_json(&report, redact);
            }

            let snap = &report.snapshot;
            let blockers = snap
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Blocker)
                .count();
            let warnings = snap
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Warning)
                .count();
            let infos = snap
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Info)
                .count();

            println!(
                "=== 本地 AI 工具链体检摘要 ({}, 耗时 {} ms, 规则: {}) ===",
                snap.platform, snap.duration_ms, report.rules_source
            );
            println!(
                "诊断结论: 阻断 {blockers} | 警告 {warnings} | 提示 {infos} | 已发现工具 {} 个",
                snap.tools.len()
            );

            let lc = &snap.network.local_check;
            println!(
                "本地代理: 系统代理={} ({:?}) | 存活端口={:?} | TUN={} | ENV对齐={} | NO_PROXY回环={}",
                lc.system_proxy_enabled,
                lc.system_proxy_server,
                lc.active_local_ports,
                lc.tun_detected,
                lc.env_aligned,
                lc.no_proxy_has_loopback
            );
            if let Some(ref d) = snap.network.direct_ip {
                println!(
                    "直连出口: {} | {} | {:?} | 受限区={}",
                    redact_public_ip(&d.ip),
                    d.country_code,
                    d.ip_type,
                    d.is_restricted_region
                );
            }
            if let Some(ref p) = snap.network.proxy_ip {
                println!(
                    "代理出口: {} | {} | {:?} | 受限区={}",
                    redact_public_ip(&p.ip),
                    p.country_code,
                    p.ip_type,
                    p.is_restricted_region
                );
            }
            println!(
                "资产与空间: MCP={} 个 | Skill={} 个 | 可安全清理缓存={} | 受保护资产={}",
                report.mcp_skill_report.mcp_servers.len(),
                report.mcp_skill_report.skills.len(),
                fmt_bytes(report.cache_report.total_safe_cache_bytes),
                fmt_bytes(report.cache_report.total_protected_bytes)
            );
            if !snap.findings.is_empty() {
                println!("\n优先关注清单:");
                for f in &snap.findings {
                    let sev = match f.severity {
                        Severity::Blocker => "阻断",
                        Severity::Warning => "警告",
                        Severity::Info => "提示",
                    };
                    println!("  [{sev}] {} ({})", f.title, f.rule_code);
                }
            }
        }
    }

    Ok(())
}
