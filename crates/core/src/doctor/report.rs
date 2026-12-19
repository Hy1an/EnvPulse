use crate::doctor::redact::{redact_public_ip, redact_relay_host, redact_text_with_public_ips};
use crate::model::{
    DnsLeakStatus, EndpointStatus, FullScanReport, Ipv6LeakStatus, Severity, WebRtcLeakStatus,
};
use std::fmt::Write;

/// 采集脱敏后的宿主操作系统摘要（供设置页“复制环境信息”使用）
pub fn host_os_summary() -> String {
    let os_ver = sysinfo::System::long_os_version()
        .unwrap_or_else(|| format!("{} {}", std::env::consts::OS, std::env::consts::ARCH));
    format!("{os_ver} ({})", std::env::consts::ARCH)
}

pub fn generate_markdown_report(report: &FullScanReport, user_error_log: Option<&str>) -> String {
    let mut out = String::new();
    let snap = &report.snapshot;

    let _ = writeln!(out, "# EnvPulse 环境诊断报告（已脱敏）\n");
    let _ = writeln!(
        out,
        "- **平台**: `{}` | **扫描耗时**: `{:.1}s` | **离线模式**: `{}`\n",
        snap.platform,
        snap.duration_ms as f64 / 1000.0,
        report.offline_mode
    );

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
    let _ = writeln!(
        out,
        "## 一、问题概览（阻断 {blockers} / 警告 {warnings} / 提示 {infos}）\n"
    );

    if snap.findings.is_empty() {
        let _ = writeln!(out, "未发现异常病灶。\n");
    } else {
        for f in &snap.findings {
            let sev = match f.severity {
                Severity::Blocker => "阻断",
                Severity::Warning => "警告",
                Severity::Info => "提示",
            };
            let _ = writeln!(out, "### [{sev}] {} (`{}`)", f.title, f.rule_code);
            let _ = writeln!(
                out,
                "- **结论**: {}",
                redact_text_with_public_ips(&f.explanation)
            );
            for ev in &f.evidences {
                let _ = writeln!(
                    out,
                    "- **证据 (`{}`)**: {}",
                    ev.source,
                    redact_text_with_public_ips(&ev.summary)
                );
            }
            let _ = writeln!(out);
        }
    }

    let _ = writeln!(out, "## 二、网络与出口体检\n");
    let lc = &snap.network.local_check;
    let masked_sys_proxy = lc.system_proxy_server.as_deref().map(redact_relay_host);
    let _ = writeln!(
        out,
        "- **系统代理**: `{}` (`{:?}`) | **TUN 接管**: `{}` | **存活本地端口**: `{:?}`",
        lc.system_proxy_enabled, masked_sys_proxy, lc.tun_detected, lc.active_local_ports
    );
    let _ = writeln!(
        out,
        "- **环境变量对齐**: `{}` | **NO_PROXY 回环放行**: `{}`\n",
        lc.env_aligned, lc.no_proxy_has_loopback
    );

    if let Some(ref d) = snap.network.direct_ip {
        let _ = writeln!(
            out,
            "- **直连出口**: `{}` | `{}` | `{:?}` | 受限区: `{}` (源: `{}`)",
            redact_public_ip(&d.ip),
            d.country_code,
            d.ip_type,
            d.is_restricted_region,
            d.provider
        );
    }
    if let Some(ref p) = snap.network.proxy_ip {
        let _ = writeln!(
            out,
            "- **代理出口**: `{}` | `{}` | `{:?}` | 受限区: `{}` (源: `{}`)",
            redact_public_ip(&p.ip),
            p.country_code,
            p.ip_type,
            p.is_restricted_region,
            p.provider
        );
    }
    if !snap.network.endpoints.is_empty() {
        let _ = writeln!(out, "\n**端点连通性**：");
        for ep in &snap.network.endpoints {
            let status_txt = match &ep.status {
                EndpointStatus::DirectOk { latency_ms } => format!("直连连通 ({latency_ms} ms)"),
                EndpointStatus::ProxyOk { latency_ms } => format!("代理连通 ({latency_ms} ms)"),
                EndpointStatus::BlockedOrForbidden { status_code } => {
                    format!("被拒/风控 (HTTP {status_code})")
                }
                EndpointStatus::TimeoutOrFailed { reason } => format!("超时或失败 ({reason})"),
            };
            let _ = writeln!(out, "- {} (`{}`): {}", ep.name, ep.url, status_txt);
        }
    }

    let lr = &snap.network.leak_report;
    let _ = writeln!(out, "\n**三重防泄露体检**：");
    let ipv6_txt = match &lr.ipv6 {
        Ipv6LeakStatus::Ipv6Disabled => "IPv6 未启用/不可达".to_string(),
        Ipv6LeakStatus::Safe {
            direct_ipv6: Some(_),
            country_code: Some(code),
            ..
        } if !crate::probe::leak::is_unknown_country(code) => format!("IPv6 未发现泄露 ({code})"),
        Ipv6LeakStatus::Safe { .. } => "IPv6 未确认".to_string(),
        Ipv6LeakStatus::Ipv6Leak {
            direct_ipv6,
            direct_country,
            ..
        } => {
            format!(
                "存在直连泄露: {} ({})",
                redact_public_ip(direct_ipv6),
                direct_country
            )
        }
        Ipv6LeakStatus::CheckFailed { reason } => format!("IPv6 探测失败/未知 ({reason})"),
        Ipv6LeakStatus::Offline => "离线未检测".to_string(),
    };
    let dns_txt = match &lr.dns {
        DnsLeakStatus::FakeIpTakenOver { resolved_ip } => {
            format!("Fake-IP 已接管本次解析 ({resolved_ip})")
        }
        DnsLeakStatus::Safe {
            dns_exit_ip,
            country_code,
        } => {
            let has_ip = dns_exit_ip.as_deref().is_some_and(|s| !s.trim().is_empty());
            let known_cc = country_code.as_deref().filter(|c| {
                let norm = c.trim().to_ascii_uppercase();
                !norm.is_empty() && !matches!(norm.as_str(), "UNKNOWN" | "ZZ" | "XX" | "N/A")
            });
            if has_ip && known_cc.is_some() {
                format!(
                    "DNS 未发现泄露 ({} / {})",
                    redact_public_ip(dns_exit_ip.as_deref().unwrap_or_default()),
                    known_cc.unwrap_or_default()
                )
            } else {
                format!(
                    "DNS 未确认 ({} / {})",
                    dns_exit_ip
                        .as_deref()
                        .map(redact_public_ip)
                        .unwrap_or_else(|| "无出口IP".to_string()),
                    country_code.as_deref().unwrap_or("未知地区")
                )
            }
        }
        DnsLeakStatus::DnsLeak {
            dns_exit_ip,
            dns_country,
            ..
        } => format!(
            "存在 DNS 泄露: {} ({})",
            redact_public_ip(dns_exit_ip),
            dns_country
        ),
        DnsLeakStatus::CheckFailed { reason } => format!("检测失败 ({reason})"),
        DnsLeakStatus::Offline => "离线未检测".to_string(),
    };
    let webrtc_txt = match &lr.webrtc {
        WebRtcLeakStatus::CheckFailed { reason } => {
            format!("WebRTC 未确认：{}", reason.description())
        }
        WebRtcLeakStatus::Safe { srflx_ips } if srflx_ips.is_empty() => {
            "WebRTC 未获取反射地址/未知 (srflx=0 项)".to_string()
        }
        WebRtcLeakStatus::Safe { srflx_ips } => {
            format!("WebRTC 未发现泄露 (srflx={} 项)", srflx_ips.len())
        }
        WebRtcLeakStatus::WebRtcUdpLeak {
            exposed_ip,
            exposed_country,
            ..
        } => format!(
            "存在 UDP 泄露: {} ({})",
            redact_public_ip(exposed_ip),
            exposed_country
        ),
        WebRtcLeakStatus::Offline => "离线未检测".to_string(),
        WebRtcLeakStatus::Unchecked => "待前端检测".to_string(),
    };
    let _ = writeln!(
        out,
        "- **IPv6**: {ipv6_txt}\n- **DNS**: {dns_txt}\n- **WebRTC**: {webrtc_txt}"
    );

    if !snap.network.agent_egress.is_empty() {
        let _ = writeln!(out, "\n**本地 Agent 真实出口实测**：");
        for ag in &snap.network.agent_egress {
            let ip_txt = ag
                .exit_ip
                .as_deref()
                .map(redact_public_ip)
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "- {} | 路由=`{:?}` | 目标=`{}` | 出口=`{}` ({}) | 判定=`{:?}`",
                ag.display_name,
                ag.route_kind,
                redact_relay_host(&ag.target_host),
                ip_txt,
                ag.exit_country.as_deref().unwrap_or("-"),
                ag.verdict
            );
        }
    }

    let _ = writeln!(
        out,
        "\n## 三、已发现 AI 工具与运行时 ({} 个)\n",
        snap.tools.len()
    );
    for t in &snap.tools {
        let _ = writeln!(
            out,
            "- **{}** [`{:?}` / `{:?}`] 版本: `{}` | 来源: `{}` | 进程数: `{}`",
            t.display_name,
            t.support_level,
            t.run_state,
            t.version.as_deref().unwrap_or("-"),
            t.install_source.as_deref().unwrap_or("-"),
            t.processes.len()
        );
    }

    let _ = writeln!(
        out,
        "\n## 四、PATH 与 MCP / Skill 摘要\n- 静态 PATH: {} 条（失效 {} / 重复 {}），Shell 动态注入: {} 条\n- MCP Server: {} 个，Skill: {} 个\n- 可安全清理缓存: {:.1} MB，受保护资产: {:.1} MB",
        report.path_report.static_entries.len(),
        report.path_report.missing_count,
        report.path_report.duplicate_count,
        report.path_report.dynamic_entries.len(),
        report.mcp_skill_report.mcp_servers.len(),
        report.mcp_skill_report.skills.len(),
        report.cache_report.total_safe_cache_bytes as f64 / (1024.0 * 1024.0),
        report.cache_report.total_protected_bytes as f64 / (1024.0 * 1024.0),
    );

    if let Some(err) = user_error_log {
        if !err.trim().is_empty() {
            let safe_err = redact_text_with_public_ips(err);
            let mut max_run = 2usize;
            let mut cur = 0usize;
            for ch in safe_err.chars() {
                if ch == '`' {
                    cur += 1;
                    if cur > max_run {
                        max_run = cur;
                    }
                } else {
                    cur = 0;
                }
            }
            let fence = "`".repeat(max_run + 1);
            let _ = writeln!(
                out,
                "\n## 五、用户附带报错日志（已脱敏）\n{fence}\n{safe_err}\n{fence}"
            );
        }
    }

    redact_text_with_public_ips(&out)
}
