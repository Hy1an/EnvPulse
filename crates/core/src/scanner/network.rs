use crate::doctor::redact::redact_text;
use crate::model::{
    AgentEgressResult, AgentEgressVerdict, AgentRouteKind, Confidence, CustomIpProvider,
    DnsLeakStatus, EndpointProbeResult, EndpointStatus, Evidence, ExternalLookupLink, Finding,
    IpType, Ipv6LeakStatus, LeakReport, LocalProxyCheck, NetworkHealthReport, Severity,
    ToolInstance,
};
use crate::platform::{current_platform, PlatformAdapter};
use crate::probe::agent_egress::probe_agents_egress;
use crate::probe::clash_rules::{
    load_active_clash_engine_with_control, ClashControlEndpoint, ClashRuleEngine,
};
use crate::probe::leak::{get_shared_client, probe_leaks, query_egress_ip_with_rules};
use crate::rules::{expand_path_vars, EndpointRule, ProbesRuleSet, ToolProxyConfigRule};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone)]
pub struct PreparedProxyContext {
    pub local_check: LocalProxyCheck,
    pub active_proxy_url: Option<String>,
    pub env_proxy: Option<String>,
    pub env_conflicts: Vec<String>,
}

async fn probe_local_ports(ports: &[u16], timeout_ms: u64) -> Vec<u16> {
    let mut set = tokio::task::JoinSet::new();
    for &port in ports {
        set.spawn(async move {
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            let res = timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr)).await;
            if matches!(res, Ok(Ok(_))) {
                Some(port)
            } else {
                None
            }
        });
    }

    let mut active = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(port)) = res {
            active.push(port);
        }
    }
    active
}

fn extract_host_only(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        if let Ok(u) = reqwest::Url::parse(trimmed) {
            if let Some(h) = u.host_str() {
                return h
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase();
            }
        }
    }
    let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']')
            .next()
            .unwrap_or(host_port)
            .to_ascii_lowercase()
    } else if host_port.parse::<IpAddr>().is_ok() {
        host_port.to_ascii_lowercase()
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or(host_port)
            .to_ascii_lowercase()
    }
}

fn is_loopback_proxy_target(proxy: &str) -> bool {
    let host = extract_host_only(proxy);
    host == "127.0.0.1"
        || host == "localhost"
        || host == "::1"
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

/// `probe_local_ports` 仅探测 `127.0.0.1:<port>`，不得据此确认 `127.0.0.2` / `[::1]` / `0.0.0.0` 等地址的端口状态。
fn is_probed_local_proxy_target(proxy: &str) -> bool {
    extract_host_only(proxy) == "127.0.0.1"
}

fn extract_port_from_proxy_str(proxy: &str) -> Option<u16> {
    let trimmed = proxy.trim();
    if trimmed.contains("://") {
        if let Ok(u) = reqwest::Url::parse(trimmed) {
            if let Some(p) = u.port_or_known_default() {
                if u.port().is_some() {
                    return Some(p);
                }
            }
        }
    }
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        let (_, after) = rest.split_once(']')?;
        return after.strip_prefix(':')?.parse::<u16>().ok();
    }
    let (_, port_str) = host_port.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

fn normalize_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

fn strip_ini_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' | b';'
                if !in_single
                    && !in_double
                    && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) =>
            {
                return s[..idx].trim_end();
            }
            _ => {}
        }
    }
    s.trim_end()
}

fn read_tool_proxy_setting(rule: &ToolProxyConfigRule) -> Option<(String, String)> {
    let file_tpl = rule.current_file()?;
    let path = expand_path_vars(file_tpl);
    let content = fs::read_to_string(&path).ok()?;

    match rule.format.as_str() {
        "gitconfig" => {
            let mut section = String::new();
            for line in content.lines() {
                let trimmed = strip_ini_comment(line.trim());
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                    continue;
                }
                if trimmed.starts_with('[') && trimmed.ends_with(']') {
                    section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
                    continue;
                }
                if !(section.is_empty()
                    || section == "http"
                    || section == "https"
                    || section.starts_with("http "))
                {
                    continue;
                }
                if let Some((key, val)) = trimmed.split_once('=') {
                    let k = key.trim().to_ascii_lowercase();
                    if matches!(k.as_str(), "proxy" | "https-proxy" | "http-proxy") {
                        let v = val.trim().trim_matches(['"', '\'']).to_string();
                        if !v.is_empty() {
                            return Some((path.display().to_string(), v));
                        }
                    }
                }
            }
            None
        }
        "ini" => {
            for line in content.lines() {
                let trimmed = strip_ini_comment(line.trim());
                if trimmed.is_empty()
                    || trimmed.starts_with('#')
                    || trimmed.starts_with(';')
                    || trimmed.starts_with('[')
                {
                    continue;
                }
                if let Some((key, val)) = trimmed.split_once('=') {
                    let k = key.trim().to_ascii_lowercase();
                    if matches!(k.as_str(), "proxy" | "https-proxy" | "http-proxy") {
                        let v = val.trim().trim_matches(['"', '\'']).to_string();
                        if !v.is_empty() {
                            return Some((path.display().to_string(), v));
                        }
                    }
                }
            }
            None
        }
        "toml" => {
            let clean = content.strip_prefix('\u{feff}').unwrap_or(&content);
            let val: toml::Value = toml::from_str(clean).ok()?;
            for key in ["https-proxy", "http-proxy", "proxy"] {
                if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
                    if !s.trim().is_empty() {
                        return Some((path.display().to_string(), s.trim().to_string()));
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn check_no_proxy_loopback(raw_np: &str, required: &[String]) -> bool {
    let tokens: Vec<String> = raw_np
        .split([',', ';'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.iter().any(|t| t == "*") {
        return true;
    }
    let reqs: Vec<String> = if required.is_empty() {
        vec!["localhost".to_string(), "127.0.0.1".to_string()]
    } else {
        required
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect()
    };
    let check_req = |r: &str| -> bool {
        if r == "::1" {
            // IPv6 回环对仅填了 localhost + 127.0.0.1 的用户保持兼容，仅作为建议项或当填写时识别
            return tokens.iter().any(|t| t == "::1" || t == "[::1]");
        }
        if r == "127.0.0.1" {
            return tokens
                .iter()
                .any(|t| t == "127.0.0.1" || t == "127.0.0.0/8");
        }
        tokens.iter().any(|t| t == r)
    };
    reqs.iter()
        .filter(|r| r.as_str() != "::1")
        .all(|r| check_req(r))
}

fn check_env_conflicts(
    platform: &dyn PlatformAdapter,
    required_no_proxy: &[String],
) -> (Option<String>, bool, Vec<String>) {
    let keys = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ];
    let mut active_values: HashMap<String, String> = HashMap::new();
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            if !v.trim().is_empty() {
                active_values.insert(k.to_string(), v.trim().to_string());
            }
        }
    }

    let mut conflicts = Vec::new();
    for (upper, lower) in [
        ("HTTP_PROXY", "http_proxy"),
        ("HTTPS_PROXY", "https_proxy"),
        ("ALL_PROXY", "all_proxy"),
    ] {
        if let (Some(u), Some(l)) = (active_values.get(upper), active_values.get(lower)) {
            if u != l {
                conflicts.push(redact_text(&format!(
                    "同作用域变量冲突: {upper}={u} vs {lower}={l}"
                )));
            }
        }
    }

    // 跨作用域冲突比对（HKCU vs HKLM）
    let user_vars: HashMap<String, String> = platform
        .read_user_env_vars()
        .into_iter()
        .map(|(k, v)| (k.to_ascii_uppercase(), v))
        .collect();
    let sys_vars: HashMap<String, String> = platform
        .read_system_env_vars()
        .into_iter()
        .map(|(k, v)| (k.to_ascii_uppercase(), v))
        .collect();

    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        if let (Some(u), Some(s)) = (user_vars.get(key), sys_vars.get(key)) {
            if !u.trim().is_empty() && !s.trim().is_empty() && u.trim() != s.trim() {
                conflicts.push(redact_text(&format!(
                    "跨作用域变量覆盖: HKCU {key}={u} vs HKLM {key}={s}"
                )));
            }
        }
    }

    let env_proxy = active_values
        .get("HTTPS_PROXY")
        .or_else(|| active_values.get("https_proxy"))
        .or_else(|| active_values.get("HTTP_PROXY"))
        .or_else(|| active_values.get("http_proxy"))
        .or_else(|| active_values.get("ALL_PROXY"))
        .or_else(|| active_values.get("all_proxy"))
        .cloned();

    let no_proxy = std::env::var("NO_PROXY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("no_proxy")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_default();
    let has_loopback = check_no_proxy_loopback(&no_proxy, required_no_proxy);

    (env_proxy, has_loopback, conflicts)
}

#[derive(Debug, Clone, Default)]
pub struct NetworkScanOverrides {
    pub preferred_ip_provider: Option<String>,
    pub custom_ip_providers: Vec<CustomIpProvider>,
    pub custom_proxy_port: Option<u16>,
    pub probe_timeout_ms: Option<u64>,
}

async fn probe_single_endpoint(
    ep: EndpointRule,
    client: reqwest::Client,
    via_proxy: bool,
    clash_target: Option<(ClashControlEndpoint, String)>,
    per_target_timeout_ms: u64,
) -> EndpointProbeResult {
    let start = Instant::now();
    let req = if ep.method.eq_ignore_ascii_case("GET") {
        client.get(&ep.url)
    } else {
        client.head(&ep.url)
    };
    let has_clash_target = clash_target.is_some();

    let clash_fut = async {
        match clash_target {
            Some((ctrl, node)) => {
                let u = ep.url.clone();
                tokio::task::spawn_blocking(move || {
                    ctrl.measure_delay(&node, &u, per_target_timeout_ms)
                })
                .await
                .ok()
                .flatten()
            }
            None => None,
        }
    };

    let http_fut = async {
        match timeout(Duration::from_millis(per_target_timeout_ms), req.send()).await {
            Err(_) => Err("请求超时".to_string()),
            Ok(Err(e)) => Err(if e.is_timeout() {
                "请求超时".to_string()
            } else if e.is_connect() {
                "连接失败".to_string()
            } else {
                redact_text(&e.to_string())
            }),
            Ok(Ok(resp)) => {
                let mut latency_ms = start.elapsed().as_millis() as u64;
                let code = resp.status().as_u16();
                let mut reachable =
                    ep.reachable_statuses.contains(&code) || resp.status().is_success();
                if ep.id == "gemini_api" && code == 403 {
                    let body = resp.text().await.unwrap_or_default();
                    let body_lower = body.to_ascii_lowercase();
                    if body_lower.contains("api_key_invalid")
                        || body_lower.contains("unregistered callers")
                        || body_lower.contains("api key")
                    {
                        reachable = true;
                    }
                } else if !ep.method.eq_ignore_ascii_case("HEAD") {
                    let _ = resp.bytes().await;
                }
                if reachable && !has_clash_target && latency_ms > 50 && latency_ms < 2500 {
                    let warm_start = Instant::now();
                    if let Ok(Ok(warm_resp)) =
                        timeout(Duration::from_millis(800), client.head(&ep.url).send()).await
                    {
                        let warm_code = warm_resp.status().as_u16();
                        let warm_ok = ep.reachable_statuses.contains(&warm_code)
                            || warm_resp.status().is_success();
                        let _ = warm_resp.bytes().await;
                        let warm_ms = warm_start.elapsed().as_millis() as u64;
                        if warm_ok && warm_ms > 0 && warm_ms < latency_ms {
                            latency_ms = warm_ms;
                        }
                    }
                }
                Ok((reachable, code, latency_ms))
            }
        }
    };

    let (http_res, clash_ms) = tokio::join!(http_fut, clash_fut);

    match http_res {
        Ok((reachable, code, latency_ms)) => {
            let final_ms = clash_ms.unwrap_or(latency_ms);
            let status = if reachable {
                if via_proxy {
                    EndpointStatus::ProxyOk {
                        latency_ms: final_ms,
                    }
                } else {
                    EndpointStatus::DirectOk {
                        latency_ms: final_ms,
                    }
                }
            } else {
                EndpointStatus::BlockedOrForbidden { status_code: code }
            };
            EndpointProbeResult {
                name: ep.name.clone(),
                url: ep.url.clone(),
                status,
            }
        }
        Err(reason) => EndpointProbeResult {
            name: ep.name.clone(),
            url: ep.url.clone(),
            status: EndpointStatus::TimeoutOrFailed { reason },
        },
    }
}

pub async fn scan_network(
    rules: &ProbesRuleSet,
    platform: &dyn PlatformAdapter,
    offline: bool,
) -> (NetworkHealthReport, Vec<ExternalLookupLink>, Vec<Finding>) {
    scan_network_with_tools(
        rules,
        platform,
        &[],
        offline,
        &NetworkScanOverrides::default(),
    )
    .await
}

pub async fn scan_network_with_options(
    rules: &ProbesRuleSet,
    platform: &dyn PlatformAdapter,
    offline: bool,
    overrides: &NetworkScanOverrides,
) -> (NetworkHealthReport, Vec<ExternalLookupLink>, Vec<Finding>) {
    scan_network_with_tools(rules, platform, &[], offline, overrides).await
}

pub async fn prepare_local_proxy_check(
    rules: &ProbesRuleSet,
    platform: &dyn PlatformAdapter,
    overrides: &NetworkScanOverrides,
) -> PreparedProxyContext {
    let sys_proxy = platform.read_system_proxy().unwrap_or_default();
    let mut tun_detected = platform
        .detect_tun_interface_with_keywords(&rules.local_proxy.tun_interface_keywords)
        .unwrap_or(false);

    // 若活跃 Clash/Mihomo 控制器明确声明 tun.enable == false，且无第三方 VPN / 代理虚拟网卡在线，则排除误判
    if tun_detected {
        let non_clash_keywords: Vec<String> = rules
            .local_proxy
            .tun_interface_keywords
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .filter(|k| {
                !matches!(
                    k.as_str(),
                    "clash" | "flclash" | "mihomo" | "meta tunnel" | "wintun" | "utun"
                )
            })
            .chain(
                ["openvpn", "zerotier", "proton"]
                    .into_iter()
                    .map(str::to_string),
            )
            .collect();
        let non_clash_vpn_up = platform.network_interface_names().into_iter().any(|name| {
            let l = name.to_ascii_lowercase();
            non_clash_keywords.iter().any(|kw| l.contains(kw))
        });
        if !non_clash_vpn_up {
            if let Ok(Some((eng, _))) =
                tokio::task::spawn_blocking(load_active_clash_engine_with_control).await
            {
                if eng.tun_enabled == Some(false) {
                    tun_detected = false;
                }
            }
        }
    }

    let mut candidate_ports = rules.local_proxy.common_ports.clone();
    if let Some(custom_port) = overrides.custom_proxy_port {
        if custom_port > 0 && !candidate_ports.contains(&custom_port) {
            candidate_ports.insert(0, custom_port);
        }
    }
    if let Some(ref srv) = sys_proxy.server {
        if is_loopback_proxy_target(srv) {
            if let Some(port) = extract_port_from_proxy_str(srv) {
                if !candidate_ports.contains(&port) {
                    candidate_ports.insert(0, port);
                }
            }
        }
    }

    let (env_proxy, env_no_proxy_loopback, env_conflicts) =
        check_env_conflicts(platform, &rules.local_proxy.required_no_proxy);
    if let Some(ref ep) = env_proxy {
        if is_loopback_proxy_target(ep) {
            if let Some(port) = extract_port_from_proxy_str(ep) {
                if !candidate_ports.contains(&port) {
                    candidate_ports.insert(0, port);
                }
            }
        }
    }

    let active_local_ports =
        probe_local_ports(&candidate_ports, rules.local_proxy.local_port_timeout_ms).await;

    let sys_bypass_has_loopback = sys_proxy
        .bypass_list
        .iter()
        .any(|b| b.eq_ignore_ascii_case("localhost") || b.contains("127.0.0.1") || b == "<local>");
    let no_proxy_has_loopback = if env_proxy.is_some() {
        env_no_proxy_loopback
    } else if sys_proxy.enabled {
        env_no_proxy_loopback || sys_bypass_has_loopback
    } else {
        true
    };

    let active_proxy_url = env_proxy
        .as_deref()
        .map(normalize_proxy_url)
        .or_else(|| {
            if sys_proxy.enabled {
                sys_proxy.server.as_deref().map(normalize_proxy_url)
            } else {
                None
            }
        })
        .or_else(|| {
            active_local_ports
                .first()
                .map(|p| format!("http://127.0.0.1:{p}"))
        });

    let env_aligned = if tun_detected {
        true
    } else if sys_proxy.enabled {
        match (&sys_proxy.server, &env_proxy) {
            (Some(s), Some(e)) => extract_port_from_proxy_str(s) == extract_port_from_proxy_str(e),
            (Some(_), None) => false,
            _ => true,
        }
    } else {
        true
    };

    let tool_cfgs = rules.tool_proxy_config.clone();
    let active_ports_for_cfg = active_local_ports.clone();
    let tool_proxy_conflicts = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for tool_cfg in &tool_cfgs {
            if let Some((path_str, configured_val)) = read_tool_proxy_setting(tool_cfg) {
                if !is_loopback_proxy_target(&configured_val) {
                    continue;
                }
                if let Some(port) = extract_port_from_proxy_str(&configured_val) {
                    if !active_ports_for_cfg.contains(&port) {
                        out.push(redact_text(&format!(
                            "{} ({path_str}) 配置了非存活本地端口代理: {configured_val}",
                            tool_cfg.display_name
                        )));
                    }
                }
            }
        }
        out
    })
    .await
    .unwrap_or_default();

    let sanitized_sys_proxy_server = sys_proxy.server.as_deref().map(redact_text);
    let sanitized_env_proxy = env_proxy.as_deref().map(redact_text);

    PreparedProxyContext {
        local_check: LocalProxyCheck {
            system_proxy_enabled: sys_proxy.enabled,
            system_proxy_server: sanitized_sys_proxy_server,
            active_local_ports,
            tun_detected,
            env_aligned,
            no_proxy_has_loopback,
            tool_proxy_conflicts,
        },
        active_proxy_url,
        env_proxy: sanitized_env_proxy,
        env_conflicts,
    }
}

pub async fn scan_network_base(
    rules: &ProbesRuleSet,
    platform: &dyn PlatformAdapter,
    offline: bool,
    overrides: &NetworkScanOverrides,
) -> (
    PreparedProxyContext,
    Option<crate::model::ExitIpInfo>,
    Option<crate::model::ExitIpInfo>,
    Vec<EndpointProbeResult>,
    LeakReport,
) {
    let prepared = prepare_local_proxy_check(rules, platform, overrides).await;
    let (d, p, eps, leak) =
        scan_network_base_with_prepared(rules, platform, &prepared, offline, overrides).await;
    (prepared, d, p, eps, leak)
}

pub async fn scan_network_base_with_prepared(
    rules: &ProbesRuleSet,
    platform: &dyn PlatformAdapter,
    prepared: &PreparedProxyContext,
    offline: bool,
    overrides: &NetworkScanOverrides,
) -> (
    Option<crate::model::ExitIpInfo>,
    Option<crate::model::ExitIpInfo>,
    Vec<EndpointProbeResult>,
    LeakReport,
) {
    let local_check = &prepared.local_check;
    let mut direct_ip = None;
    let mut proxy_ip = None;
    let mut endpoints = Vec::new();
    let mut leak_report = if offline {
        LeakReport {
            ipv6: Ipv6LeakStatus::Offline,
            dns: DnsLeakStatus::Offline,
            webrtc: crate::model::WebRtcLeakStatus::Offline,
        }
    } else {
        LeakReport::default()
    };

    if !offline && platform.has_active_non_loopback_network() {
        let probe_timeout_ms = overrides
            .probe_timeout_ms
            .unwrap_or(rules.local_proxy.probe_timeout_ms)
            .clamp(800, 5000);
        let budget_ms = rules
            .local_proxy
            .total_network_budget_ms
            .max(probe_timeout_ms.saturating_add(1500));
        let budget = Duration::from_millis(budget_ms);

        let direct_client = get_shared_client(None, probe_timeout_ms);
        let proxy_client = prepared
            .active_proxy_url
            .as_deref()
            .and_then(|url| get_shared_client(Some(url), probe_timeout_ms));

        let clash_loaded: Option<(ClashRuleEngine, Option<ClashControlEndpoint>)> =
            tokio::task::spawn_blocking(load_active_clash_engine_with_control)
                .await
                .ok()
                .flatten();
        let clash_engine = clash_loaded.as_ref().map(|(e, _)| e.clone());
        let clash_ctrl = clash_loaded.and_then(|(_, c)| c);

        let endpoint_via_proxy = proxy_client.is_some() && !local_check.tun_detected;
        let endpoint_client = proxy_client.as_ref().or(direct_client.as_ref());

        let direct_fut = async {
            match direct_client.as_ref() {
                Some(c) => timeout(
                    budget,
                    query_egress_ip_with_rules(
                        c,
                        None,
                        &rules.egress_ip.ai_restricted_countries,
                        &rules.egress_ip.providers,
                        &overrides.custom_ip_providers,
                        overrides.preferred_ip_provider.as_deref(),
                    ),
                )
                .await
                .ok()
                .flatten(),
                None => None,
            }
        };

        let proxy_fut = async {
            match proxy_client.as_ref() {
                Some(c) => timeout(
                    budget,
                    query_egress_ip_with_rules(
                        c,
                        None,
                        &rules.egress_ip.ai_restricted_countries,
                        &rules.egress_ip.providers,
                        &overrides.custom_ip_providers,
                        overrides.preferred_ip_provider.as_deref(),
                    ),
                )
                .await
                .ok()
                .flatten(),
                None => None,
            }
        };

        let endpoints_fut = async {
            if let Some(c) = endpoint_client {
                let mut set = tokio::task::JoinSet::new();
                for ep in &rules.endpoint {
                    let clash_target = match (&clash_ctrl, &clash_engine) {
                        (Some(ctrl), Some(eng)) => {
                            let host = extract_host_only(&ep.url);
                            eng.match_host(&host)
                                .and_then(|m| m.selected_node)
                                .filter(|n| !matches!(n.as_str(), "DIRECT" | "REJECT" | "PASS"))
                                .map(|node| (ctrl.clone(), node))
                        }
                        _ => None,
                    };
                    set.spawn(probe_single_endpoint(
                        ep.clone(),
                        c.clone(),
                        endpoint_via_proxy || local_check.tun_detected,
                        clash_target,
                        probe_timeout_ms,
                    ));
                }
                let mut out = Vec::new();
                while let Some(res) = set.join_next().await {
                    if let Ok(item) = res {
                        out.push(item);
                    }
                }
                out
            } else {
                Vec::new()
            }
        };

        let ((d_ip, p_ip), eps) =
            tokio::join!(async { tokio::join!(direct_fut, proxy_fut) }, endpoints_fut);
        direct_ip = d_ip;
        proxy_ip = p_ip;
        endpoints = eps;

        let proxy_country = proxy_ip
            .as_ref()
            .or(direct_ip.as_ref())
            .map(|i| i.country_code.as_str());
        leak_report = probe_leaks(
            direct_client.as_ref(),
            proxy_client.as_ref(),
            proxy_country,
            &rules.egress_ip.ai_restricted_countries,
            false,
        )
        .await;
    }

    (direct_ip, proxy_ip, endpoints, leak_report)
}

fn verdict_label(v: AgentEgressVerdict) -> &'static str {
    match v {
        AgentEgressVerdict::Allowed => "官方网关可访问",
        AgentEgressVerdict::CustomReachable => "自定义中转连通",
        AgentEgressVerdict::LocalReachable => "本地服务连通",
        AgentEgressVerdict::GeoBlocked403 => "地区受限 (403)",
        AgentEgressVerdict::WafBlocked => "WAF 防火墙拦截",
        AgentEgressVerdict::TimeoutOrFailed => "超时或不可达",
        AgentEgressVerdict::Offline => "离线未探测",
    }
}

fn ip_type_label(t: IpType) -> &'static str {
    match t {
        IpType::Residential => "住宅 IP",
        IpType::Datacenter => "机房 IP",
        IpType::ProxyOrVpn => "代理/VPN IP",
        IpType::Unknown => "未知类型",
    }
}

#[allow(clippy::too_many_arguments)]
pub fn finalize_network_report(
    rules: &ProbesRuleSet,
    prepared: PreparedProxyContext,
    direct_ip: Option<crate::model::ExitIpInfo>,
    proxy_ip: Option<crate::model::ExitIpInfo>,
    endpoints: Vec<EndpointProbeResult>,
    leak_report: LeakReport,
    agent_egress: Vec<AgentEgressResult>,
    offline: bool,
) -> (NetworkHealthReport, Vec<ExternalLookupLink>, Vec<Finding>) {
    let mut findings = Vec::new();
    let local_check = prepared.local_check;

    let target_ip_for_links = if offline {
        ""
    } else {
        proxy_ip
            .as_ref()
            .or(direct_ip.as_ref())
            .map(|i| i.ip.trim())
            .filter(|s| s.parse::<IpAddr>().is_ok())
            .unwrap_or("")
    };
    let egress_lookup_links = if target_ip_for_links.is_empty() {
        Vec::new()
    } else {
        rules
            .egress_ip
            .external_lookup_links
            .iter()
            .map(|l| ExternalLookupLink {
                id: l.id.clone(),
                name: l.name.clone(),
                url: l.url_template.replace("{ip}", target_ip_for_links),
            })
            .collect()
    };

    if local_check.system_proxy_enabled && !local_check.tun_detected {
        if let Some(ref srv) = local_check.system_proxy_server {
            if is_probed_local_proxy_target(srv) {
                if let Some(cfg_port) = extract_port_from_proxy_str(srv) {
                    if !local_check.active_local_ports.contains(&cfg_port) {
                        let alive_text = if local_check.active_local_ports.is_empty() {
                            "无".to_string()
                        } else {
                            local_check
                                .active_local_ports
                                .iter()
                                .map(|p| p.to_string())
                                .collect::<Vec<_>>()
                                .join("、")
                        };
                        findings.push(Finding {
                            id: "finding_net_port_dead".to_string(),
                            rule_code: "NET_PORT_DEAD_OR_MISMATCH".to_string(),
                            severity: Severity::Blocker,
                            confidence: Confidence::Confirmed,
                            title: format!(
                                "系统代理端口 {cfg_port} 未监听（软件未启动或端口已变更）"
                            ),
                            explanation: format!(
                                "系统代理当前指向 {srv}，但本机 {cfg_port} 端口没有任何程序在监听（当前存活端口：{alive_text}）。请核对代理软件端口或重新关闭再开启系统代理。"
                            ),
                            affected_tools: vec![
                                "系统网络代理".to_string(),
                                "CLI 工具".to_string(),
                            ],
                            evidences: vec![Evidence {
                                source: "probe:local_ports".to_string(),
                                summary: format!("系统代理：{srv} ｜ 本地存活端口：{alive_text}"),
                                raw_detail: format!("系统代理={srv}，活跃端口={alive_text}"),
                            }],
                            fix_plan_id: None,
                            ..Default::default()
                        });
                    }
                }
            }
        } else if local_check.active_local_ports.is_empty() {
            findings.push(Finding {
                id: "finding_net_dead_sys_proxy".to_string(),
                rule_code: "NET_DEAD_SYSTEM_PROXY".to_string(),
                severity: Severity::Blocker,
                confidence: Confidence::Confirmed,
                title: "系统代理已开启，但本机无代理端口在监听".to_string(),
                explanation: "当前系统代理已启用，但未配置有效地址且本机常见代理端口均无服务响应。请重新启动代理软件或关闭系统代理开关。".to_string(),
                affected_tools: vec!["系统网络代理".to_string(), "AI 桌面与 CLI 工具".to_string()],
                evidences: vec![Evidence {
                    source: "sysproxy".to_string(),
                    summary: "系统代理地址：未指定地址（本地活跃端口：无）".to_string(),
                    raw_detail: "在探测超时内未发现本机监听的代理端口".to_string(),
                }],
                fix_plan_id: None,
                ..Default::default()
            });
        }
    }

    if !local_check.env_aligned {
        let sys_srv = local_check
            .system_proxy_server
            .as_deref()
            .unwrap_or("未启用");
        let env_srv = prepared.env_proxy.as_deref().unwrap_or("未设置");
        findings.push(Finding {
            id: "finding_net_sys_env_drift".to_string(),
            rule_code: "NET_SYS_ENV_DRIFT".to_string(),
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            title: "系统代理与终端环境变量不一致（非 TUN 模式）".to_string(),
            explanation: "桌面浏览器会自动读取系统代理，但终端中的 Python、uv、Node.js 和部分 CLI 工具通常只读取 HTTP_PROXY / HTTPS_PROXY 环境变量。未开启 TUN 模式时，不一致会导致终端直连超时。".to_string(),
            affected_tools: vec![
                "终端命令行".to_string(),
                "uv".to_string(),
                "pip".to_string(),
                "Claude Code".to_string(),
            ],
            evidences: vec![Evidence {
                source: "env:proxy".to_string(),
                summary: format!("系统代理：{sys_srv} ｜ 终端代理：{env_srv}"),
                raw_detail: format!(
                    "系统代理={sys_srv}，终端环境变量={env_srv}，TUN接管={}",
                    local_check.tun_detected
                ),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if !local_check.no_proxy_has_loopback {
        findings.push(Finding {
            id: "finding_net_missing_no_proxy".to_string(),
            rule_code: "NET_NO_PROXY_MISSING_LOOPBACK".to_string(),
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            title: "NO_PROXY 缺少 localhost / 127.0.0.1 本地回环放行".to_string(),
            explanation: "当前代理环境变量已配置，但 NO_PROXY 未同时包含 localhost 与 127.0.0.1。访问本地部署的 Ollama (11434)、LM Studio (1234) 或本地 MCP Server 时，流量可能误走代理导致 502 或连接被拒。".to_string(),
            affected_tools: vec![
                "Ollama".to_string(),
                "LM Studio".to_string(),
                "本地 MCP 服务".to_string(),
            ],
            evidences: vec![Evidence {
                source: "env:NO_PROXY".to_string(),
                summary: "缺少 localhost 或 127.0.0.1".to_string(),
                raw_detail: "建议在 NO_PROXY 中加入：localhost,127.0.0.1,::1".to_string(),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if !prepared.env_conflicts.is_empty() {
        findings.push(Finding {
            id: "finding_net_env_case_conflict".to_string(),
            rule_code: "NET_ENV_CASE_CONFLICT".to_string(),
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            title: "代理环境变量存在大小写或跨作用域冲突".to_string(),
            explanation: "不同开发工具对 HTTP_PROXY 与 http_proxy 的读取优先级不同（如 curl 偏好小写、部分 Node/Python 库偏好大写），值不一致会导致不同工具走向不同端口。".to_string(),
            affected_tools: vec!["终端命令行".to_string(), "Git".to_string(), "Node.js".to_string()],
            evidences: vec![Evidence {
                source: "env:conflicts".to_string(),
                summary: prepared.env_conflicts.join("；"),
                raw_detail: prepared.env_conflicts.join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if !local_check.tool_proxy_conflicts.is_empty() {
        findings.push(Finding {
            id: "finding_net_tool_override".to_string(),
            rule_code: "NET_TOOL_OVERRIDE_CONFLICT".to_string(),
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            title: format!(
                "{} 个工具独立配置文件记录了未监听的本地代理端口",
                local_check.tool_proxy_conflicts.len()
            ),
            explanation: "Git、npm、pip 或 uv 等独立配置文件中的 proxy 设置会覆盖系统环境变量；若其中写入了已停用的旧本地代理端口，会导致拉取依赖或克隆仓库直接失败。".to_string(),
            affected_tools: vec![
                "Git".to_string(),
                "npm".to_string(),
                "pip".to_string(),
                "uv".to_string(),
            ],
            evidences: vec![Evidence {
                source: "scanner:tool_proxy_config".to_string(),
                summary: local_check.tool_proxy_conflicts.join("；"),
                raw_detail: local_check.tool_proxy_conflicts.join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    let effective_egress = proxy_ip.as_ref().or(direct_ip.as_ref());
    if let Some(ip_info) = effective_egress {
        if ip_info.is_restricted_region {
            let isp_text = ip_info.isp.as_deref().unwrap_or("未知运营商");
            findings.push(Finding {
                id: "finding_net_restricted_region".to_string(),
                rule_code: "NET_EGRESS_RESTRICTED_REGION".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                title: format!(
                    "当前有效出口归属地区为 {}（部分海外 AI 官方网关受限）",
                    ip_info.country_code
                ),
                explanation: "若直接连接 OpenAI、Anthropic 或 Google 官方接口遇到 403 地区限制，请检查代理分流规则是否将该域名分流至支持地区节点；若使用国内模型或 API 中转则可忽略。".to_string(),
                affected_tools: vec![
                    "Claude Code".to_string(),
                    "Codex".to_string(),
                    "OpenCode".to_string(),
                ],
                evidences: vec![Evidence {
                    source: format!("probe:{}", ip_info.provider),
                    summary: format!(
                        "归属地：{} ｜ 类型：{}",
                        ip_info.country_code,
                        ip_type_label(ip_info.ip_type)
                    ),
                    raw_detail: format!(
                        "探测源={}，归属地={}，运营商={isp_text}",
                        ip_info.provider, ip_info.country_code
                    ),
                }],
                fix_plan_id: None,
                ..Default::default()
            });
        }
    }

    if !offline
        && !matches!(leak_report.dns, DnsLeakStatus::Offline)
        && direct_ip.is_none()
        && proxy_ip.is_none()
    {
        findings.push(Finding {
            id: "finding_net_egress_probe_failed".to_string(),
            rule_code: "NET_EGRESS_PROBE_FAILED".to_string(),
            severity: Severity::Info,
            confidence: Confidence::Confirmed,
            title: "公网出口 IP 探测全部超时或失败（归属地区未知）".to_string(),
            explanation: "已尝试内置及自定义的出口 IP 探测接口，但均在超时时间内未返回有效结果。可能是当前网络无法联网、代理通道异常或探测站点被防火墙阻断。".to_string(),
            affected_tools: vec!["公网出口画像".to_string()],
            evidences: vec![Evidence {
                source: "probe:egress_ip".to_string(),
                summary: "直连与代理通道均未获取到公网 IP".to_string(),
                raw_detail: "所有内置及自定义出口 IP 数据源均超时或返回失败".to_string(),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if let Ipv6LeakStatus::Ipv6Leak {
        ref direct_ipv6,
        ref direct_country,
        ref proxy_country,
    } = leak_report.ipv6
    {
        let proxy_label = proxy_country.as_deref().unwrap_or("海外节点");
        findings.push(Finding {
            id: "finding_net_ipv6_leak".to_string(),
            rule_code: "NET_IPV6_LEAK".to_string(),
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            title: format!("检测到 IPv6 直连泄露（直连归属 {direct_country}）"),
            explanation: format!(
                "代理出口当前位于 {proxy_label}，但系统 IPv6 请求未走代理而直接出网（{direct_ipv6}，归属 {direct_country}）。双栈环境下访问海外 AI 服务可能因此暴露真实归属区并触发风控。"
            ),
            affected_tools: vec!["系统 IPv6 协议栈".to_string(), "AI 客户端".to_string()],
            evidences: vec![Evidence {
                source: "probe:ipv6".to_string(),
                summary: format!("IPv6 直连：{direct_ipv6}（{direct_country}）｜ 代理出口：{proxy_label}"),
                raw_detail: format!("直连 IPv6={direct_ipv6} ({direct_country})，代理出口={proxy_label}"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if let DnsLeakStatus::DnsLeak {
        ref dns_exit_ip,
        ref dns_country,
        ref proxy_country,
    } = leak_report.dns
    {
        let proxy_label = proxy_country.as_deref().unwrap_or("海外节点");
        findings.push(Finding {
            id: "finding_net_dns_leak".to_string(),
            rule_code: "NET_DNS_LEAK".to_string(),
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            title: format!("检测到 DNS 解析泄露（递归出口位于 {dns_country}）"),
            explanation: format!(
                "当前未开启 Fake-IP 接管，且系统递归 DNS 解析出口落入 {dns_country}（{dns_exit_ip}），与代理出口（{proxy_label}）不在同一区域。建议在代理客户端开启 TUN 与 Fake-IP DNS 接管。"
            ),
            affected_tools: vec!["系统 DNS".to_string(), "CLI 工具".to_string()],
            evidences: vec![Evidence {
                source: "probe:dns".to_string(),
                summary: format!("DNS 出口：{dns_exit_ip}（{dns_country}）｜ 代理出口：{proxy_label}"),
                raw_detail: format!("递归 DNS 解析出口：{dns_exit_ip} ({dns_country})"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    let blocked_agents: Vec<&AgentEgressResult> = agent_egress
        .iter()
        .filter(|a| {
            (a.route_kind == AgentRouteKind::DirectLeak
                && !matches!(
                    a.verdict,
                    AgentEgressVerdict::Allowed | AgentEgressVerdict::Offline
                ))
                || matches!(
                    a.verdict,
                    AgentEgressVerdict::GeoBlocked403 | AgentEgressVerdict::WafBlocked
                )
        })
        .collect();
    if !blocked_agents.is_empty() {
        let has_geo = blocked_agents
            .iter()
            .any(|a| a.verdict == AgentEgressVerdict::GeoBlocked403);
        findings.push(Finding {
            id: "finding_net_agent_egress".to_string(),
            rule_code: if has_geo {
                "NET_AGENT_GEO_BLOCKED".to_string()
            } else {
                "NET_AGENT_DIRECT_LEAK".to_string()
            },
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            title: format!(
                "{} 个 AI 工具连接官方网关存在受阻或漏网直连风险",
                blocked_agents.len()
            ),
            explanation: "命令行 Agent（如 Node / Go / Rust 编写的 CLI）在未开启虚拟网卡 TUN 模式时，往往不读取系统代理；或当前代理节点 IP 已被目标官方网关返回 403 / WAF 拦截。".to_string(),
            affected_tools: blocked_agents
                .iter()
                .map(|a| a.display_name.clone())
                .collect(),
            evidences: vec![Evidence {
                source: "probe:agent_egress".to_string(),
                summary: blocked_agents
                    .iter()
                    .map(|a| format!("{}（{}）", a.display_name, verdict_label(a.verdict)))
                    .collect::<Vec<_>>()
                    .join("、"),
                raw_detail: blocked_agents
                    .iter()
                    .map(|a| format!("{} -> {}：{}", a.display_name, a.target_host, a.detail))
                    .collect::<Vec<_>>()
                    .join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    for f in &mut findings {
        crate::model::enrich_finding(f);
    }

    (
        NetworkHealthReport {
            direct_ip,
            proxy_ip,
            endpoints,
            local_check,
            leak_report,
            agent_egress,
        },
        egress_lookup_links,
        findings,
    )
}

pub async fn scan_network_with_tools(
    rules: &ProbesRuleSet,
    platform: &dyn PlatformAdapter,
    tools: &[ToolInstance],
    offline: bool,
    overrides: &NetworkScanOverrides,
) -> (NetworkHealthReport, Vec<ExternalLookupLink>, Vec<Finding>) {
    let prepared = prepare_local_proxy_check(rules, platform, overrides).await;
    let tools_owned = tools.to_vec();
    let restricted = rules.egress_ip.ai_restricted_countries.clone();
    let lc_clone = prepared.local_check.clone();

    let agent_fut = async move {
        if offline || current_platform().has_active_non_loopback_network() {
            probe_agents_egress(&tools_owned, &lc_clone, &restricted, offline).await
        } else {
            Vec::new()
        }
    };

    let (base_res, agent_egress) = tokio::join!(
        scan_network_base_with_prepared(rules, platform, &prepared, offline, overrides),
        agent_fut
    );
    let (direct_ip, proxy_ip, endpoints, leak_report) = base_res;

    finalize_network_report(
        rules,
        prepared,
        direct_ip,
        proxy_ip,
        endpoints,
        leak_report,
        agent_egress,
        offline,
    )
}
