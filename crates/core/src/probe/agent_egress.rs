use crate::doctor::redact::redact_text;
use crate::model::{
    AgentEgressResult, AgentEgressVerdict, AgentRouteKind, LocalProxyCheck, ToolInstance,
    ToolRunState,
};
use crate::probe::clash_rules::{
    load_active_clash_engine_with_control, load_static_clash_engine, ClashControlEndpoint,
    ClashRuleEngine,
};
use crate::probe::leak::query_ipapi_is;
use crate::rules::expand_path_vars;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfficialProvider {
    OpenAi,
    Claude,
    Gemini,
    DeepSeek,
}

#[derive(Debug, Clone)]
pub struct AgentContextInput {
    pub tool_id: String,
    pub display_name: String,
    pub is_gui_electron: bool,
    pub default_provider: OfficialProvider,
    pub custom_base_url: Option<String>,
    pub agent_proxy: Option<String>,
    pub env_proxy: Option<String>,
    pub no_proxy_raw: String,
    pub tun_detected: bool,
    pub system_proxy_enabled: bool,
    pub system_proxy_server: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AgentNetworkContext {
    pub tool_id: String,
    pub display_name: String,
    pub provider: OfficialProvider,
    pub route_kind: AgentRouteKind,
    pub effective_proxy: Option<String>,
    pub target_url: String,
    pub target_host: String,
    pub is_custom_or_local: bool,
}

fn official_endpoint(provider: OfficialProvider) -> (&'static str, &'static str) {
    match provider {
        OfficialProvider::OpenAi => ("https://api.openai.com/v1/models", "api.openai.com"),
        OfficialProvider::Claude => ("https://api.anthropic.com/v1/messages", "api.anthropic.com"),
        OfficialProvider::Gemini => (
            "https://generativelanguage.googleapis.com/v1beta/models?key=envpulse_probe_invalid",
            "generativelanguage.googleapis.com",
        ),
        OfficialProvider::DeepSeek => ("https://api.deepseek.com/models", "api.deepseek.com"),
    }
}

pub fn parse_cloudflare_trace(body: &str) -> Option<(String, String)> {
    let mut ip: Option<String> = None;
    let mut loc: Option<String> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("ip=") {
            if !v.trim().is_empty() {
                ip = Some(v.trim().to_string());
            }
        } else if let Some(v) = trimmed.strip_prefix("loc=") {
            if !v.trim().is_empty() {
                loc = Some(v.trim().to_ascii_uppercase());
            }
        }
    }
    Some((ip?, loc?))
}

fn is_cloudflare_trace_host(host: &str) -> bool {
    let h = strip_port(host).to_ascii_lowercase();
    matches!(
        h.as_str(),
        "api.openai.com"
            | "api.anthropic.com"
            | "chatgpt.com"
            | "claude.ai"
            | "api.x.ai"
            | "openrouter.ai"
            | "www.perplexity.ai"
    )
}

async fn probe_cf_trace_for_host(client: &reqwest::Client, host: &str) -> Option<(String, String)> {
    let url = format!("https://{}/cdn-cgi/trace", strip_port(host));
    let resp = tokio::time::timeout(Duration::from_millis(3200), client.get(&url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().await.ok()?;
    parse_cloudflare_trace(&text)
}

fn find_trace_host_for_policy(
    engine: &ClashRuleEngine,
    policy_group: &str,
    selected_node: Option<&str>,
) -> Option<&'static str> {
    for candidate in [
        "api.openai.com",
        "api.anthropic.com",
        "chatgpt.com",
        "claude.ai",
    ] {
        if let Some(m) = engine.match_host(candidate) {
            if m.policy_group == policy_group
                || (selected_node.is_some() && m.selected_node.as_deref() == selected_node)
            {
                return Some(candidate);
            }
        }
    }
    None
}

fn extract_host_from_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        if let Ok(u) = reqwest::Url::parse(trimmed) {
            if let Some(h) = u.host_str() {
                return match u.port() {
                    Some(p) => format!("{h}:{p}").to_ascii_lowercase(),
                    None => h.to_ascii_lowercase(),
                };
            }
        }
    }
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    host_port.trim().to_ascii_lowercase()
}

fn strip_port(host_port: &str) -> &str {
    if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or(host_port)
            .trim_start_matches('[')
    } else if host_port.matches(':').count() > 1 {
        host_port
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = strip_port(host).to_ascii_lowercase();
    h == "127.0.0.1" || h == "localhost" || h == "::1"
}

fn is_official_host(host: &str) -> bool {
    matches!(
        strip_port(host).to_ascii_lowercase().as_str(),
        "api.openai.com"
            | "api.anthropic.com"
            | "generativelanguage.googleapis.com"
            | "api.deepseek.com"
    )
}

fn no_proxy_matches(no_proxy_raw: &str, target_host: &str) -> bool {
    let target = strip_port(target_host).trim().to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    for item in no_proxy_raw.split([',', ';']) {
        let pat_raw = item.trim().to_ascii_lowercase();
        if pat_raw.is_empty() {
            continue;
        }
        if pat_raw == "*" {
            return true;
        }
        let pat_host = strip_port(&pat_raw);
        let bare = pat_host.trim_start_matches("*.").trim_start_matches('.');
        if bare.is_empty() {
            continue;
        }
        if target == bare || target.ends_with(&format!(".{bare}")) {
            return true;
        }
    }
    false
}

fn normalize_proxy(raw: &str) -> String {
    let t = raw.trim();
    if t.contains("://") {
        t.to_string()
    } else {
        format!("http://{t}")
    }
}

/// 纯函数：按真实运行时优先级还原 Agent 路由上下文（可脱离网络与磁盘进行单元测试）
pub fn resolve_agent_route(input: &AgentContextInput) -> AgentNetworkContext {
    let (official_url, official_host) = official_endpoint(input.default_provider);

    let (target_url, target_host, is_custom, is_local) = match input
        .custom_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => {
            let host = extract_host_from_url(custom);
            if is_loopback_host(&host) {
                (custom.to_string(), host, false, true)
            } else if is_official_host(&host) {
                (custom.to_string(), host, false, false)
            } else {
                (custom.to_string(), host, true, false)
            }
        }
        None => (
            official_url.to_string(),
            official_host.to_string(),
            false,
            false,
        ),
    };

    if is_local {
        return AgentNetworkContext {
            tool_id: input.tool_id.clone(),
            display_name: input.display_name.clone(),
            provider: input.default_provider,
            route_kind: AgentRouteKind::LocalModel,
            effective_proxy: None,
            target_url,
            target_host,
            is_custom_or_local: true,
        };
    }

    let agent_proxy_clean = input
        .agent_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let env_proxy_clean = input
        .env_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let sys_proxy_clean = input
        .system_proxy_server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let bypass_env = no_proxy_matches(&input.no_proxy_raw, &target_host);
    let effective_proxy = if let Some(ap) = agent_proxy_clean {
        Some(normalize_proxy(ap))
    } else if let Some(ep) = env_proxy_clean.filter(|_| !bypass_env) {
        Some(normalize_proxy(ep))
    } else if input.tun_detected {
        None
    } else if input.is_gui_electron && input.system_proxy_enabled {
        sys_proxy_clean.map(normalize_proxy)
    } else {
        None
    };

    let route_kind = if is_custom {
        AgentRouteKind::CustomRelay
    } else if agent_proxy_clean.is_some() {
        AgentRouteKind::AgentProxy
    } else if !bypass_env && env_proxy_clean.is_some() {
        AgentRouteKind::EnvProxy
    } else if input.tun_detected {
        AgentRouteKind::TunTakeover
    } else if input.is_gui_electron && input.system_proxy_enabled && effective_proxy.is_some() {
        AgentRouteKind::AgentProxy
    } else if input.system_proxy_enabled && input.default_provider != OfficialProvider::DeepSeek {
        // 仅在系统已开代理且需要海外代理的工具在非 TUN / 无环境变量代理时标记为漏网直连
        AgentRouteKind::DirectLeak
    } else {
        AgentRouteKind::Direct
    };

    AgentNetworkContext {
        tool_id: input.tool_id.clone(),
        display_name: input.display_name.clone(),
        provider: input.default_provider,
        route_kind,
        effective_proxy,
        target_url,
        target_host,
        is_custom_or_local: is_custom,
    }
}

/// 纯函数：官方 API 放行 vs 地区拒访 403 vs WAF 拦截精准判定（杜绝 401/400 误报）
pub fn classify_api_response(
    provider: OfficialProvider,
    is_custom_or_local: bool,
    is_local: bool,
    status_code: u16,
    cf_mitigated_header: Option<&str>,
    body_text: &str,
) -> (AgentEgressVerdict, String) {
    let body_lower = body_text.to_ascii_lowercase();
    let cf_challenge = cf_mitigated_header
        .is_some_and(|h| h.to_ascii_lowercase().contains("challenge"))
        || body_lower.contains("just a moment")
        || body_lower.contains("cf-chl-bypass")
        || body_lower.contains("attention required! | cloudflare");

    if cf_challenge {
        return (
            AgentEgressVerdict::WafBlocked,
            format!("命中 Cloudflare WAF 质询 (HTTP {status_code})"),
        );
    }

    if status_code >= 500 || status_code == 407 {
        return (
            AgentEgressVerdict::TimeoutOrFailed,
            format!("网关或代理返回异常状态 (HTTP {status_code})"),
        );
    }

    if is_local {
        return (
            AgentEgressVerdict::LocalReachable,
            format!("本地模型服务可达 (HTTP {status_code})"),
        );
    }

    if is_custom_or_local {
        return (
            AgentEgressVerdict::CustomReachable,
            format!("自定义中转网关可达 (HTTP {status_code})"),
        );
    }

    if status_code == 451 {
        return (
            AgentEgressVerdict::GeoBlocked403,
            "官方或出口区域合规拦截 (HTTP 451)".to_string(),
        );
    }

    match provider {
        OfficialProvider::OpenAi => {
            if status_code == 401 || (200..300).contains(&status_code) {
                (
                    AgentEgressVerdict::Allowed,
                    format!("网关已放行（无 Key 返回 HTTP {status_code}）"),
                )
            } else if status_code == 403
                && (body_lower.contains("unsupported_country_region_territory")
                    || body_lower.contains("country, region, or territory not supported"))
            {
                (
                    AgentEgressVerdict::GeoBlocked403,
                    "官方明确拒绝当前出口地区 (403 unsupported_country_region_territory)"
                        .to_string(),
                )
            } else if status_code == 403 {
                (
                    AgentEgressVerdict::GeoBlocked403,
                    "官方返回 HTTP 403（疑似出口风控或地区限制）".to_string(),
                )
            } else {
                (
                    AgentEgressVerdict::Allowed,
                    format!("网关可到达 (HTTP {status_code})"),
                )
            }
        }
        OfficialProvider::Claude => {
            let has_explicit_geo_phrase = body_lower.contains("not available in your country")
                || body_lower.contains("unsupported country")
                || (body_lower.contains("country") && body_lower.contains("not supported"))
                || (body_lower.contains("region") && body_lower.contains("not available"))
                || body_lower.contains("territory");
            if (status_code == 401
                || status_code == 400
                || status_code == 405
                || (200..300).contains(&status_code))
                && !has_explicit_geo_phrase
            {
                (
                    AgentEgressVerdict::Allowed,
                    format!("Anthropic 网关已放行 (HTTP {status_code})"),
                )
            } else if status_code == 403 || has_explicit_geo_phrase {
                (
                    AgentEgressVerdict::GeoBlocked403,
                    format!("Anthropic 拒绝当前出口地区 (HTTP {status_code})"),
                )
            } else {
                (
                    AgentEgressVerdict::Allowed,
                    format!("Anthropic 网关可达 (HTTP {status_code})"),
                )
            }
        }
        OfficialProvider::DeepSeek => {
            if status_code == 401 || (200..300).contains(&status_code) {
                (
                    AgentEgressVerdict::Allowed,
                    format!("DeepSeek 官方网关已放行（无 Key 返回 HTTP {status_code}）"),
                )
            } else if status_code == 403 {
                (
                    AgentEgressVerdict::GeoBlocked403,
                    "DeepSeek 返回 HTTP 403（疑似出口风控或限制）".to_string(),
                )
            } else {
                (
                    AgentEgressVerdict::Allowed,
                    format!("DeepSeek 网关可达 (HTTP {status_code})"),
                )
            }
        }
        OfficialProvider::Gemini => {
            if body_lower.contains("user location is not supported") {
                (
                    AgentEgressVerdict::GeoBlocked403,
                    format!("Gemini 拒绝当前出口地区 (HTTP {status_code} User location is not supported)"),
                )
            } else if (status_code == 400 || status_code == 403 || status_code == 401)
                && (body_lower.contains("api_key_invalid")
                    || body_lower.contains("unregistered callers")
                    || body_lower.contains("api key"))
            {
                (
                    AgentEgressVerdict::Allowed,
                    format!("Gemini 网关已放行（缺少 Key 返回 HTTP {status_code}）"),
                )
            } else if status_code == 403 {
                (
                    AgentEgressVerdict::GeoBlocked403,
                    "Gemini 返回 HTTP 403（疑似出口地区限制）".to_string(),
                )
            } else {
                (
                    AgentEgressVerdict::Allowed,
                    format!("Gemini 网关可达 (HTTP {status_code})"),
                )
            }
        }
    }
}

fn env_dir_or_default(env_key: &str, win_default: &str, unix_default: &str) -> std::path::PathBuf {
    if let Ok(val) = std::env::var(env_key) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            let expanded = expand_path_vars(trimmed);
            if expanded.is_absolute() {
                return expanded;
            }
        }
    }
    expand_path_vars(if cfg!(windows) {
        win_default
    } else {
        unix_default
    })
}

fn read_claude_context() -> (Option<String>, Option<String>, bool) {
    let mut base_url = std::env::var("ANTHROPIC_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut bedrock_or_vertex = std::env::var("CLAUDE_CODE_USE_BEDROCK")
        .ok()
        .is_some_and(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"))
        || std::env::var("CLAUDE_CODE_USE_VERTEX")
            .ok()
            .is_some_and(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"));
    if base_url.is_none() {
        base_url = std::env::var("ANTHROPIC_BEDROCK_BASE_URL")
            .ok()
            .or_else(|| std::env::var("ANTHROPIC_VERTEX_BASE_URL").ok())
            .filter(|s| !s.trim().is_empty());
    }
    let mut proxy = None;
    let base_dir = env_dir_or_default("CLAUDE_CONFIG_DIR", r"%USERPROFILE%\.claude", "~/.claude");
    // settings.local.json 优先级高于 settings.json
    for file in ["settings.local.json", "settings.json"] {
        let settings = base_dir.join(file);
        if let Ok(raw) = fs::read_to_string(&settings) {
            if let Ok(Some(json)) = jsonc_parser::parse_to_serde_value(&raw, &Default::default()) {
                if let Some(env_obj) = json.get("env").and_then(|v| v.as_object()) {
                    if !bedrock_or_vertex {
                        bedrock_or_vertex = env_obj
                            .get("CLAUDE_CODE_USE_BEDROCK")
                            .or_else(|| env_obj.get("CLAUDE_CODE_USE_VERTEX"))
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| s.trim() == "1" || s.eq_ignore_ascii_case("true"));
                    }
                    if base_url.is_none() {
                        base_url = env_obj
                            .get("ANTHROPIC_BASE_URL")
                            .or_else(|| env_obj.get("ANTHROPIC_BEDROCK_BASE_URL"))
                            .or_else(|| env_obj.get("ANTHROPIC_VERTEX_BASE_URL"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                    }
                    if proxy.is_none() {
                        proxy = env_obj
                            .get("HTTPS_PROXY")
                            .or_else(|| env_obj.get("https_proxy"))
                            .or_else(|| env_obj.get("ALL_PROXY"))
                            .or_else(|| env_obj.get("all_proxy"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                    }
                }
            }
        }
    }
    (base_url, proxy, bedrock_or_vertex)
}

fn read_codex_base_url() -> Option<String> {
    if let Ok(v) = std::env::var("OPENAI_BASE_URL") {
        if !v.trim().is_empty() {
            return Some(v);
        }
    }
    let cfg =
        env_dir_or_default("CODEX_HOME", r"%USERPROFILE%\.codex", "~/.codex").join("config.toml");
    let raw = fs::read_to_string(cfg).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    if let Some(u) = val
        .get("openai_base_url")
        .or_else(|| val.get("base_url"))
        .and_then(|v| v.as_str())
    {
        if !u.trim().is_empty() {
            return Some(u.to_string());
        }
    }
    if let Some(providers) = val.get("model_providers").and_then(|v| v.as_table()) {
        if let Some(active) = val.get("model_provider").and_then(|v| v.as_str()) {
            if active.eq_ignore_ascii_case("openai") {
                return None;
            }
            if let Some(u) = providers
                .get(active)
                .and_then(|pv| pv.get("base_url"))
                .and_then(|v| v.as_str())
            {
                if !u.trim().is_empty() {
                    return Some(u.to_string());
                }
            }
        }
    }
    None
}

fn read_opencode_base_url() -> Option<String> {
    let base_dir = env_dir_or_default(
        "OPENCODE_CONFIG_DIR",
        r"%USERPROFILE%\.config\opencode",
        "~/.config/opencode",
    );
    let oc = base_dir.join("opencode.json");
    let oc_jsonc = base_dir.join("opencode.jsonc");
    let raw = fs::read_to_string(&oc)
        .or_else(|_| fs::read_to_string(&oc_jsonc))
        .ok()?;
    let json = jsonc_parser::parse_to_serde_value(&raw, &Default::default()).ok()??;
    if let Some(providers) = json
        .get("provider")
        .or_else(|| json.get("providers"))
        .and_then(|v| v.as_object())
    {
        let extract_provider_url = |pv: &serde_json::Value| -> Option<String> {
            pv.get("options")
                .and_then(|s| s.get("baseURL").or_else(|| s.get("baseUrl")))
                .or_else(|| {
                    pv.get("settings")
                        .and_then(|s| s.get("baseURL").or_else(|| s.get("baseUrl")))
                })
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };

        // 优先匹配当前激活 model（如 "anthropic/claude-sonnet" 或 "openai/gpt-5"），防止未启用的局部 provider 误导路由判定
        if let Some(active_model) = json.get("model").and_then(|v| v.as_str()) {
            if let Some((active_provider, _)) = active_model.split_once('/') {
                if let Some(pv) = providers.get(active_provider.trim()) {
                    if let Some(u) = extract_provider_url(pv) {
                        return Some(u);
                    }
                }
                // 明确指定了官方内置 provider 且不在自定义 providers 表中时，走官方路由
                if matches!(
                    active_provider.trim().to_ascii_lowercase().as_str(),
                    "openai" | "anthropic" | "google" | "deepseek"
                ) {
                    return None;
                }
            }
        }

        for (_k, pv) in providers {
            if let Some(u) = extract_provider_url(pv) {
                return Some(u);
            }
        }
    }
    None
}

fn read_dsh_base_url() -> Option<String> {
    let profiles_dir =
        env_dir_or_default("DSH_HOME", r"%USERPROFILE%\.dsh", "~/.dsh").join("profiles");
    let mut candidates = vec![
        profiles_dir.join("web").join("cordis.patch.yml"),
        profiles_dir.join("desktop").join("cordis.patch.yml"),
        profiles_dir.join("headless").join("cordis.patch.yml"),
    ];
    if let Ok(entries) = fs::read_dir(&profiles_dir) {
        for entry in entries.flatten() {
            let p = entry.path().join("cordis.patch.yml");
            if p.is_file() && !candidates.contains(&p) {
                candidates.push(p);
            }
        }
    }
    for patch in candidates {
        let Ok(raw) = fs::read_to_string(&patch) else {
            continue;
        };
        let Ok(serde_yml::Value::Sequence(seq)) = serde_yml::from_str::<serde_yml::Value>(&raw)
        else {
            continue;
        };
        for item in seq {
            let is_disabled = item
                .get("disabled")
                .or_else(|| item.get("disable"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if is_disabled {
                continue;
            }
            if let Some(u) = item
                .get("config")
                .and_then(|c| c.get("baseURL"))
                .and_then(|v| v.as_str())
            {
                if !u.trim().is_empty() {
                    return Some(u.to_string());
                }
            }
            if let Some(providers) = item
                .get("config")
                .and_then(|c| c.get("providers"))
                .and_then(|v| v.as_mapping())
            {
                for (_k, pv) in providers {
                    if let Some(u) = pv.get("baseURL").and_then(|v| v.as_str()) {
                        if !u.trim().is_empty() {
                            return Some(u.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn read_antigravity_base_url() -> Option<String> {
    let cfg = expand_path_vars(if cfg!(windows) {
        r"%USERPROFILE%\.gemini\config\config.json"
    } else {
        "~/.gemini/config/config.json"
    });
    if let Ok(raw) = fs::read_to_string(cfg) {
        if let Ok(Some(json)) = jsonc_parser::parse_to_serde_value(&raw, &Default::default()) {
            if let Some(gw) = json.get("gateway").and_then(|v| v.as_object()) {
                if let Some(u) = gw
                    .get("baseUrl")
                    .or_else(|| gw.get("baseURL"))
                    .or_else(|| gw.get("base_url"))
                    .or_else(|| gw.get("url"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Some(u.to_string());
                }
            }
        }
    }
    None
}

fn read_ide_proxy_setting(win_raw: &str, linux_raw: &str) -> Option<String> {
    let path = expand_path_vars(if cfg!(windows) { win_raw } else { linux_raw });
    let raw = fs::read_to_string(path).ok()?;
    let json = jsonc_parser::parse_to_serde_value(&raw, &Default::default()).ok()??;
    json.get("http.proxy")
        .or_else(|| json.get("proxy"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn read_gemini_base_url() -> Option<String> {
    if let Ok(v) = std::env::var("GOOGLE_GEMINI_BASE_URL") {
        if !v.trim().is_empty() {
            return Some(v);
        }
    }
    let gemini_dir = std::env::var("GEMINI_CLI_HOME")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(|v| expand_path_vars(&v).join(".gemini"))
        .unwrap_or_else(|| {
            expand_path_vars(if cfg!(windows) {
                r"%USERPROFILE%\.gemini"
            } else {
                "~/.gemini"
            })
        });
    let env_file = gemini_dir.join(".env");
    if let Ok(raw) = fs::read_to_string(env_file) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let after_export = trimmed
                .strip_prefix("export")
                .filter(|r| r.chars().next().is_some_and(char::is_whitespace))
                .map(str::trim_start)
                .unwrap_or(trimmed);
            if let Some((k, rest)) = after_export.split_once('=') {
                if k.trim() == "GOOGLE_GEMINI_BASE_URL" {
                    let val_no_comment = match rest.trim().chars().next() {
                        Some('"') | Some('\'') => rest.trim(),
                        _ => rest.split('#').next().unwrap_or(rest).trim(),
                    };
                    let val = val_no_comment.trim_matches(['"', '\'']).trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

fn read_pi_base_url() -> Option<String> {
    let models_json = expand_path_vars(if cfg!(windows) {
        r"%USERPROFILE%\.pi\agent\models.json"
    } else {
        "~/.pi/agent/models.json"
    });
    let raw = fs::read_to_string(models_json).ok()?;
    let json = jsonc_parser::parse_to_serde_value(&raw, &Default::default()).ok()??;
    if let Some(providers) = json.get("providers").and_then(|v| v.as_object()) {
        for (_k, pv) in providers {
            if let Some(u) = pv
                .get("baseUrl")
                .or_else(|| pv.get("baseURL"))
                .and_then(|v| v.as_str())
            {
                if !u.trim().is_empty() {
                    return Some(u.to_string());
                }
            }
        }
    }
    None
}

pub fn collect_agent_contexts(
    tools: &[ToolInstance],
    local_check: &LocalProxyCheck,
) -> Vec<AgentNetworkContext> {
    let env_proxy = std::env::var("HTTPS_PROXY")
        .or_else(|_| std::env::var("https_proxy"))
        .or_else(|_| std::env::var("ALL_PROXY"))
        .or_else(|_| std::env::var("all_proxy"))
        .or_else(|_| std::env::var("HTTP_PROXY"))
        .or_else(|_| std::env::var("http_proxy"))
        .ok()
        .filter(|s| !s.trim().is_empty());
    let no_proxy_raw = std::env::var("NO_PROXY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("no_proxy")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_default();

    let supported_ids: HashSet<&str> = [
        "claude_code",
        "codex",
        "opencode",
        "antigravity",
        "deepseek_harness",
        "gemini_cli",
        "qwen_code",
        "copilot_cli",
        "kiro",
        "codebuddy",
        "pi",
        "cursor",
        "windsurf",
        "goose",
        "crush",
        "droid",
        "grok_cli",
        "kimi_code",
        "amp",
        "omp",
        "zed",
        "ollama",
        "lm_studio",
    ]
    .into_iter()
    .collect();

    let mut out = Vec::new();
    for t in tools {
        if t.run_state == ToolRunState::OrphanResidue || !supported_ids.contains(t.tool_id.as_str())
        {
            continue;
        }
        let (is_gui_electron, default_provider, custom_base_url, agent_proxy) = match t
            .tool_id
            .as_str()
        {
            "claude_code" => {
                let (u, p, is_cloud_backend) = read_claude_context();
                if is_cloud_backend && u.is_none() {
                    continue;
                }
                (false, OfficialProvider::Claude, u, p)
            }
            "codex" => (false, OfficialProvider::OpenAi, read_codex_base_url(), None),
            "opencode" => (
                false,
                OfficialProvider::OpenAi,
                read_opencode_base_url(),
                None,
            ),
            "antigravity" => {
                let has_gui = expand_path_vars(if cfg!(windows) {
                    r"%APPDATA%\Antigravity"
                } else {
                    "~/.config/Antigravity"
                })
                .exists();
                (
                    has_gui,
                    OfficialProvider::Gemini,
                    read_antigravity_base_url(),
                    None,
                )
            }
            "deepseek_harness" => (false, OfficialProvider::DeepSeek, read_dsh_base_url(), None),
            "gemini_cli" => (
                false,
                OfficialProvider::Gemini,
                read_gemini_base_url(),
                None,
            ),
            "pi" | "omp" => (false, OfficialProvider::OpenAi, read_pi_base_url(), None),
            "cursor" => (
                true,
                OfficialProvider::OpenAi,
                None,
                read_ide_proxy_setting(
                    r"%APPDATA%\Cursor\User\settings.json",
                    "~/.config/Cursor/User/settings.json",
                ),
            ),
            "windsurf" => (
                true,
                OfficialProvider::OpenAi,
                None,
                read_ide_proxy_setting(
                    r"%APPDATA%\Windsurf\User\settings.json",
                    "~/.config/Windsurf/User/settings.json",
                ),
            ),
            "zed" => (
                true,
                OfficialProvider::OpenAi,
                None,
                read_ide_proxy_setting(
                    r"%APPDATA%\Zed\settings.json",
                    "~/.config/zed/settings.json",
                ),
            ),
            "kiro" => (true, OfficialProvider::OpenAi, None, None),
            "copilot_cli" | "goose" | "crush" | "droid" | "grok_cli" | "amp" => {
                (false, OfficialProvider::OpenAi, None, None)
            }
            // 国内/云厂商专属 Agent 默认不硬套 OpenAI 官方网关，防止误报不可用
            "codebuddy" | "qwen_code" | "kimi_code" => continue,
            "ollama" => (
                false,
                OfficialProvider::OpenAi,
                Some("http://127.0.0.1:11434/api/tags".to_string()),
                None,
            ),
            "lm_studio" => (
                false,
                OfficialProvider::OpenAi,
                Some("http://127.0.0.1:1234/v1/models".to_string()),
                None,
            ),
            _ => continue,
        };

        let ctx = resolve_agent_route(&AgentContextInput {
            tool_id: t.tool_id.clone(),
            display_name: t.display_name.clone(),
            is_gui_electron,
            default_provider,
            custom_base_url,
            agent_proxy,
            env_proxy: env_proxy.clone(),
            no_proxy_raw: no_proxy_raw.clone(),
            tun_detected: local_check.tun_detected,
            system_proxy_enabled: local_check.system_proxy_enabled,
            system_proxy_server: local_check.system_proxy_server.clone(),
        });
        out.push(ctx);
    }
    out
}

#[derive(Clone)]
struct RouteProbeOutcome {
    exit_ip: Option<String>,
    exit_country: Option<String>,
    verdict: AgentEgressVerdict,
    status_code: Option<u16>,
    latency_ms: Option<u64>,
    detail: String,
}

fn should_apply_clash_rules(route_kind: AgentRouteKind, effective_proxy: Option<&str>) -> bool {
    match route_kind {
        AgentRouteKind::LocalModel | AgentRouteKind::Direct | AgentRouteKind::DirectLeak => false,
        AgentRouteKind::TunTakeover => true,
        AgentRouteKind::AgentProxy | AgentRouteKind::EnvProxy | AgentRouteKind::CustomRelay => {
            effective_proxy
                .map(|p| is_loopback_host(&extract_host_from_url(p)))
                .unwrap_or(false)
        }
    }
}

pub async fn probe_agents_egress(
    tools: &[ToolInstance],
    local_check: &LocalProxyCheck,
    restricted_countries: &[String],
    offline: bool,
) -> Vec<AgentEgressResult> {
    let contexts = collect_agent_contexts(tools, local_check);
    if contexts.is_empty() {
        return Vec::new();
    }

    if offline {
        let clash_engine = tokio::task::spawn_blocking(load_static_clash_engine)
            .await
            .ok()
            .flatten();
        return contexts
            .into_iter()
            .map(|c| {
                let m = if should_apply_clash_rules(c.route_kind, c.effective_proxy.as_deref()) {
                    clash_engine
                        .as_ref()
                        .and_then(|e| e.match_host(&c.target_host))
                } else {
                    None
                };
                AgentEgressResult {
                    tool_id: c.tool_id,
                    display_name: c.display_name,
                    route_kind: c.route_kind,
                    effective_proxy: c.effective_proxy.as_deref().map(redact_text),
                    target_url: c.target_url,
                    target_host: c.target_host,
                    policy_group: m.as_ref().map(|x| x.policy_group.clone()),
                    proxy_node: m.and_then(|x| x.selected_node),
                    exit_ip: None,
                    exit_country: None,
                    verdict: AgentEgressVerdict::Offline,
                    status_code: None,
                    latency_ms: None,
                    detail: "仅本地离线模式，未发送外网请求".to_string(),
                }
            })
            .collect();
    }

    let clash_loaded: Option<(ClashRuleEngine, Option<ClashControlEndpoint>)> =
        tokio::task::spawn_blocking(load_active_clash_engine_with_control)
            .await
            .ok()
            .flatten();
    let clash_engine = clash_loaded.as_ref().map(|(e, _)| e.clone());
    let clash_ctrl = clash_loaded.and_then(|(_, c)| c);

    type RouteKey = (Option<String>, String, OfficialProvider, bool);

    // 按 (effective_proxy, target_url, provider, is_custom_or_local) 去重后再并发探测，避免同域名不同端点碰撞
    let mut unique_routes: HashMap<RouteKey, AgentNetworkContext> = HashMap::new();
    for ctx in &contexts {
        let key = (
            ctx.effective_proxy.clone(),
            ctx.target_url.clone(),
            ctx.provider,
            ctx.is_custom_or_local,
        );
        unique_routes.entry(key).or_insert_with(|| ctx.clone());
    }

    // 同时按 effective_proxy 缓存默认出口 IP 画像，并为各分流策略组收集真实 Cloudflare Trace 出口
    let mut unique_proxies: HashSet<Option<String>> = HashSet::new();
    let mut unique_trace_probes: HashMap<RouteKey, String> = HashMap::new();
    for (route_key, ctx) in &unique_routes {
        if ctx.route_kind == AgentRouteKind::LocalModel {
            continue;
        }
        unique_proxies.insert(ctx.effective_proxy.clone());
        let apply_clash = should_apply_clash_rules(ctx.route_kind, ctx.effective_proxy.as_deref());
        let route_match = if apply_clash {
            clash_engine
                .as_ref()
                .and_then(|e| e.match_host(&ctx.target_host))
        } else {
            None
        };
        let trace_host = if is_cloudflare_trace_host(&ctx.target_host) {
            Some(strip_port(&ctx.target_host).to_string())
        } else if let (Some(ref eng), Some(ref rm)) = (&clash_engine, &route_match) {
            find_trace_host_for_policy(eng, &rm.policy_group, rm.selected_node.as_deref())
                .map(str::to_string)
        } else {
            None
        };
        if let Some(th) = trace_host {
            unique_trace_probes.insert(route_key.clone(), th);
        }
    }

    let timeout_dur = Duration::from_millis(3800);

    // 复用全局共享连接池（与 FlClash unified-delay 一致：tcp_nodelay + 长连接复用）
    let mut clients_by_proxy: HashMap<Option<String>, Option<reqwest::Client>> = HashMap::new();
    let timeout_ms = timeout_dur.as_millis() as u64;
    for proxy_opt in &unique_proxies {
        clients_by_proxy
            .entry(proxy_opt.clone())
            .or_insert_with(|| {
                crate::probe::leak::get_shared_client(proxy_opt.as_deref(), timeout_ms)
            });
    }
    for ctx in unique_routes.values() {
        clients_by_proxy
            .entry(ctx.effective_proxy.clone())
            .or_insert_with(|| {
                crate::probe::leak::get_shared_client(ctx.effective_proxy.as_deref(), timeout_ms)
            });
    }

    // 对共享同一 Trace Host（如 api.openai.com）的探测进一步去重
    let mut distinct_trace_targets: HashSet<(Option<String>, String)> = HashSet::new();
    for (proxy_opt, th) in unique_trace_probes
        .iter()
        .map(|((p, _, _, _), th)| (p.clone(), th.clone()))
    {
        distinct_trace_targets.insert((proxy_opt, th));
    }

    // 收集去重的 Mihomo 原生测速目标 (selected_node, target_url)
    let mut clash_delay_targets: HashSet<(String, String)> = HashSet::new();
    if clash_ctrl.is_some() {
        if let Some(ref eng) = clash_engine {
            for ctx in unique_routes.values() {
                if !should_apply_clash_rules(ctx.route_kind, ctx.effective_proxy.as_deref()) {
                    continue;
                }
                if let Some(rm) = eng.match_host(&ctx.target_host) {
                    if let Some(node) = rm.selected_node {
                        if !matches!(node.as_str(), "DIRECT" | "REJECT" | "PASS") {
                            clash_delay_targets.insert((node, ctx.target_url.clone()));
                        }
                    }
                }
            }
        }
    }
    let has_clash_delay_for: HashSet<String> = clash_delay_targets
        .iter()
        .map(|(_, url)| url.clone())
        .collect();

    let clash_delay_futures = clash_delay_targets.into_iter().map(|(node, url)| {
        let ctrl_opt = clash_ctrl.clone();
        async move {
            let delay = match ctrl_opt {
                Some(ctrl) => tokio::task::spawn_blocking(move || {
                    ctrl.measure_delay(&node, &url, 3800)
                        .map(|d| (node, url, d))
                })
                .await
                .ok()
                .flatten(),
                None => None,
            };
            delay
        }
    });

    let trace_futures = distinct_trace_targets.into_iter().map(|(proxy_opt, th)| {
        let client = clients_by_proxy.get(&proxy_opt).cloned().flatten();
        async move {
            let res = match client {
                Some(ref c) => probe_cf_trace_for_host(c, &th).await,
                None => None,
            };
            ((proxy_opt, th), res)
        }
    });

    let proxy_ip_futures = unique_proxies.into_iter().map(|proxy_opt| {
        let restricted = restricted_countries.to_vec();
        let client = clients_by_proxy.get(&proxy_opt).cloned().flatten();
        async move {
            let info = match client {
                Some(ref c) => query_ipapi_is(c, None, &restricted).await,
                None => None,
            };
            (proxy_opt, info)
        }
    });

    let endpoint_futures = unique_routes.into_iter().map(|(route_key, ctx)| {
        let client = clients_by_proxy.get(&route_key.0).cloned().flatten();
        let expect_clash_delay = has_clash_delay_for.contains(&ctx.target_url);
        async move {
            let is_local = ctx.route_kind == AgentRouteKind::LocalModel;
            let outcome = match client {
                None => RouteProbeOutcome {
                    exit_ip: None,
                    exit_country: None,
                    verdict: AgentEgressVerdict::TimeoutOrFailed,
                    status_code: None,
                    latency_ms: None,
                    detail: "无法构建 HTTP 客户端".to_string(),
                },
                Some(c) => {
                    let start = Instant::now();
                    // 只读无 Key 探测，严禁附带任何本地真实 API Key / Token / Cookie
                    match c.get(&ctx.target_url).send().await {
                        Ok(resp) => {
                            let code = resp.status().as_u16();
                            let cf_mit = resp
                                .headers()
                                .get("cf-mitigated")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            let body = resp.text().await.unwrap_or_default();
                            let mut latency_ms = start.elapsed().as_millis() as u64;
                            // 若未启用 Clash unified-delay 且首次请求含冷启动抖动，限 800ms 做一次轻量校准
                            if !expect_clash_delay && latency_ms > 60 && latency_ms < 2500 {
                                let warm_start = Instant::now();
                                let warm_req = if is_local {
                                    c.get(&ctx.target_url).send()
                                } else {
                                    c.head(&ctx.target_url).send()
                                };
                                if matches!(
                                    tokio::time::timeout(Duration::from_millis(800), warm_req)
                                        .await,
                                    Ok(Ok(_))
                                ) {
                                    let warm_ms = warm_start.elapsed().as_millis() as u64;
                                    if warm_ms < latency_ms {
                                        latency_ms = warm_ms.max(1);
                                    }
                                }
                            }
                            let (verdict, detail) = classify_api_response(
                                ctx.provider,
                                ctx.is_custom_or_local,
                                is_local,
                                code,
                                cf_mit.as_deref(),
                                &body,
                            );
                            RouteProbeOutcome {
                                exit_ip: None,
                                exit_country: None,
                                verdict,
                                status_code: Some(code),
                                latency_ms: Some(latency_ms),
                                detail,
                            }
                        }
                        Err(e) => RouteProbeOutcome {
                            exit_ip: None,
                            exit_country: None,
                            verdict: AgentEgressVerdict::TimeoutOrFailed,
                            status_code: None,
                            latency_ms: None,
                            detail: if e.is_timeout() {
                                "请求超时".to_string()
                            } else {
                                "连接失败".to_string()
                            },
                        },
                    }
                }
            };
            (route_key, outcome)
        }
    });

    let (ip_results, trace_results, ep_results, clash_delay_results) = tokio::join!(
        futures_join_all(proxy_ip_futures),
        futures_join_all(trace_futures),
        futures_join_all(endpoint_futures),
        futures_join_all(clash_delay_futures)
    );

    let clash_delay_map: HashMap<(String, String), u64> = clash_delay_results
        .into_iter()
        .flatten()
        .map(|(n, u, d)| ((n, u), d))
        .collect();
    let ip_map: HashMap<Option<String>, _> = ip_results.into_iter().collect();
    type TraceMap = HashMap<(Option<String>, String), Option<(String, String)>>;
    let trace_map: TraceMap = trace_results.into_iter().collect();
    let ep_map: HashMap<RouteKey, RouteProbeOutcome> = ep_results.into_iter().collect();
    let ipapi_clash_match = clash_engine
        .as_ref()
        .and_then(|e| e.match_host("api.ipapi.is"));

    contexts
        .into_iter()
        .map(|ctx| {
            let key: RouteKey = (
                ctx.effective_proxy.clone(),
                ctx.target_url.clone(),
                ctx.provider,
                ctx.is_custom_or_local,
            );
            let mut outcome = ep_map.get(&key).cloned().unwrap_or(RouteProbeOutcome {
                exit_ip: None,
                exit_country: None,
                verdict: AgentEgressVerdict::TimeoutOrFailed,
                status_code: None,
                latency_ms: None,
                detail: "未执行探测".to_string(),
            });
            let apply_clash =
                should_apply_clash_rules(ctx.route_kind, ctx.effective_proxy.as_deref());
            let route_match = if apply_clash {
                clash_engine
                    .as_ref()
                    .and_then(|e| e.match_host(&ctx.target_host))
            } else {
                None
            };
            // 若命中 Clash 分流节点，优先采用 Mihomo 原生 unified-delay 测速
            if let Some(ref rm) = route_match {
                if let Some(ref node) = rm.selected_node {
                    if let Some(&clash_ms) =
                        clash_delay_map.get(&(node.clone(), ctx.target_url.clone()))
                    {
                        if outcome.verdict != AgentEgressVerdict::TimeoutOrFailed {
                            outcome.latency_ms = Some(clash_ms);
                        }
                    }
                }
            }
            if ctx.route_kind != AgentRouteKind::LocalModel {
                if let Some(th) = unique_trace_probes.get(&key) {
                    if let Some(Some((tip, tloc))) =
                        trace_map.get(&(ctx.effective_proxy.clone(), th.clone()))
                    {
                        outcome.exit_ip = Some(tip.clone());
                        outcome.exit_country = Some(tloc.clone());
                    }
                }
                let is_clash_proxied = route_match
                    .as_ref()
                    .is_some_and(|m| !m.policy_group.eq_ignore_ascii_case("DIRECT"));
                let same_clash_group_as_ipapi = match (&route_match, &ipapi_clash_match) {
                    (Some(rm), Some(im)) => {
                        rm.policy_group == im.policy_group
                            || (rm.selected_node.is_some() && rm.selected_node == im.selected_node)
                    }
                    _ => true,
                };
                if outcome.exit_ip.is_none() && (!is_clash_proxied || same_clash_group_as_ipapi) {
                    if let Some(Some(ip_info)) = ip_map.get(&ctx.effective_proxy) {
                        outcome.exit_ip = Some(ip_info.ip.clone());
                        outcome.exit_country = Some(ip_info.country_code.clone());
                    }
                }
            }
            let policy_group = route_match.as_ref().map(|m| m.policy_group.clone());
            let proxy_node = route_match.as_ref().and_then(|m| m.selected_node.clone());
            if let Some(ref rm) = route_match {
                outcome.detail = format!(
                    "{} · 命中分流 [{} -> {}] ({})",
                    outcome.detail,
                    rm.policy_group,
                    rm.selected_node.as_deref().unwrap_or("-"),
                    rm.rule_desc
                );
            }
            AgentEgressResult {
                tool_id: ctx.tool_id,
                display_name: ctx.display_name,
                route_kind: ctx.route_kind,
                effective_proxy: ctx.effective_proxy.as_deref().map(redact_text),
                target_url: ctx.target_url,
                target_host: ctx.target_host,
                policy_group,
                proxy_node,
                exit_ip: outcome.exit_ip,
                exit_country: outcome.exit_country,
                verdict: outcome.verdict,
                status_code: outcome.status_code,
                latency_ms: outcome.latency_ms,
                detail: redact_text(&outcome.detail),
            }
        })
        .collect()
}

async fn futures_join_all<F, T>(futs: impl IntoIterator<Item = F>) -> Vec<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut set = tokio::task::JoinSet::new();
    for f in futs {
        set.spawn(f);
    }
    let mut results = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(val) = res {
            results.push(val);
        }
    }
    results
}
