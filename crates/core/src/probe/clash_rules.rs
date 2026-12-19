use crate::rules::expand_path_vars;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum ClashRuleKind {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainWildcard(String),
    GeoSite(String),
    RuleSet(String),
    Match,
}

#[derive(Debug, Clone)]
pub struct ClashRuleEntry {
    pub kind: ClashRuleKind,
    pub target: String,
    pub raw: String,
}

#[derive(Debug, Clone)]
pub struct ClashRuleEngine {
    pub client_name: String,
    pub mode: String,
    pub tun_enabled: Option<bool>,
    pub global_selected: Option<String>,
    pub group_selected: HashMap<String, String>,
    pub rules: Vec<ClashRuleEntry>,
}

#[derive(Debug, Clone)]
pub enum ClashControlEndpoint {
    #[cfg(windows)]
    NamedPipe(String),
    Http {
        addr: String,
        secret: Option<String>,
    },
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => {
                out.push('%');
                out.push_str(&format!("{b:02X}"));
            }
        }
    }
    out
}

#[derive(Deserialize)]
struct MihomoDelayResp {
    delay: Option<u64>,
}

impl ClashControlEndpoint {
    /// 直接调用 Mihomo 核心的 /proxies/{node}/delay 接口测速（与 Clash Verge / FlClash unified-delay 口径一致）
    pub fn measure_delay(&self, node_name: &str, test_url: &str, timeout_ms: u64) -> Option<u64> {
        let trimmed = node_name.trim();
        if trimmed.is_empty() || matches!(trimmed, "DIRECT" | "REJECT" | "PASS") {
            return None;
        }
        let path = format!(
            "/proxies/{}/delay?timeout={}&url={}",
            percent_encode_component(trimmed),
            timeout_ms,
            percent_encode_component(test_url)
        );
        let body = match self {
            #[cfg(windows)]
            ClashControlEndpoint::NamedPipe(pipe_path) => {
                query_named_pipe_http_timeout(pipe_path, &path, timeout_ms.saturating_add(500))?
            }
            ClashControlEndpoint::Http { addr, secret } => query_http_path(
                addr,
                secret.as_deref(),
                &path,
                timeout_ms.saturating_add(400),
            )?,
        };
        let parsed: MihomoDelayResp = serde_json::from_str(&body).ok()?;
        parsed.delay.filter(|&d| d > 0)
    }
}

#[derive(Debug, Clone)]
pub struct ClashRouteMatch {
    pub client_name: String,
    pub mode: String,
    pub policy_group: String,
    pub selected_node: Option<String>,
    pub rule_desc: String,
}

#[derive(Deserialize)]
struct MihomoTunCfg {
    enable: Option<bool>,
}

#[derive(Deserialize)]
struct MihomoConfigsResp {
    mode: Option<String>,
    tun: Option<MihomoTunCfg>,
}

#[derive(Deserialize)]
struct MihomoProxiesResp {
    proxies: HashMap<String, MihomoProxyNode>,
}

#[derive(Deserialize)]
struct MihomoProxyNode {
    now: Option<String>,
}

#[derive(Deserialize)]
struct MihomoRulesResp {
    #[serde(default)]
    rules: Vec<MihomoRuleItem>,
}

#[derive(Deserialize)]
struct MihomoRuleItem {
    #[serde(rename = "type")]
    rule_type: String,
    payload: String,
    proxy: String,
}

fn parse_rule_line(raw: &str) -> Option<ClashRuleEntry> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.is_empty() {
        return None;
    }
    let kind_upper = parts[0].to_ascii_uppercase();
    match kind_upper.as_str() {
        "DOMAIN" if parts.len() >= 3 => Some(ClashRuleEntry {
            kind: ClashRuleKind::Domain(parts[1].to_ascii_lowercase()),
            target: parts[2].to_string(),
            raw: raw.to_string(),
        }),
        "DOMAIN-SUFFIX" if parts.len() >= 3 => Some(ClashRuleEntry {
            kind: ClashRuleKind::DomainSuffix(
                parts[1].trim_start_matches('.').to_ascii_lowercase(),
            ),
            target: parts[2].to_string(),
            raw: raw.to_string(),
        }),
        "DOMAIN-KEYWORD" if parts.len() >= 3 => Some(ClashRuleEntry {
            kind: ClashRuleKind::DomainKeyword(parts[1].to_ascii_lowercase()),
            target: parts[2].to_string(),
            raw: raw.to_string(),
        }),
        "DOMAIN-WILDCARD" if parts.len() >= 3 => Some(ClashRuleEntry {
            kind: ClashRuleKind::DomainWildcard(parts[1].to_ascii_lowercase()),
            target: parts[2].to_string(),
            raw: raw.to_string(),
        }),
        "GEOSITE" if parts.len() >= 3 => Some(ClashRuleEntry {
            kind: ClashRuleKind::GeoSite(parts[1].to_ascii_lowercase()),
            target: parts[2].to_string(),
            raw: raw.to_string(),
        }),
        "RULE-SET" if parts.len() >= 3 => Some(ClashRuleEntry {
            kind: ClashRuleKind::RuleSet(parts[1].to_ascii_lowercase()),
            target: parts[2].to_string(),
            raw: raw.to_string(),
        }),
        "MATCH" | "FINAL" if parts.len() >= 2 => Some(ClashRuleEntry {
            kind: ClashRuleKind::Match,
            target: parts[1].to_string(),
            raw: raw.to_string(),
        }),
        _ => None,
    }
}

fn match_wildcard(pattern: &str, host: &str) -> bool {
    let p_parts: Vec<&str> = pattern.split('*').collect();
    if p_parts.len() == 1 {
        return host == pattern;
    }
    let mut rem = host;
    for (idx, part) in p_parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = rem.strip_prefix(part) else {
                return false;
            };
            rem = after;
        } else if idx + 1 == p_parts.len() {
            return rem.ends_with(part);
        } else if let Some(pos) = rem.find(part) {
            rem = &rem[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

fn host_matches_semantic_set(host: &str, set_name: &str) -> bool {
    let s = set_name.to_ascii_lowercase();
    let is_cn_host = host.ends_with(".cn")
        || host == "api.deepseek.com"
        || host == "deepseek.com"
        || host.ends_with(".deepseek.com");
    let is_openai = host == "openai.com"
        || host.ends_with(".openai.com")
        || host == "chatgpt.com"
        || host.ends_with(".chatgpt.com");
    let is_anthropic = host == "anthropic.com"
        || host.ends_with(".anthropic.com")
        || host == "claude.ai"
        || host.ends_with(".claude.ai")
        || host == "claude.com"
        || host.ends_with(".claude.com");
    let is_gemini = host == "generativelanguage.googleapis.com"
        || host.ends_with(".gemini.google.com")
        || host == "gemini.google.com"
        || host == "aistudio.google.com"
        || host.ends_with(".antigravity.google");
    let is_google = is_gemini
        || host == "google.com"
        || host.ends_with(".google.com")
        || host.ends_with(".googleapis.com");
    let is_xai = host == "x.ai"
        || host.ends_with(".x.ai")
        || host == "grok.com"
        || host.ends_with(".grok.com");
    let is_perplexity = host == "perplexity.ai" || host.ends_with(".perplexity.ai");
    let is_github = host == "github.com"
        || host.ends_with(".github.com")
        || host.ends_with(".githubusercontent.com")
        || host == "githubcopilot.com"
        || host.ends_with(".githubcopilot.com");
    let is_copilot = host == "githubcopilot.com"
        || host.ends_with(".githubcopilot.com")
        || host == "copilot-proxy.githubusercontent.com";
    let is_cursor = host == "cursor.sh"
        || host.ends_with(".cursor.sh")
        || host == "cursor.com"
        || host.ends_with(".cursor.com");
    let is_windsurf = host == "windsurf.com"
        || host.ends_with(".windsurf.com")
        || host == "codeium.com"
        || host.ends_with(".codeium.com");
    let is_kiro = host == "kiro.dev" || host.ends_with(".kiro.dev");
    let is_ai = is_openai
        || is_anthropic
        || is_gemini
        || is_xai
        || is_perplexity
        || is_copilot
        || is_cursor
        || is_windsurf
        || is_kiro
        || host == "openrouter.ai";

    // 先处理明确的 `!cn` / `-cn` / `cn` / `china` 分流，避免 `category-ai-cn` 或 `google-cn` 误匹配海外 AI
    if s.contains("!cn") || s == "gfw" || s == "proxy" || s == "proxies" || s == "foreign" {
        return !is_cn_host && (is_ai || is_google || is_github);
    }
    if s == "cn" || s.ends_with("-cn") || s == "direct" || s == "china" {
        return is_cn_host;
    }

    if s.contains("openai") || s.contains("chatgpt") {
        return is_openai;
    }
    if s.contains("anthropic") || s.contains("claude") {
        return is_anthropic;
    }
    if s.contains("gemini") || s.contains("antigravity") {
        return is_gemini;
    }
    if s.contains("copilot") {
        return is_copilot;
    }
    if s.contains("cursor") {
        return is_cursor;
    }
    if s.contains("google") {
        return is_google;
    }
    if s.contains("github") {
        return is_github;
    }
    if s == "ai"
        || s.starts_with("ai-")
        || s.starts_with("ai_")
        || s.ends_with("-ai")
        || s.ends_with("_ai")
        || s.contains("_ai_")
        || s.contains("-ai-")
        || s.contains("aigc")
        || s.contains("category-ai")
    {
        return is_ai;
    }
    false
}

#[cfg(windows)]
fn query_named_pipe_http(pipe_path: &str, path: &str) -> Option<String> {
    query_named_pipe_http_timeout(pipe_path, path, 700)
}

#[cfg(windows)]
fn query_named_pipe_http_timeout(pipe_path: &str, path: &str, timeout_ms: u64) -> Option<String> {
    use std::io::{Read, Write};
    if path.contains(['\r', '\n', '\0']) {
        return None;
    }
    let pipe_owned = pipe_path.to_string();
    let path_owned = path.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = (|| -> Option<String> {
            let mut file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pipe_owned)
                .ok()?;
            let req = format!(
                "GET {path_owned} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            file.write_all(req.as_bytes()).ok()?;
            let _ = file.flush();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            while buf.len() < 4 * 1024 * 1024 {
                match file.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
            let raw = String::from_utf8_lossy(&buf);
            let (head, body) = raw.split_once("\r\n\r\n")?;
            if !head.lines().next().unwrap_or_default().contains("200") {
                return None;
            }
            Some(body.to_string())
        })();
        let _ = tx.send(res);
    });
    rx.recv_timeout(Duration::from_millis(timeout_ms))
        .ok()
        .flatten()
}

#[cfg(windows)]
fn infer_client_name_from_pipe(pipe_path: &str) -> &'static str {
    let lower = pipe_path.to_ascii_lowercase();
    if lower.contains("verge-mihomo") {
        "Clash Verge"
    } else if lower.contains("flclash") {
        "FlClash"
    } else if lower.contains("mihomoparty") {
        "Mihomo Party"
    } else if lower.contains("nyanpasu") {
        "Clash Nyanpasu"
    } else {
        "Mihomo"
    }
}

#[cfg(windows)]
fn find_live_mihomo_pipes(runtime_cfgs: &[PathBufHolder]) -> Vec<String> {
    let mut pipes = Vec::new();
    if let Ok(entries) = fs::read_dir(r"\\.\pipe\") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("verge-mihomo-")
                || lower.starts_with("mihomo-")
                || lower.starts_with("mihomoparty")
                || lower.starts_with("flclash")
                || lower.starts_with("nyanpasu")
            {
                pipes.push(format!(r"\\.\pipe\{name}"));
            }
        }
    }
    for holder in runtime_cfgs {
        if let Some(ref p) = holder.pipe {
            if !pipes.contains(p) {
                pipes.push(p.clone());
            }
        }
    }
    pipes
}

fn parse_mihomo_responses(
    client_name: &str,
    proxies_body: &str,
    configs_body: Option<&str>,
    rules_body: &str,
) -> Option<ClashRuleEngine> {
    let proxies_json: MihomoProxiesResp = serde_json::from_str(proxies_body).ok()?;
    let mut group_selected = HashMap::new();
    for (name, node) in proxies_json.proxies {
        if let Some(now) = node.now {
            group_selected.insert(name, now);
        }
    }

    let parsed_cfg = configs_body.and_then(|b| serde_json::from_str::<MihomoConfigsResp>(b).ok());
    let mode = parsed_cfg
        .as_ref()
        .and_then(|c| c.mode.clone())
        .unwrap_or_else(|| "rule".to_string());
    let tun_enabled = parsed_cfg.and_then(|c| c.tun).and_then(|t| t.enable);

    let rules_json: MihomoRulesResp = serde_json::from_str(rules_body).ok()?;
    let mut rules = Vec::new();
    for item in rules_json.rules {
        let rt = item.rule_type.to_ascii_lowercase();
        let entry = match rt.as_str() {
            "domain" => ClashRuleEntry {
                kind: ClashRuleKind::Domain(item.payload.to_ascii_lowercase()),
                target: item.proxy.clone(),
                raw: format!("DOMAIN,{},{}", item.payload, item.proxy),
            },
            "domainsuffix" | "domain-suffix" => ClashRuleEntry {
                kind: ClashRuleKind::DomainSuffix(
                    item.payload.trim_start_matches('.').to_ascii_lowercase(),
                ),
                target: item.proxy.clone(),
                raw: format!("DOMAIN-SUFFIX,{},{}", item.payload, item.proxy),
            },
            "domainkeyword" | "domain-keyword" => ClashRuleEntry {
                kind: ClashRuleKind::DomainKeyword(item.payload.to_ascii_lowercase()),
                target: item.proxy.clone(),
                raw: format!("DOMAIN-KEYWORD,{},{}", item.payload, item.proxy),
            },
            "domainwildcard" | "domain-wildcard" => ClashRuleEntry {
                kind: ClashRuleKind::DomainWildcard(item.payload.to_ascii_lowercase()),
                target: item.proxy.clone(),
                raw: format!("DOMAIN-WILDCARD,{},{}", item.payload, item.proxy),
            },
            "geosite" => ClashRuleEntry {
                kind: ClashRuleKind::GeoSite(item.payload.to_ascii_lowercase()),
                target: item.proxy.clone(),
                raw: format!("GEOSITE,{},{}", item.payload, item.proxy),
            },
            "ruleset" | "rule-set" => ClashRuleEntry {
                kind: ClashRuleKind::RuleSet(item.payload.to_ascii_lowercase()),
                target: item.proxy.clone(),
                raw: format!("RULE-SET,{},{}", item.payload, item.proxy),
            },
            "match" | "final" => ClashRuleEntry {
                kind: ClashRuleKind::Match,
                target: item.proxy.clone(),
                raw: format!("MATCH,{}", item.proxy),
            },
            _ => continue,
        };
        rules.push(entry);
    }

    let global_selected = group_selected.get("GLOBAL").cloned();
    Some(ClashRuleEngine {
        client_name: client_name.to_string(),
        mode: mode.to_ascii_lowercase(),
        tun_enabled,
        global_selected,
        group_selected,
        rules,
    })
}

#[cfg(windows)]
fn load_from_mihomo_pipe(client_name: &str, pipe_path: &str) -> Option<ClashRuleEngine> {
    let proxies_body = query_named_pipe_http(pipe_path, "/proxies")?;
    let configs_body = query_named_pipe_http(pipe_path, "/configs");
    let rules_body = query_named_pipe_http(pipe_path, "/rules")?;
    parse_mihomo_responses(
        client_name,
        &proxies_body,
        configs_body.as_deref(),
        &rules_body,
    )
}

fn strip_yaml_inline_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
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

fn is_loopback_controller_addr(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0']) {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return false;
        };
        let port_ok = after
            .strip_prefix(':')
            .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
        if !port_ok {
            return false;
        }
        return ip_part
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    let Some((host, port)) = trimmed.rsplit_once(':') else {
        return false;
    };
    if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn normalize_controller_addr(raw: &str) -> Option<String> {
    let cleaned = strip_yaml_inline_comment(raw)
        .trim()
        .trim_matches(['"', '\'']);
    if cleaned.is_empty() || cleaned == "''" || cleaned == "\"\"" {
        return None;
    }
    let normalized = if let Some(port) = cleaned.strip_prefix(':') {
        format!("127.0.0.1:{port}")
    } else if let Some(rest) = cleaned.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{rest}")
    } else if let Some(rest) = cleaned.strip_prefix("[::]:") {
        format!("127.0.0.1:{rest}")
    } else {
        cleaned.to_string()
    };
    if is_loopback_controller_addr(&normalized) {
        Some(normalized)
    } else {
        None
    }
}

fn query_http_path(
    addr: &str,
    secret: Option<&str>,
    path: &str,
    read_timeout_ms: u64,
) -> Option<String> {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};

    if !is_loopback_controller_addr(addr) || path.contains(['\r', '\n', '\0']) {
        return None;
    }
    if secret.is_some_and(|s| s.contains(['\r', '\n', '\0'])) {
        return None;
    }

    // 严格只连接本机回环 IP，不触发外部 DNS 或 LAN/公网请求
    let sock: SocketAddr = if let Some(rest) = addr.strip_prefix("localhost:") {
        let port = rest.parse::<u16>().ok()?;
        SocketAddr::from(([127, 0, 0, 1], port))
    } else {
        addr.parse::<SocketAddr>().ok()?
    };
    if !sock.ip().is_loopback() {
        return None;
    }
    let mut stream = TcpStream::connect_timeout(&sock, Duration::from_millis(250)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(read_timeout_ms)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let auth_hdr = match secret.filter(|s| !s.is_empty()) {
        Some(sec) => format!("Authorization: Bearer {sec}\r\n"),
        None => String::new(),
    };
    let req = format!("GET {path} HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n{auth_hdr}\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let raw = String::from_utf8_lossy(&buf);
    let (head, body) = raw.split_once("\r\n\r\n")?;
    if !head.lines().next().unwrap_or_default().contains("200") {
        return None;
    }
    Some(body.to_string())
}

fn query_http_controller(
    client_name: &str,
    addr: &str,
    secret: Option<&str>,
) -> Option<ClashRuleEngine> {
    let proxies_body = query_http_path(addr, secret, "/proxies", 300)?;
    let configs_body = query_http_path(addr, secret, "/configs", 300);
    let rules_body = query_http_path(addr, secret, "/rules", 400)?;
    parse_mihomo_responses(
        client_name,
        &proxies_body,
        configs_body.as_deref(),
        &rules_body,
    )
}

struct PathBufHolder {
    client_name: String,
    yaml_path: std::path::PathBuf,
    controller: Option<String>,
    secret: Option<String>,
    #[allow(dead_code)]
    pipe: Option<String>,
}

fn inspect_controller_meta(client_name: &str, path: &Path) -> Option<PathBufHolder> {
    if !path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let mut controller = None;
    let mut secret = None;
    let mut pipe = None;
    for line in raw.lines() {
        // 仅读取顶层未缩进的控制器声明，避免误命中 proxies/tun 内部字段
        if line.starts_with([' ', '\t', '-', '#']) || line.trim().is_empty() {
            continue;
        }
        let cleaned = strip_yaml_inline_comment(line);
        if let Some(rest) = cleaned.strip_prefix("external-controller:") {
            controller = normalize_controller_addr(rest);
        } else if let Some(rest) = cleaned.strip_prefix("secret:") {
            let s = rest.trim().trim_matches(['"', '\'']);
            if !s.is_empty() && !s.contains(['\r', '\n', '\0']) {
                secret = Some(s.to_string());
            }
        } else if let Some(rest) = cleaned.strip_prefix("external-controller-pipe:") {
            let p = rest.trim().trim_matches(['"', '\'']);
            if !p.is_empty() {
                pipe = Some(p.to_string());
            }
        }
    }
    Some(PathBufHolder {
        client_name: client_name.to_string(),
        yaml_path: path.to_path_buf(),
        controller,
        secret,
        pipe,
    })
}

fn load_from_clash_yaml(client_name: &str, yaml_path: &Path) -> Option<ClashRuleEngine> {
    let raw = fs::read_to_string(yaml_path).ok()?;
    let doc: serde_yml::Value = serde_yml::from_str(&raw).ok()?;
    let mode = doc
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("rule")
        .to_ascii_lowercase();
    let tun_enabled = doc
        .get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(|v| v.as_bool());

    let mut group_selected = HashMap::new();
    if let Some(groups) = doc.get("proxy-groups").and_then(|v| v.as_sequence()) {
        for g in groups {
            if let (Some(name), Some(now)) = (
                g.get("name").and_then(|v| v.as_str()),
                g.get("now").and_then(|v| v.as_str()),
            ) {
                group_selected.insert(name.to_string(), now.to_string());
            }
        }
    }

    let mut rules = Vec::new();
    if let Some(seq) = doc.get("rules").and_then(|v| v.as_sequence()) {
        for item in seq {
            if let Some(s) = item.as_str() {
                if let Some(parsed) = parse_rule_line(s) {
                    rules.push(parsed);
                }
            }
        }
    }

    if rules.is_empty() && group_selected.is_empty() {
        return None;
    }

    Some(ClashRuleEngine {
        client_name: client_name.to_string(),
        mode,
        tun_enabled,
        global_selected: group_selected.get("GLOBAL").cloned(),
        group_selected,
        rules,
    })
}

fn clash_yaml_candidates() -> &'static [(&'static str, &'static str)] {
    if cfg!(windows) {
        &[
            (
                "Clash Verge",
                r"%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\config.yaml",
            ),
            (
                "Clash Verge",
                r"%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml",
            ),
            ("Mihomo Party", r"%APPDATA%\mihomo-party\work\config.yaml"),
            ("FlClash", r"%APPDATA%\com.follow.clash\config.yaml"),
            (
                "Clash Nyanpasu",
                r"%APPDATA%\clash-nyanpasu\clash-config.yaml",
            ),
            ("Mihomo", r"%USERPROFILE%\.config\mihomo\config.yaml"),
            ("Clash", r"%USERPROFILE%\.config\clash\config.yaml"),
        ]
    } else {
        &[
            (
                "Clash Verge",
                "~/.config/io.github.clash-verge-rev.clash-verge-rev/config.yaml",
            ),
            (
                "Clash Verge",
                "~/.config/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml",
            ),
            ("Mihomo Party", "~/.config/mihomo-party/work/config.yaml"),
            ("FlClash", "~/.config/FlClash/config.yaml"),
            (
                "Clash Nyanpasu",
                "~/.config/clash-nyanpasu/clash-config.yaml",
            ),
            ("Mihomo", "~/.config/mihomo/config.yaml"),
            ("Clash", "~/.config/clash/config.yaml"),
        ]
    }
}

/// 读取 Clash Verge Rev 的 `profiles.yaml` 当前激活配置路径 (`profiles/<current>.yaml`)
fn resolve_clash_verge_active_profile(base_dir: &Path) -> Option<std::path::PathBuf> {
    let profiles_yml = base_dir.join("profiles.yaml");
    let raw = fs::read_to_string(&profiles_yml).ok()?;
    let doc: serde_yml::Value = serde_yml::from_str(&raw).ok()?;
    let current_uid = doc.get("current").and_then(|v| v.as_str())?.trim();
    if current_uid.is_empty()
        || current_uid.contains(['/', '\\', '\0'])
        || current_uid.contains("..")
    {
        return None;
    }
    let profiles_dir = base_dir.join("profiles");
    for ext in ["yaml", "yml"] {
        let p = profiles_dir.join(format!("{current_uid}.{ext}"));
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// 纯离线/静态加载：仅读取各代理客户端的本地 YAML 规则，绝不连接本地或远端控制端口
pub fn load_static_clash_engine() -> Option<ClashRuleEngine> {
    // 优先解析 Clash Verge Rev 激活 Profile（规则实际存放在 profiles/<current>.yaml）
    let verge_dir = expand_path_vars(if cfg!(windows) {
        r"%APPDATA%\io.github.clash-verge-rev.clash-verge-rev"
    } else {
        "~/.config/io.github.clash-verge-rev.clash-verge-rev"
    });
    if let Some(active_profile) = resolve_clash_verge_active_profile(&verge_dir) {
        if let Some(engine) = load_from_clash_yaml("Clash Verge", &active_profile) {
            return Some(engine);
        }
    }

    for (name, raw) in clash_yaml_candidates() {
        let p = expand_path_vars(raw);
        if p.is_file() {
            if let Some(engine) = load_from_clash_yaml(name, &p) {
                return Some(engine);
            }
        }
    }
    None
}

pub fn load_active_clash_engine() -> Option<ClashRuleEngine> {
    load_active_clash_engine_with_control().map(|(eng, _)| eng)
}

pub fn load_active_clash_engine_with_control(
) -> Option<(ClashRuleEngine, Option<ClashControlEndpoint>)> {
    let candidates = clash_yaml_candidates();

    let holders: Vec<PathBufHolder> = candidates
        .iter()
        .filter_map(|(name, raw)| inspect_controller_meta(name, &expand_path_vars(raw)))
        .collect();

    // 1. Windows 命名管道优先（Clash Verge / Mihomo Party / FlClash / Nyanpasu）
    #[cfg(windows)]
    {
        for pipe in find_live_mihomo_pipes(&holders) {
            let client_name = infer_client_name_from_pipe(&pipe);
            if let Some(engine) = load_from_mihomo_pipe(client_name, &pipe) {
                return Some((engine, Some(ClashControlEndpoint::NamedPipe(pipe))));
            }
        }
    }

    // 2. 跨平台 HTTP External Controller（仅当配置文件中显式声明了控制器端口时探测，零盲扫延时）
    for h in &holders {
        if let Some(ref addr) = h.controller {
            if let Some(engine) = query_http_controller(&h.client_name, addr, h.secret.as_deref()) {
                return Some((
                    engine,
                    Some(ClashControlEndpoint::Http {
                        addr: addr.clone(),
                        secret: h.secret.clone(),
                    }),
                ));
            }
        }
    }

    // 3. 离线/静态回退：优先 Clash Verge 激活 Profile，再逐一尝试常规 YAML
    if let Some(engine) = load_static_clash_engine() {
        return Some((engine, None));
    }
    for h in &holders {
        if let Some(engine) = load_from_clash_yaml(&h.client_name, &h.yaml_path) {
            return Some((engine, None));
        }
    }

    None
}

impl ClashRuleEngine {
    fn resolve_leaf_node(&self, group_or_node: &str) -> Option<String> {
        let mut cur = group_or_node.to_string();
        let mut hops = 0usize;
        for _ in 0..8 {
            if matches!(cur.as_str(), "DIRECT" | "REJECT" | "PASS") {
                return Some(cur);
            }
            if let Some(next) = self.group_selected.get(&cur) {
                if next == &cur {
                    return None;
                }
                cur = next.clone();
                hops += 1;
            } else {
                // 未通过 group_selected 解析出真实选中项时（如无 now 字段的静态 YAML），
                // 绝不把策略组名伪造成叶子节点名返回。
                return if hops > 0 { Some(cur) } else { None };
            }
        }
        None
    }

    pub fn match_host(&self, host_with_port: &str) -> Option<ClashRouteMatch> {
        let trimmed = host_with_port.trim();
        let host_clean = if let Some(rest) = trimmed.strip_prefix('[') {
            rest.split(']').next().unwrap_or(trimmed)
        } else if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
            trimmed
        } else {
            trimmed.split(':').next().unwrap_or(trimmed)
        };
        let host = host_clean.trim().to_ascii_lowercase();
        if host.is_empty() || host == "127.0.0.1" || host == "localhost" || host == "::1" {
            return None;
        }

        if self.mode == "direct" {
            return Some(ClashRouteMatch {
                client_name: self.client_name.clone(),
                mode: self.mode.clone(),
                policy_group: "DIRECT".to_string(),
                selected_node: Some("DIRECT".to_string()),
                rule_desc: "mode=direct".to_string(),
            });
        }

        if self.mode == "global" {
            let node = self
                .global_selected
                .as_deref()
                .and_then(|g| self.resolve_leaf_node(g));
            return Some(ClashRouteMatch {
                client_name: self.client_name.clone(),
                mode: self.mode.clone(),
                policy_group: "GLOBAL".to_string(),
                selected_node: node,
                rule_desc: "mode=global".to_string(),
            });
        }

        for rule in &self.rules {
            let matched = match &rule.kind {
                ClashRuleKind::Domain(d) => host == *d,
                ClashRuleKind::DomainSuffix(s) => host == *s || host.ends_with(&format!(".{s}")),
                ClashRuleKind::DomainKeyword(kw) => host.contains(kw),
                ClashRuleKind::DomainWildcard(pat) => match_wildcard(pat, &host),
                ClashRuleKind::GeoSite(gs) => host_matches_semantic_set(&host, gs),
                ClashRuleKind::RuleSet(rs) => host_matches_semantic_set(&host, rs),
                ClashRuleKind::Match => true,
            };
            if matched {
                let leaf = self.resolve_leaf_node(&rule.target);
                return Some(ClashRouteMatch {
                    client_name: self.client_name.clone(),
                    mode: self.mode.clone(),
                    policy_group: rule.target.clone(),
                    selected_node: leaf,
                    rule_desc: rule.raw.clone(),
                });
            }
        }
        None
    }
}
