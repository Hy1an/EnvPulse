use crate::model::{
    CustomIpProvider, DnsLeakStatus, ExitIpInfo, IpType, Ipv6LeakStatus, LeakReport,
    WebRtcCandidate, WebRtcGatherOutcome, WebRtcLeakStatus,
};
use crate::rules::EgressProviderRule;
use hickory_resolver::Resolver;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::time::timeout;

pub const IPAPI_IS_URL: &str = "https://api.ipapi.is/";
const IPV6_PROBE_URLS: &[&str] = &[
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://v6.ident.me",
];

type ClientPool = Mutex<HashMap<(Option<String>, u64), reqwest::Client>>;

/// 全局共享的 reqwest::Client 连接池（借鉴 FlClash / Clash Verge 复用长连接与 TLS 会话缓存）
pub fn get_shared_client(proxy_url: Option<&str>, timeout_ms: u64) -> Option<reqwest::Client> {
    static POOL: OnceLock<ClientPool> = OnceLock::new();
    let pool = POOL.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (proxy_url.map(|s| s.trim().to_string()), timeout_ms);
    if let Ok(guard) = pool.lock() {
        if let Some(c) = guard.get(&key) {
            return Some(c.clone());
        }
    }

    let builder = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms))
        .tcp_nodelay(true)
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(8)
        .user_agent("envpulse/0.1");

    let client = match proxy_url {
        Some(url) => {
            let proxy = reqwest::Proxy::all(url).ok()?;
            builder.proxy(proxy).build().ok()?
        }
        None => builder.no_proxy().build().ok()?,
    };

    if let Ok(mut guard) = pool.lock() {
        guard.insert(key, client.clone());
    }
    Some(client)
}

pub fn parse_ipapi_is_json(
    body: &serde_json::Value,
    restricted_countries: &[String],
) -> Option<ExitIpInfo> {
    let ip = body.get("ip")?.as_str()?.trim().to_string();
    ip.parse::<IpAddr>().ok()?;
    let country_code = body
        .get("location")
        .and_then(|l| l.get("country_code"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_uppercase())
        .or_else(|| {
            body.get("country")
                .and_then(|v| v.as_str())
                .map(country_name_to_code)
        })
        .unwrap_or_else(|| "UNKNOWN".to_string());
    let region = body
        .get("location")
        .and_then(|l| l.get("city"))
        .and_then(|v| v.as_str())
        .or_else(|| body.get("city").and_then(|v| v.as_str()))
        .map(|s| s.to_string());
    let isp = body
        .get("company")
        .and_then(|c| {
            c.as_str()
                .or_else(|| c.get("name").and_then(|v| v.as_str()))
        })
        .map(|s| s.to_string());
    let asn = body.get("asn").and_then(|a| {
        a.as_str()
            .and_then(|s| s.split_whitespace().next())
            .map(|s| s.to_string())
            .or_else(|| {
                a.get("asn")
                    .and_then(|v| v.as_u64())
                    .map(|n| format!("AS{n}"))
            })
    });

    let has_flags = body.get("is_datacenter").is_some()
        || body.get("is_proxy").is_some()
        || body.get("is_vpn").is_some()
        || body.get("is_abuser").is_some();
    let is_dc = body
        .get("is_datacenter")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_proxy = body
        .get("is_proxy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_vpn = body
        .get("is_vpn")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let ip_type = if !has_flags {
        IpType::Unknown
    } else if is_proxy || is_vpn {
        IpType::ProxyOrVpn
    } else if is_dc {
        IpType::Datacenter
    } else {
        IpType::Residential
    };

    let is_restricted_region = restricted_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&country_code));

    Some(ExitIpInfo {
        ip,
        country_code,
        region,
        isp,
        asn,
        ip_type,
        is_restricted_region,
        provider: "ipapi.is".to_string(),
    })
}

fn country_name_to_code(name: &str) -> String {
    match name.trim() {
        "United States" | "United States of America" => "US",
        "China" | "People's Republic of China" => "CN",
        "Hong Kong" => "HK",
        "Macau" | "Macao" => "MO",
        "Taiwan" => "TW",
        "Japan" => "JP",
        "Singapore" => "SG",
        "South Korea" | "Korea, Republic of" => "KR",
        "North Korea" => "KP",
        "United Kingdom" => "GB",
        "Germany" => "DE",
        "France" => "FR",
        "Netherlands" => "NL",
        "Switzerland" => "CH",
        "Sweden" => "SE",
        "Poland" => "PL",
        "Canada" => "CA",
        "Australia" => "AU",
        "India" => "IN",
        "Brazil" => "BR",
        "Vietnam" => "VN",
        "Thailand" => "TH",
        "Malaysia" => "MY",
        "Indonesia" => "ID",
        "Philippines" => "PH",
        "Turkey" | "Türkiye" => "TR",
        "United Arab Emirates" => "AE",
        "Russia" | "Russian Federation" => "RU",
        "Belarus" => "BY",
        "Iran" => "IR",
        "Syria" => "SY",
        "Cuba" => "CU",
        other => other,
    }
    .to_ascii_uppercase()
}

fn parse_ip_api_com_json(
    body: &serde_json::Value,
    restricted_countries: &[String],
) -> Option<ExitIpInfo> {
    if body.get("status").and_then(|v| v.as_str()) != Some("success") {
        return None;
    }
    let ip = body.get("query")?.as_str()?.trim().to_string();
    ip.parse::<IpAddr>().ok()?;
    let country_code = body
        .get("countryCode")
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN")
        .to_ascii_uppercase();
    let region = body
        .get("city")
        .and_then(|v| v.as_str())
        .or_else(|| body.get("regionName").and_then(|v| v.as_str()))
        .map(|s| s.to_string());
    let isp = body
        .get("isp")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let asn = body
        .get("as")
        .and_then(|v| v.as_str())
        .and_then(|s| s.split_whitespace().next())
        .map(|s| s.to_string());
    let hosting = body
        .get("hosting")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let proxy = body.get("proxy").and_then(|v| v.as_bool()).unwrap_or(false);
    let ip_type = if proxy {
        IpType::ProxyOrVpn
    } else if hosting {
        IpType::Datacenter
    } else {
        IpType::Residential
    };
    let is_restricted_region = restricted_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&country_code));

    Some(ExitIpInfo {
        ip,
        country_code,
        region,
        isp,
        asn,
        ip_type,
        is_restricted_region,
        provider: "ip-api.com".to_string(),
    })
}

fn parse_ipinfo_json(
    body: &serde_json::Value,
    restricted_countries: &[String],
) -> Option<ExitIpInfo> {
    let ip = body.get("ip")?.as_str()?.trim().to_string();
    ip.parse::<IpAddr>().ok()?;
    let country_code = body
        .get("country")
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN")
        .to_ascii_uppercase();
    let region = body
        .get("city")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let org = body
        .get("org")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let asn = org
        .as_deref()
        .and_then(|s| s.split_whitespace().next())
        .filter(|s| s.starts_with("AS"))
        .map(|s| s.to_string());
    let is_restricted_region = restricted_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&country_code));

    Some(ExitIpInfo {
        ip,
        country_code,
        region,
        isp: org,
        asn,
        ip_type: IpType::Unknown,
        is_restricted_region,
        provider: "ipinfo.io".to_string(),
    })
}

fn parse_ipwho_is_json(
    body: &serde_json::Value,
    restricted_countries: &[String],
) -> Option<ExitIpInfo> {
    if body.get("success").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let ip = body.get("ip")?.as_str()?.trim().to_string();
    ip.parse::<IpAddr>().ok()?;
    let country_code = body
        .get("country_code")
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN")
        .to_ascii_uppercase();
    let region = body
        .get("city")
        .and_then(|v| v.as_str())
        .or_else(|| body.get("region").and_then(|v| v.as_str()))
        .map(str::to_string);
    let conn = body.get("connection");
    let isp = conn
        .and_then(|c| c.get("isp").or_else(|| c.get("org")))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let asn = conn
        .and_then(|c| c.get("asn").and_then(|v| v.as_u64()))
        .map(|n| format!("AS{n}"));
    let sec = body.get("security");
    let has_sec = sec.is_some();
    let is_proxy = sec
        .map(|s| {
            s.get("proxy").and_then(|v| v.as_bool()).unwrap_or(false)
                || s.get("vpn").and_then(|v| v.as_bool()).unwrap_or(false)
                || s.get("tor").and_then(|v| v.as_bool()).unwrap_or(false)
        })
        .unwrap_or(false);
    let is_hosting = sec
        .and_then(|s| s.get("hosting"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ip_type = if !has_sec {
        IpType::Unknown
    } else if is_proxy {
        IpType::ProxyOrVpn
    } else if is_hosting {
        IpType::Datacenter
    } else {
        IpType::Residential
    };
    let is_restricted_region = restricted_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&country_code));

    Some(ExitIpInfo {
        ip,
        country_code,
        region,
        isp,
        asn,
        ip_type,
        is_restricted_region,
        provider: "ipwho.is".to_string(),
    })
}

pub fn parse_generic_ip_json(
    provider_name: &str,
    body: &serde_json::Value,
    restricted_countries: &[String],
) -> Option<ExitIpInfo> {
    if body.get("status").and_then(|v| v.as_str()) == Some("fail")
        || body.get("success").and_then(|v| v.as_bool()) == Some(false)
    {
        return None;
    }
    let ip = body
        .get("ip")
        .or_else(|| body.get("query"))
        .or_else(|| body.get("ip_address"))
        .or_else(|| body.get("ipAddress"))
        .and_then(|v| v.as_str())?
        .trim()
        .to_string();
    ip.parse::<IpAddr>().ok()?;
    let country_code = body
        .get("country_code")
        .or_else(|| body.get("countryCode"))
        .or_else(|| body.get("country_iso"))
        .or_else(|| body.get("location").and_then(|l| l.get("country_code")))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_uppercase())
        .or_else(|| {
            body.get("country")
                .and_then(|v| v.as_str())
                .map(country_name_to_code)
        })
        .unwrap_or_else(|| "UNKNOWN".to_string());
    let region = body
        .get("city")
        .or_else(|| body.get("regionName"))
        .or_else(|| body.get("region"))
        .or_else(|| body.get("location").and_then(|l| l.get("city")))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let isp = body
        .get("isp")
        .or_else(|| body.get("asn_org"))
        .or_else(|| body.get("org"))
        .or_else(|| body.get("organization"))
        .or_else(|| body.get("connection").and_then(|c| c.get("isp")))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let asn = body.get("asn").or_else(|| body.get("as")).and_then(|v| {
        v.as_str()
            .and_then(|s| s.split_whitespace().next())
            .map(str::to_string)
            .or_else(|| v.as_u64().map(|n| format!("AS{n}")))
    });
    let is_proxy = body
        .get("is_proxy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || body.get("proxy").and_then(|v| v.as_bool()).unwrap_or(false)
        || body
            .get("is_vpn")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    let is_dc = body
        .get("is_datacenter")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || body
            .get("hosting")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    let has_flags = body.get("is_datacenter").is_some()
        || body.get("hosting").is_some()
        || body.get("is_proxy").is_some()
        || body.get("proxy").is_some()
        || body.get("is_vpn").is_some();
    let ip_type = if !has_flags {
        IpType::Unknown
    } else if is_proxy {
        IpType::ProxyOrVpn
    } else if is_dc {
        IpType::Datacenter
    } else {
        IpType::Residential
    };
    let is_restricted_region = restricted_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&country_code));

    Some(ExitIpInfo {
        ip,
        country_code,
        region,
        isp,
        asn,
        ip_type,
        is_restricted_region,
        provider: provider_name.to_string(),
    })
}

pub fn parse_cf_trace_text(
    provider_name: &str,
    body: &str,
    restricted_countries: &[String],
) -> Option<ExitIpInfo> {
    let mut ip: Option<String> = None;
    let mut country: Option<String> = None;
    let mut colo: Option<String> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ip=") {
            let v = val.trim();
            if !v.is_empty() && v.parse::<IpAddr>().is_ok() {
                ip = Some(v.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("loc=") {
            let v = val.trim();
            if !v.is_empty() {
                country = Some(v.to_ascii_uppercase());
            }
        } else if let Some(val) = trimmed.strip_prefix("colo=") {
            let v = val.trim();
            if !v.is_empty() {
                colo = Some(v.to_string());
            }
        }
    }
    let ip = ip?;
    let country_code = country.unwrap_or_else(|| "UNKNOWN".to_string());
    let is_restricted_region = restricted_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&country_code));
    Some(ExitIpInfo {
        ip,
        country_code,
        region: colo,
        isp: Some("Cloudflare Trace".to_string()),
        asn: None,
        ip_type: IpType::Unknown,
        is_restricted_region,
        provider: provider_name.to_string(),
    })
}

async fn fetch_json_ip_candidate(
    client: &reqwest::Client,
    url: &str,
    parser: &str,
    provider_name: &str,
    restricted_countries: &[String],
) -> Option<ExitIpInfo> {
    let resp = timeout(Duration::from_millis(1600), client.get(url).send())
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    if parser == "cf_trace" {
        let text = resp.text().await.ok()?;
        return parse_cf_trace_text(provider_name, &text, restricted_countries);
    }
    let json = resp.json::<serde_json::Value>().await.ok()?;
    match parser {
        "ipapi_is" => parse_ipapi_is_json(&json, restricted_countries),
        "ip_api_com" => parse_ip_api_com_json(&json, restricted_countries),
        "ipinfo_io" => parse_ipinfo_json(&json, restricted_countries),
        "ipwho_is" => parse_ipwho_is_json(&json, restricted_countries),
        _ => parse_generic_ip_json(provider_name, &json, restricted_countries),
    }
}

pub async fn test_ip_provider_url(
    url: &str,
    restricted_countries: &[String],
) -> anyhow::Result<ExitIpInfo> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        anyhow::bail!("数据源 URL 必须以 http:// 或 https:// 开头");
    }
    let probe_url = trimmed.replace("{ip}", "8.8.8.8");
    let client =
        get_shared_client(None, 3000).ok_or_else(|| anyhow::anyhow!("无法初始化 HTTP 客户端"))?;
    let resp = timeout(Duration::from_millis(3000), client.get(&probe_url).send())
        .await
        .map_err(|_| anyhow::anyhow!("请求超时（> 3s）"))?
        .map_err(|e| anyhow::anyhow!("请求失败: {e}"))?;
    let code = resp.status();
    if !code.is_success() {
        anyhow::bail!("服务端返回 HTTP {code}");
    }
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("响应不是有效的 JSON: {e}"))?;
    parse_generic_ip_json("自定义测试", &json, restricted_countries)
        .ok_or_else(|| anyhow::anyhow!("JSON 中未找到 ip / query 字段"))
}

fn resolve_provider_target_url(
    id: &str,
    base_url: &str,
    target_ip: Option<&str>,
) -> Option<String> {
    let trimmed = base_url.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return None;
    }
    let Some(ip) = target_ip else {
        return if trimmed.contains("{ip}") {
            None
        } else {
            Some(trimmed.to_string())
        };
    };
    if trimmed.contains("{ip}") {
        return Some(trimmed.replace("{ip}", ip));
    }
    match id {
        "ipapi_is" => Some(format!("{IPAPI_IS_URL}?q={ip}")),
        "ip_api_com" => Some(format!(
            "http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,isp,org,as,hosting,proxy,query"
        )),
        "ipwho_is" => Some(format!("https://ipwho.is/{ip}")),
        "ip_sb" => Some(format!("https://api.ip.sb/geoip/{ip}")),
        "ipinfo_io" => Some(format!("https://ipinfo.io/{ip}/json")),
        "ipapi_co" => Some(format!("https://ipapi.co/{ip}/json/")),
        _ => None,
    }
}

pub async fn query_egress_ip_with_rules(
    client: &reqwest::Client,
    target_ip: Option<&str>,
    restricted_countries: &[String],
    rule_providers: &[EgressProviderRule],
    custom_providers: &[CustomIpProvider],
    preferred_provider: Option<&str>,
) -> Option<ExitIpInfo> {
    let clean_target = target_ip.map(str::trim).filter(|s| !s.is_empty());

    let mut candidates: Vec<(String, String, String, String)> = Vec::new();
    // 1. 用户自定义启用数据源（若仅支持自查则不带 {ip}，若含 {ip} 则支持按目标 IP 查询）
    for cp in custom_providers.iter().filter(|p| p.enabled) {
        if let Some(resolved_url) = resolve_provider_target_url(&cp.id, &cp.url, clean_target) {
            candidates.push((
                cp.id.clone(),
                cp.name.clone(),
                resolved_url,
                "generic".to_string(),
            ));
        }
    }

    // 2. 从 rules/probes.toml 加载的内置数据源列表（若为空则兜底内置 7 源）
    if !rule_providers.is_empty() {
        let mut sorted: Vec<&EgressProviderRule> = rule_providers.iter().collect();
        sorted.sort_by_key(|p| p.priority);
        for rp in sorted {
            if let Some(resolved_url) = resolve_provider_target_url(&rp.id, &rp.url, clean_target) {
                candidates.push((
                    rp.id.clone(),
                    rp.name.clone(),
                    resolved_url,
                    rp.parser.clone(),
                ));
            }
        }
    } else {
        let builtins: Vec<(&str, &str, String, &str)> = vec![
            (
                "ipapi_is",
                "ipapi.is",
                match clean_target {
                    Some(ip) => format!("{IPAPI_IS_URL}?q={ip}"),
                    None => IPAPI_IS_URL.to_string(),
                },
                "ipapi_is",
            ),
            (
                "ip_api_com",
                "ip-api.com",
                match clean_target {
                    Some(ip) => format!(
                        "http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,isp,org,as,hosting,proxy,query"
                    ),
                    None => "http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,isp,org,as,hosting,proxy,query".to_string(),
                },
                "ip_api_com",
            ),
            (
                "ipwho_is",
                "ipwho.is",
                match clean_target {
                    Some(ip) => format!("https://ipwho.is/{ip}"),
                    None => "https://ipwho.is/".to_string(),
                },
                "ipwho_is",
            ),
            (
                "ip_sb",
                "api.ip.sb",
                match clean_target {
                    Some(ip) => format!("https://api.ip.sb/geoip/{ip}"),
                    None => "https://api.ip.sb/geoip".to_string(),
                },
                "generic",
            ),
            (
                "ipinfo_io",
                "ipinfo.io",
                match clean_target {
                    Some(ip) => format!("https://ipinfo.io/{ip}/json"),
                    None => "https://ipinfo.io/json".to_string(),
                },
                "ipinfo_io",
            ),
            (
                "ipapi_co",
                "ipapi.co",
                match clean_target {
                    Some(ip) => format!("https://ipapi.co/{ip}/json/"),
                    None => "https://ipapi.co/json/".to_string(),
                },
                "generic",
            ),
        ];

        for (id, name, url, parser) in builtins {
            candidates.push((id.to_string(), name.to_string(), url, parser.to_string()));
        }
        if clean_target.is_none() {
            candidates.push((
                "ifconfig_co".to_string(),
                "ifconfig.co".to_string(),
                "https://ifconfig.co/json".to_string(),
                "generic".to_string(),
            ));
        }
    }

    let has_pinned = preferred_provider
        .filter(|p| !p.trim().is_empty() && *p != "auto")
        .is_some();
    if let Some(pref) = preferred_provider.filter(|p| !p.trim().is_empty() && *p != "auto") {
        if let Some(pos) = candidates.iter().position(|(id, name, _, _)| {
            id.eq_ignore_ascii_case(pref) || name.eq_ignore_ascii_case(pref)
        }) {
            let chosen = candidates.remove(pos);
            candidates.insert(0, chosen);
        }
    }

    // 若用户显式锁定了首选源，先单独尝试首选源，保证结果一致性
    let start_idx = if has_pinned && !candidates.is_empty() {
        let (_id, name, url, parser) = &candidates[0];
        if let Some(info) =
            fetch_json_ip_candidate(client, url, parser, name, restricted_countries).await
        {
            return Some(info);
        }
        1
    } else {
        0
    };

    // 按优先级分批并发竞速（每批最多 3 个），防止单个源 TLS 握手慢或被节点限流拖垮整个 2.5s 预算
    let mut idx = start_idx;
    while idx < candidates.len() {
        let end = (idx + 3).min(candidates.len());
        let mut set = tokio::task::JoinSet::new();
        for (order, (_id, name, url, parser)) in candidates[idx..end].iter().enumerate() {
            let c = client.clone();
            let name = name.clone();
            let url = url.clone();
            let parser = parser.clone();
            let rc = restricted_countries.to_vec();
            set.spawn(async move {
                (
                    order,
                    fetch_json_ip_candidate(&c, &url, &parser, &name, &rc).await,
                )
            });
        }
        let mut first_unknown_geo: Option<ExitIpInfo> = None;
        while let Some(res) = set.join_next().await {
            if let Ok((_order, Some(info))) = res {
                if info.country_code != "UNKNOWN" {
                    set.abort_all();
                    return Some(info);
                }
                if first_unknown_geo.is_none() {
                    first_unknown_geo = Some(info);
                }
            }
        }
        if let Some(info) = first_unknown_geo {
            return Some(info);
        }
        idx = end;
    }

    None
}

pub async fn query_egress_ip_with_custom(
    client: &reqwest::Client,
    target_ip: Option<&str>,
    restricted_countries: &[String],
    custom_providers: &[CustomIpProvider],
    preferred_provider: Option<&str>,
) -> Option<ExitIpInfo> {
    query_egress_ip_with_rules(
        client,
        target_ip,
        restricted_countries,
        &[],
        custom_providers,
        preferred_provider,
    )
    .await
}

pub async fn query_ipapi_is(
    client: &reqwest::Client,
    target_ip: Option<&str>,
    restricted_countries: &[String],
) -> Option<ExitIpInfo> {
    query_egress_ip_with_custom(client, target_ip, restricted_countries, &[], None).await
}

pub fn is_fake_ip_v4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            // 198.18.0.0/15: Clash / Mihomo / sing-box 标准 Fake-IP 段
            oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

pub fn is_private_or_local_ip(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.ends_with(".local") || trimmed.is_empty() {
        return true;
    }
    let Ok(ip) = trimmed.parse::<IpAddr>() else {
        return true;
    };
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] >= 64 && oct[1] <= 127);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || oct[0] == 0
                || is_cgnat
                || is_fake_ip_v4(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_private_or_local_ip(&mapped_v4.to_string());
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_restricted(country: &str, restricted_countries: &[String]) -> bool {
    restricted_countries
        .iter()
        .any(|c| c.eq_ignore_ascii_case(country))
}

/// 纯函数：IPv6 泄露判定
pub fn is_unknown_country(code: &str) -> bool {
    let norm = code.trim().to_ascii_uppercase();
    norm.is_empty() || matches!(norm.as_str(), "UNKNOWN" | "ZZ" | "XX" | "N/A")
}

pub fn classify_ipv6_leak(
    direct_ipv6: Option<&str>,
    direct_country: Option<&str>,
    proxy_ipv6: Option<&str>,
    proxy_country: Option<&str>,
    restricted_countries: &[String],
) -> Ipv6LeakStatus {
    let Some(dv6) = direct_ipv6.filter(|s| !s.trim().is_empty()) else {
        return Ipv6LeakStatus::Ipv6Disabled;
    };
    let dc = direct_country.unwrap_or("UNKNOWN").to_ascii_uppercase();
    if proxy_ipv6.is_some_and(|pv6| pv6.trim().eq_ignore_ascii_case(dv6.trim())) {
        return Ipv6LeakStatus::Safe {
            direct_ipv6: Some(dv6.to_string()),
            proxy_ipv6: proxy_ipv6.map(str::to_string),
            country_code: Some(dc),
        };
    }

    let known_proxy_country = proxy_country
        .map(str::trim)
        .filter(|pc| !is_unknown_country(pc));
    let proxy_non_restricted =
        known_proxy_country.is_some_and(|pc| !is_restricted(pc, restricted_countries));
    let direct_restricted = is_restricted(&dc, restricted_countries);
    let country_mismatch = !is_unknown_country(&dc)
        && known_proxy_country.is_some_and(|pc| !pc.eq_ignore_ascii_case(&dc));

    if (proxy_non_restricted && direct_restricted) || (proxy_non_restricted && country_mismatch) {
        return Ipv6LeakStatus::Ipv6Leak {
            direct_ipv6: dv6.to_string(),
            direct_country: dc,
            proxy_country: known_proxy_country.map(|s| s.to_ascii_uppercase()),
        };
    }

    Ipv6LeakStatus::Safe {
        direct_ipv6: Some(dv6.to_string()),
        proxy_ipv6: proxy_ipv6.map(str::to_string),
        country_code: Some(dc),
    }
}

/// 纯函数：DNS 泄露与 Fake-IP 判定
pub fn classify_dns_leak(
    resolved_ips: &[IpAddr],
    dns_exit_ip: Option<&str>,
    dns_country: Option<&str>,
    proxy_country: Option<&str>,
    restricted_countries: &[String],
) -> DnsLeakStatus {
    if let Some(fake) = resolved_ips.iter().copied().find(|ip| is_fake_ip_v4(*ip)) {
        return DnsLeakStatus::FakeIpTakenOver {
            resolved_ip: fake.to_string(),
        };
    }

    let Some(exit_ip) = dns_exit_ip.filter(|s| !s.trim().is_empty()) else {
        return DnsLeakStatus::Safe {
            dns_exit_ip: None,
            country_code: None,
        };
    };

    let dc = dns_country.unwrap_or("UNKNOWN").to_ascii_uppercase();
    let known_proxy_country = proxy_country
        .map(str::trim)
        .filter(|pc| !is_unknown_country(pc));
    let proxy_non_restricted =
        known_proxy_country.is_some_and(|pc| !is_restricted(pc, restricted_countries));

    if proxy_non_restricted && is_restricted(&dc, restricted_countries) {
        return DnsLeakStatus::DnsLeak {
            dns_exit_ip: exit_ip.to_string(),
            dns_country: dc,
            proxy_country: known_proxy_country.map(|s| s.to_ascii_uppercase()),
        };
    }

    DnsLeakStatus::Safe {
        dns_exit_ip: Some(exit_ip.to_string()),
        country_code: Some(dc),
    }
}

/// 纯函数：WebRTC / UDP 泄露判定
pub fn classify_webrtc_leak(
    candidates: &[WebRtcCandidate],
    ip_countries: &HashMap<String, String>,
    proxy_ipv4: Option<&str>,
    proxy_country: Option<&str>,
    restricted_countries: &[String],
) -> WebRtcLeakStatus {
    let srflx_ips: Vec<String> = candidates
        .iter()
        .filter(|c| c.candidate_type.eq_ignore_ascii_case("srflx"))
        .map(|c| c.ip.trim().to_string())
        .filter(|ip| !is_private_or_local_ip(ip))
        .collect();

    if srflx_ips.is_empty() {
        return WebRtcLeakStatus::Safe { srflx_ips };
    }

    for ip in &srflx_ips {
        let same_as_proxy = proxy_ipv4.is_some_and(|p| p.trim() == ip);
        if same_as_proxy {
            continue;
        }
        let ctry = ip_countries
            .get(ip)
            .map(|s| s.to_ascii_uppercase())
            .unwrap_or_else(|| "UNKNOWN".to_string());
        let same_country_as_proxy = !is_unknown_country(&ctry)
            && proxy_country
                .is_some_and(|pc| !is_unknown_country(pc) && pc.eq_ignore_ascii_case(&ctry));
        if same_country_as_proxy {
            continue;
        }
        let known_proxy_country = proxy_country
            .map(str::trim)
            .filter(|pc| !is_unknown_country(pc));
        let both_countries_known_different = !is_unknown_country(&ctry)
            && known_proxy_country.is_some_and(|pc| !pc.eq_ignore_ascii_case(&ctry));
        if is_restricted(&ctry, restricted_countries)
            || (proxy_ipv4.is_some()
                && ip.parse::<Ipv4Addr>().is_ok()
                && both_countries_known_different)
        {
            return WebRtcLeakStatus::WebRtcUdpLeak {
                exposed_ip: ip.clone(),
                exposed_country: ctry,
                proxy_country: proxy_country.map(|s| s.to_ascii_uppercase()),
            };
        }
    }

    WebRtcLeakStatus::Safe { srflx_ips }
}

fn classify_ipv6_reqwest_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        return "timeout";
    }
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        let msg = cause.to_string().to_ascii_lowercase();
        if msg.contains("tls") || msg.contains("ssl") || msg.contains("cert") {
            return "tls";
        }
        if msg.contains("dns") || msg.contains("resolve") || msg.contains("lookup") {
            return "dns";
        }
        source = cause.source();
    }
    if err.is_connect() {
        "connect"
    } else if err.is_body() || err.is_decode() {
        "body_read"
    } else {
        "request"
    }
}

async fn fetch_single_ipv6_addr(
    client: &reqwest::Client,
    url: &str,
    per_timeout_ms: u64,
) -> Result<String, String> {
    let resp = client
        .get(url)
        .timeout(Duration::from_millis(per_timeout_ms))
        .send()
        .await
        .map_err(|err| classify_ipv6_reqwest_error(&err).to_string())?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("http_{}", status.as_u16()));
    }
    let body = resp
        .text()
        .await
        .map_err(|err| classify_ipv6_reqwest_error(&err).to_string())?;
    let trimmed = body.trim();
    if let Ok(IpAddr::V6(address)) = trimmed.parse::<IpAddr>() {
        if !is_private_or_local_ip(trimmed)
            && !address.is_multicast()
            && address.to_ipv4_mapped().is_none()
        {
            return Ok(address.to_string());
        }
    }
    Err("invalid_ipv6_body".to_string())
}

/// 并发竞速多个纯 IPv6 回显端点，返回首个合法 IPv6 地址；全部失败时给出不含 IP 的分类错误摘要。
pub async fn probe_ipv6_addr_with_endpoints(
    client: &reqwest::Client,
    urls: &[&str],
    per_timeout_ms: u64,
) -> Result<String, String> {
    if urls.is_empty() {
        return Err("IPv6 探测失败：未配置可用探测端点".to_string());
    }
    let mut set = tokio::task::JoinSet::new();
    for &url in urls {
        let endpoint_client = client.clone();
        let endpoint = url.to_string();
        set.spawn(async move {
            fetch_single_ipv6_addr(&endpoint_client, &endpoint, per_timeout_ms).await
        });
    }
    let mut errors = Vec::new();
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(ip)) => {
                set.abort_all();
                return Ok(ip);
            }
            Ok(Err(kind)) => errors.push(kind),
            Err(_) => errors.push("task_error".to_string()),
        }
    }
    errors.sort();
    errors.dedup();
    if errors == ["timeout"] {
        return Err(format!(
            "IPv6 探测超时：{} 个来源均未在 {} 毫秒内返回，无法判断 IPv6 出口",
            urls.len(),
            per_timeout_ms
        ));
    }
    Err(format!(
        "IPv6 探测失败（{} 个源均不可用：{}），无法确认是否启用或存在泄露",
        urls.len(),
        errors.join("/")
    ))
}

pub async fn probe_ipv6_leak(
    direct_client: Option<&reqwest::Client>,
    proxy_client: Option<&reqwest::Client>,
    proxy_country: Option<&str>,
    restricted_countries: &[String],
) -> Ipv6LeakStatus {
    let (direct_v6, proxy_v6) = tokio::join!(
        async {
            match direct_client {
                Some(c) => probe_ipv6_addr_with_endpoints(c, IPV6_PROBE_URLS, 2800).await,
                None => Err("未初始化直连探测客户端".to_string()),
            }
        },
        async {
            match proxy_client {
                Some(c) => probe_ipv6_addr_with_endpoints(c, IPV6_PROBE_URLS, 2800)
                    .await
                    .ok(),
                None => None,
            }
        }
    );

    let dv6 = match direct_v6 {
        Ok(ip) => ip,
        Err(reason) => return Ipv6LeakStatus::CheckFailed { reason },
    };

    let lookup_client = proxy_client.or(direct_client);
    let direct_country = match lookup_client {
        Some(c) => timeout(
            Duration::from_millis(3500),
            query_ipapi_is(c, Some(&dv6), restricted_countries),
        )
        .await
        .ok()
        .flatten()
        .map(|i| i.country_code),
        None => None,
    };

    classify_ipv6_leak(
        Some(&dv6),
        direct_country.as_deref(),
        proxy_v6.as_deref(),
        proxy_country,
        restricted_countries,
    )
}

fn extract_ip_from_txt(txt: &str) -> Option<String> {
    for tok in txt.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';')) {
        let s = tok.trim_matches(['[', ']']);
        if let Ok(ip) = s.parse::<IpAddr>() {
            if !is_fake_ip_v4(ip) {
                return Some(ip.to_string());
            }
        }
    }
    None
}

/// 按 TXT 记录格式提取递归 DNS 出口 IP，避免误取 ECS 子网或客户端 IP：
/// - `whoami.ds.akahelp.net.` 优先提取 `"ns"` 记录；
/// - `o-o.myaddr.l.google.com.` 跳过 `edns0-client-subnet` 记录。
pub fn extract_dns_resolver_ip_from_txt_records(host: &str, records: &[String]) -> Option<String> {
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host == "whoami.ds.akahelp.net" {
        for rec in records {
            let trimmed = rec.trim();
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("\"ns\"") || lower.starts_with("ns ") || lower.starts_with("ns\t")
            {
                if let Some(ip) = extract_ip_from_txt(trimmed) {
                    return Some(ip);
                }
            }
        }
        return None;
    }
    if lower_host == "o-o.myaddr.l.google.com" {
        for rec in records {
            let trimmed = rec.trim();
            if trimmed.to_ascii_lowercase().contains("edns0-client-subnet") {
                continue;
            }
            if let Some(ip) = extract_ip_from_txt(trimmed) {
                return Some(ip);
            }
        }
        return None;
    }
    for rec in records {
        if let Some(ip) = extract_ip_from_txt(rec) {
            return Some(ip);
        }
    }
    None
}

/// 多样本 DNS 防抖分类器：
/// - 命中 Fake-IP 立即返回 `FakeIpTakenOver`；
/// - 样本为空或彼此矛盾（分流/波动）或 Fake-IP 解析失败且仅有单一样本时返回中性 `CheckFailed`；
/// - 仅在证据充分且一致时返回确定 `DnsLeak`，不把单次波动误报为泄露也不隐藏真实泄露。
pub fn classify_dns_leak_samples(
    resolved_ips: &[IpAddr],
    openai_lookup_ok: bool,
    resolver_samples: &[(String, Option<String>)],
    proxy_country: Option<&str>,
    restricted_countries: &[String],
) -> DnsLeakStatus {
    if let Some(fake) = resolved_ips.iter().copied().find(|ip| is_fake_ip_v4(*ip)) {
        return DnsLeakStatus::FakeIpTakenOver {
            resolved_ip: fake.to_string(),
        };
    }

    let Some((first_ip, first_country)) = resolver_samples.first() else {
        return DnsLeakStatus::CheckFailed {
            reason: if openai_lookup_ok {
                "系统解析正常返回非 Fake-IP，但 TXT 出口查询超时或无响应，无法确认递归 DNS 归属"
                    .to_string()
            } else {
                "系统 DNS 解析与独立 TXT 出口查询均超时或失败，无法判断是否存在泄露".to_string()
            },
        };
    };

    let known_proxy_country = proxy_country
        .map(str::trim)
        .filter(|pc| !is_unknown_country(pc));
    if known_proxy_country.is_none() {
        return DnsLeakStatus::CheckFailed {
            reason: "当前网络出口地区未知，无法与递归 DNS 出口比较".to_string(),
        };
    }
    let proxy_non_restricted =
        known_proxy_country.is_some_and(|pc| !is_restricted(pc, restricted_countries));

    if !proxy_non_restricted {
        return DnsLeakStatus::Safe {
            dns_exit_ip: Some(first_ip.clone()),
            country_code: Some(
                first_country
                    .as_deref()
                    .unwrap_or("UNKNOWN")
                    .to_ascii_uppercase(),
            ),
        };
    }

    let mut restricted_sample: Option<(&str, String)> = None;
    let mut restricted_known_count = 0usize;
    let mut non_restricted_sample: Option<(&str, String)> = None;
    for (ip, ctry_opt) in resolver_samples {
        let Some(raw_c) = ctry_opt.as_deref() else {
            continue;
        };
        if is_unknown_country(raw_c) {
            continue;
        }
        let c = raw_c.trim().to_ascii_uppercase();
        if is_restricted(&c, restricted_countries) {
            restricted_known_count += 1;
            if restricted_sample.is_none() {
                restricted_sample = Some((ip.as_str(), c));
            }
        } else if non_restricted_sample.is_none() {
            non_restricted_sample = Some((ip.as_str(), c));
        }
    }

    match (restricted_sample, non_restricted_sample) {
        (Some((_, rc)), Some((_, nc))) => DnsLeakStatus::CheckFailed {
            reason: format!(
                "独立 TXT DNS 出口归属不一致（{rc}/{nc}），与系统解析路径可能存在分流或波动，建议重试确认"
            ),
        },
        (Some((rip, rc)), None) => {
            if !openai_lookup_ok && restricted_known_count < 2 {
                DnsLeakStatus::CheckFailed {
                    reason:
                        "系统 Fake-IP 解析超时/失败，且独立 TXT 仅获单一已识别样本，证据不足以确认泄露"
                            .to_string(),
                }
            } else {
                DnsLeakStatus::DnsLeak {
                    dns_exit_ip: rip.to_string(),
                    dns_country: rc,
                    proxy_country: known_proxy_country.map(|s| s.to_ascii_uppercase()),
                }
            }
        }
        (None, Some((nip, nc))) => DnsLeakStatus::Safe {
            dns_exit_ip: Some(nip.to_string()),
            country_code: Some(nc),
        },
        (None, None) => DnsLeakStatus::Safe {
            dns_exit_ip: Some(first_ip.clone()),
            country_code: Some("UNKNOWN".to_string()),
        },
    }
}

/// 使用操作系统与应用同路径的 `getaddrinfo`（`tokio::net::lookup_host`）解析目标域名，
/// 避免独立 hickory resolver 实例选到与 Windows 系统不同的 DNS 路径导致假阳性波动。
async fn lookup_system_ips_once(host: &str, timeout_ms: u64) -> Result<Vec<IpAddr>, ()> {
    match timeout(
        Duration::from_millis(timeout_ms),
        tokio::net::lookup_host((host, 443)),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            if ips.is_empty() {
                Err(())
            } else {
                Ok(ips)
            }
        }
        _ => Err(()),
    }
}

fn dns_txt_fields(record: &hickory_resolver::proto::rr::rdata::TXT) -> String {
    record
        .iter()
        .map(|field| String::from_utf8_lossy(field))
        .collect::<Vec<_>>()
        .join(" ")
}

async fn lookup_txt_resolver_ip(
    resolver: &hickory_resolver::TokioResolver,
    host: &str,
    timeout_ms: u64,
) -> Option<String> {
    let txt_res = timeout(Duration::from_millis(timeout_ms), resolver.txt_lookup(host))
        .await
        .ok()?
        .ok()?;
    let records: Vec<String> = txt_res.iter().map(dns_txt_fields).collect();
    extract_dns_resolver_ip_from_txt_records(host, &records)
}

pub async fn probe_dns_leak(
    profile_client: Option<&reqwest::Client>,
    proxy_country: Option<&str>,
    restricted_countries: &[String],
) -> DnsLeakStatus {
    // 1. 优先使用系统同路径解析探测 api.openai.com 是否落入 Fake-IP；首轮超时/空结果则短退避重试一次
    let mut openai_lookup_ok = false;
    let mut resolved_ips = Vec::new();
    for attempt in 0..2 {
        match lookup_system_ips_once("api.openai.com", 1200).await {
            Ok(ips) => {
                openai_lookup_ok = true;
                resolved_ips = ips;
                if let Some(fake) = resolved_ips.iter().copied().find(|ip| is_fake_ip_v4(*ip)) {
                    return DnsLeakStatus::FakeIpTakenOver {
                        resolved_ip: fake.to_string(),
                    };
                }
                break;
            }
            Err(()) if attempt == 0 => {
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            Err(()) => {}
        }
    }

    let Ok(builder) = Resolver::builder_tokio() else {
        return DnsLeakStatus::CheckFailed {
            reason: if openai_lookup_ok {
                "系统解析返回非 Fake-IP，但无法初始化 TXT 探测器以确认递归 DNS 归属".to_string()
            } else {
                "系统 DNS 解析超时/失败，且无法读取系统 DNS 配置执行 TXT 复核".to_string()
            },
        };
    };
    let resolver = builder.build();

    // 2. 并发查询两个权威 TXT 出口源（getaddrinfo 不支持 TXT，故仅 TXT 查询使用 hickory），收集多样本交叉校验
    let (aka_ip, google_ip) = tokio::join!(
        lookup_txt_resolver_ip(&resolver, "whoami.ds.akahelp.net.", 1500),
        lookup_txt_resolver_ip(&resolver, "o-o.myaddr.l.google.com.", 1500),
    );

    let mut distinct_ips = Vec::new();
    for ip in [aka_ip, google_ip].into_iter().flatten() {
        if !distinct_ips.contains(&ip) {
            distinct_ips.push(ip);
        }
    }

    // 3. 并发查询最多 2 个不同递归 DNS 出口 IP 的归属地
    let mut resolver_samples: Vec<(String, Option<String>)> = Vec::new();
    if !distinct_ips.is_empty() {
        let mut set = tokio::task::JoinSet::new();
        for (idx, ip) in distinct_ips.into_iter().take(2).enumerate() {
            let client_opt = profile_client.cloned();
            let rc = restricted_countries.to_vec();
            set.spawn(async move {
                let country = match client_opt {
                    Some(c) => timeout(
                        Duration::from_millis(2200),
                        query_ipapi_is(&c, Some(&ip), &rc),
                    )
                    .await
                    .ok()
                    .flatten()
                    .map(|i| i.country_code),
                    None => None,
                };
                (idx, ip, country)
            });
        }
        let mut collected = Vec::new();
        while let Some(res) = set.join_next().await {
            if let Ok(item) = res {
                collected.push(item);
            }
        }
        collected.sort_by_key(|(idx, _, _)| *idx);
        resolver_samples = collected.into_iter().map(|(_, ip, c)| (ip, c)).collect();
    }

    let status = classify_dns_leak_samples(
        &resolved_ips,
        openai_lookup_ok,
        &resolver_samples,
        proxy_country,
        restricted_countries,
    );

    if matches!(status, DnsLeakStatus::DnsLeak { .. })
        && resolver_samples
            .iter()
            .filter(|(_, country)| {
                country
                    .as_deref()
                    .is_some_and(|code| !is_unknown_country(code))
            })
            .count()
            < 2
    {
        let retry_ips = lookup_system_ips_once("api.openai.com", 800)
            .await
            .unwrap_or_default();
        return classify_dns_leak_samples(
            &retry_ips,
            !retry_ips.is_empty(),
            &resolver_samples,
            proxy_country,
            restricted_countries,
        );
    }

    status
}

pub async fn evaluate_webrtc_candidates_async(
    candidates: &[WebRtcCandidate],
    outcome: WebRtcGatherOutcome,
    proxy_ipv4: Option<&str>,
    proxy_country: Option<&str>,
    restricted_countries: &[String],
    offline: bool,
) -> WebRtcLeakStatus {
    if offline {
        return WebRtcLeakStatus::Offline;
    }

    let srflx_ips: Vec<String> = candidates
        .iter()
        .filter(|c| c.candidate_type.eq_ignore_ascii_case("srflx"))
        .map(|c| c.ip.trim().to_string())
        .filter(|ip| !is_private_or_local_ip(ip))
        .collect();

    if srflx_ips.is_empty() {
        return WebRtcLeakStatus::CheckFailed { reason: outcome };
    }

    let client = get_shared_client(None, 2200);

    let mut ip_countries = HashMap::new();
    if let Some(ref c) = client {
        for ip in srflx_ips.iter().take(4) {
            if proxy_ipv4.is_some_and(|p| p.trim() == ip) {
                if let Some(pc) = proxy_country {
                    ip_countries.insert(ip.clone(), pc.to_string());
                    continue;
                }
            }
            if let Ok(Some(info)) = timeout(
                Duration::from_millis(2500),
                query_ipapi_is(c, Some(ip), restricted_countries),
            )
            .await
            {
                ip_countries.insert(ip.clone(), info.country_code);
            }
        }
    }

    classify_webrtc_leak(
        candidates,
        &ip_countries,
        proxy_ipv4,
        proxy_country,
        restricted_countries,
    )
}

pub async fn probe_leaks(
    direct_client: Option<&reqwest::Client>,
    proxy_client: Option<&reqwest::Client>,
    proxy_country: Option<&str>,
    restricted_countries: &[String],
    offline: bool,
) -> LeakReport {
    if offline {
        return LeakReport {
            ipv6: Ipv6LeakStatus::Offline,
            dns: DnsLeakStatus::Offline,
            webrtc: WebRtcLeakStatus::Offline,
        };
    }

    let profile_client = proxy_client.or(direct_client);
    let (ipv6, dns) = tokio::join!(
        probe_ipv6_leak(
            direct_client,
            proxy_client,
            proxy_country,
            restricted_countries
        ),
        probe_dns_leak(profile_client, proxy_country, restricted_countries),
    );

    LeakReport {
        ipv6,
        dns,
        webrtc: WebRtcLeakStatus::Unchecked,
    }
}

#[allow(dead_code)]
fn _unused_v4_check(_ip: Ipv4Addr) {}

#[cfg(test)]
mod dns_tests {
    use super::{dns_txt_fields, extract_dns_resolver_ip_from_txt_records};
    use hickory_resolver::proto::rr::rdata::TXT;

    #[test]
    fn akamai_txt_keeps_field_boundaries() {
        let record = TXT::new(vec!["ns".into(), "203.0.113.53".into()]);
        let address = extract_dns_resolver_ip_from_txt_records(
            "whoami.ds.akahelp.net.",
            &[dns_txt_fields(&record)],
        );
        assert_eq!(address.as_deref(), Some("203.0.113.53"));
    }
}
