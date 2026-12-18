use crate::model::{
    CustomIpProvider, DnsLeakStatus, ExitIpInfo, IpType, Ipv6LeakStatus, LeakReport,
    WebRtcCandidate, WebRtcLeakStatus,
};
use crate::rules::EgressProviderRule;
use hickory_resolver::Resolver;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::time::timeout;

pub const IPAPI_IS_URL: &str = "https://api.ipapi.is/";
const IPV6_PROBE_URL: &str = "https://api6.ipify.org";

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

    if let Some(pref) = preferred_provider.filter(|p| !p.trim().is_empty() && *p != "auto") {
        if let Some(pos) = candidates.iter().position(|(id, name, _, _)| {
            id.eq_ignore_ascii_case(pref) || name.eq_ignore_ascii_case(pref)
        }) {
            let chosen = candidates.remove(pos);
            candidates.insert(0, chosen);
        }
    }

    for (_id, name, url, parser) in candidates {
        if let Some(info) =
            fetch_json_ip_candidate(client, &url, &parser, &name, restricted_countries).await
        {
            return Some(info);
        }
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

    let proxy_non_restricted = proxy_country
        .map(|pc| !is_restricted(pc, restricted_countries))
        .unwrap_or(false);
    let direct_restricted = is_restricted(&dc, restricted_countries);
    let country_mismatch = dc != "UNKNOWN"
        && proxy_country
            .map(|pc| !pc.eq_ignore_ascii_case(&dc))
            .unwrap_or(false);

    if (proxy_non_restricted && direct_restricted) || (proxy_non_restricted && country_mismatch) {
        return Ipv6LeakStatus::Ipv6Leak {
            direct_ipv6: dv6.to_string(),
            direct_country: dc,
            proxy_country: proxy_country.map(|s| s.to_ascii_uppercase()),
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
    let proxy_non_restricted = proxy_country
        .map(|pc| !is_restricted(pc, restricted_countries))
        .unwrap_or(false);

    if proxy_non_restricted && is_restricted(&dc, restricted_countries) {
        return DnsLeakStatus::DnsLeak {
            dns_exit_ip: exit_ip.to_string(),
            dns_country: dc,
            proxy_country: proxy_country.map(|s| s.to_ascii_uppercase()),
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
        let same_country_as_proxy =
            ctry != "UNKNOWN" && proxy_country.is_some_and(|pc| pc.eq_ignore_ascii_case(&ctry));
        if same_country_as_proxy {
            continue;
        }
        if is_restricted(&ctry, restricted_countries)
            || (proxy_ipv4.is_some() && ip.parse::<Ipv4Addr>().is_ok())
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

async fn fetch_ipv6_addr(client: &reqwest::Client) -> Option<String> {
    let resp = timeout(
        Duration::from_millis(1500),
        client.get(IPV6_PROBE_URL).send(),
    )
    .await
    .ok()?
    .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().await.ok()?;
    let trimmed = body.trim();
    if let Ok(IpAddr::V6(_)) = trimmed.parse::<IpAddr>() {
        Some(trimmed.to_string())
    } else {
        None
    }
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
                Some(c) => fetch_ipv6_addr(c).await,
                None => None,
            }
        },
        async {
            match proxy_client {
                Some(c) => fetch_ipv6_addr(c).await,
                None => None,
            }
        }
    );

    let Some(dv6) = direct_v6 else {
        return Ipv6LeakStatus::Ipv6Disabled;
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

pub async fn probe_dns_leak(
    profile_client: Option<&reqwest::Client>,
    proxy_country: Option<&str>,
    restricted_countries: &[String],
) -> DnsLeakStatus {
    let Ok(builder) = Resolver::builder_tokio() else {
        return DnsLeakStatus::CheckFailed {
            reason: "无法读取系统 DNS 配置".to_string(),
        };
    };
    let resolver = builder.build();

    let openai_lookup = timeout(
        Duration::from_millis(2200),
        resolver.lookup_ip("api.openai.com."),
    )
    .await;
    let resolved_ips: Vec<IpAddr> = match openai_lookup {
        Ok(Ok(res)) => res.iter().collect(),
        _ => Vec::new(),
    };

    if let Some(fake) = resolved_ips.iter().copied().find(|ip| is_fake_ip_v4(*ip)) {
        return DnsLeakStatus::FakeIpTakenOver {
            resolved_ip: fake.to_string(),
        };
    }

    // 查询递归 DNS 出口 IP（主：whoami.ds.akahelp.net，备：o-o.myaddr.l.google.com）
    let mut dns_exit_ip: Option<String> = None;
    for host in ["whoami.ds.akahelp.net.", "o-o.myaddr.l.google.com."] {
        if let Ok(Ok(txt_res)) =
            timeout(Duration::from_millis(1800), resolver.txt_lookup(host)).await
        {
            for r in txt_res.iter() {
                let txt = r.to_string();
                if let Some(ip) = extract_ip_from_txt(&txt) {
                    dns_exit_ip = Some(ip);
                    break;
                }
            }
            if dns_exit_ip.is_some() {
                break;
            }
        }
    }

    let dns_country = match (&dns_exit_ip, profile_client) {
        (Some(ip), Some(client)) => timeout(
            Duration::from_millis(3200),
            query_ipapi_is(client, Some(ip), restricted_countries),
        )
        .await
        .ok()
        .flatten()
        .map(|i| i.country_code),
        _ => None,
    };

    classify_dns_leak(
        &resolved_ips,
        dns_exit_ip.as_deref(),
        dns_country.as_deref(),
        proxy_country,
        restricted_countries,
    )
}

pub async fn evaluate_webrtc_candidates_async(
    candidates: &[WebRtcCandidate],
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
        return WebRtcLeakStatus::Safe { srflx_ips };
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
