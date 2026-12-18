use regex::Regex;
use std::net::IpAddr;
use std::sync::OnceLock;

struct RedactPatterns {
    win_users: Regex,
    unix_home: Regex,
    mac_users: Regex,
    wsl_users: Regex,
    key_prefixes: Regex,
    kv_secrets: Regex,
    proxy_auth: Regex,
    private_ipv4: Regex,
    public_ipv4: Regex,
    ip_token: Regex,
}

fn patterns() -> &'static RedactPatterns {
    static INSTANCE: OnceLock<RedactPatterns> = OnceLock::new();
    INSTANCE.get_or_init(|| RedactPatterns {
        win_users: Regex::new(
            r#"(?i)(?:file:///)?[A-Z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)[^\\/\r\n"'<>|]+"#,
        )
        .unwrap_or_else(|_| unreachable!()),
        wsl_users: Regex::new(r#"(?i)/mnt/[a-z]/Users/[^/\r\n"'<>|\s]+"#)
            .unwrap_or_else(|_| unreachable!()),
        mac_users: Regex::new(r#"/Users/[^/\r\n"'<>|\s]+"#).unwrap_or_else(|_| unreachable!()),
        unix_home: Regex::new(r#"/home/[^/\r\n"'<>|\s]+"#).unwrap_or_else(|_| unreachable!()),
        key_prefixes: Regex::new(
            r#"(?i)(?:\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|hf_[A-Za-z0-9]{10,}|gsk_[A-Za-z0-9]{10,}|xai-[A-Za-z0-9_-]{10,}|AIza[A-Za-z0-9_-]{10,}|xox[bp]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b|\b(?:Bearer|Basic)\s+[^\s"'\r\n]{8,})"#,
        )
        .unwrap_or_else(|_| unreachable!()),
        kv_secrets: Regex::new(
            r#"(?im)(["']?[A-Z0-9_-]*(?:API[-_]?KEY|AUTH[-_]?TOKEN|ACCESS[-_]?TOKEN|REFRESH[-_]?TOKEN|SECRET[-_]?KEY|TOKEN|SECRET|PASSWORD|PASSWD)["']?\s*[=:]\s*)(?:\[REDACTED(?:_[A-Z0-9_]+)?\]|"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|[^\s"'\r\n,;}\]]+)"#,
        )
        .unwrap_or_else(|_| unreachable!()),
        proxy_auth: Regex::new(r"(?i)(https?|socks5h?|socks4a?)://[^:\s/@]+:[^@\s/]+@")
            .unwrap_or_else(|_| unreachable!()),
        private_ipv4: Regex::new(
            r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
        )
        .unwrap_or_else(|_| unreachable!()),
        public_ipv4: Regex::new(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b")
            .unwrap_or_else(|_| unreachable!()),
        ip_token: Regex::new(
            r"(?i)(?:[0-9a-f]{0,4}:){2,6}(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3}",
        )
        .unwrap_or_else(|_| unreachable!()),
    })
}

fn replace_home_variants(mut s: String) -> String {
    let Some(home) = dirs::home_dir() else {
        return s;
    };
    let home_str = home.to_string_lossy().to_string();
    if home_str.is_empty() {
        return s;
    }
    let replacement = if cfg!(windows) { "%USERPROFILE%" } else { "~" };
    let mut variants = vec![home_str.clone()];
    let forward = home_str.replace('\\', "/");
    if forward != home_str {
        variants.push(forward);
    }
    let escaped = home_str.replace('\\', "\\\\");
    if escaped != home_str {
        variants.push(escaped);
    }
    for v in variants {
        if let Ok(re) = Regex::new(&format!("(?i){}", regex::escape(&v))) {
            s = re.replace_all(&s, replacement).to_string();
        } else {
            s = s.replace(&v, replacement);
        }
    }
    s
}

pub fn redact_text(input: &str) -> String {
    let p = patterns();
    let mut s = replace_home_variants(input.to_string());

    s = p.win_users.replace_all(&s, "%USERPROFILE%").to_string();
    s = p.wsl_users.replace_all(&s, "~").to_string();
    s = p.mac_users.replace_all(&s, "~").to_string();
    s = p.unix_home.replace_all(&s, "~").to_string();
    s = p.proxy_auth.replace_all(&s, "$1://***:***@").to_string();
    s = p.key_prefixes.replace_all(&s, "[REDACTED_KEY]").to_string();
    s = p.kv_secrets.replace_all(&s, "${1}[REDACTED]").to_string();
    s = p.private_ipv4.replace_all(&s, "[PRIVATE_IP]").to_string();
    s
}

fn is_public_routable_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_benchmark_or_fakeip = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
            let is_cgnat = oct[0] == 100 && (oct[1] >= 64 && oct[1] <= 127);
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !is_benchmark_or_fakeip
                && !is_cgnat
                && oct[0] != 0
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_routable_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_link_local
        }
    }
}

pub fn redact_text_with_public_ips(input: &str) -> String {
    let base = redact_text(input);
    let p = patterns();
    p.ip_token
        .replace_all(&base, |caps: &regex::Captures<'_>| {
            let m = &caps[0];
            if let Ok(addr) = m.parse::<IpAddr>() {
                if is_public_routable_ip(addr) {
                    return redact_public_ip(m);
                }
            }
            m.to_string()
        })
        .to_string()
}

pub fn redact_public_ip(ip: &str) -> String {
    let trimmed = ip.trim();
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        return match addr {
            IpAddr::V4(v4) => {
                if v4.is_loopback() {
                    trimmed.to_string()
                } else {
                    let o = v4.octets();
                    format!("{}.{}.{}.***", o[0], o[1], o[2])
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() {
                    trimmed.to_string()
                } else if let Some(v4) = v6.to_ipv4_mapped() {
                    if v4.is_loopback() {
                        trimmed.to_string()
                    } else {
                        let o = v4.octets();
                        format!("::ffff:{}.{}.{}.***", o[0], o[1], o[2])
                    }
                } else {
                    let seg = v6.segments();
                    format!("{:x}:{:x}:****:****", seg[0], seg[1])
                }
            }
        };
    }

    let p = patterns();
    let v4 = p.public_ipv4.replace_all(trimmed, "$1.***").to_string();
    p.ip_token
        .replace_all(&v4, |caps: &regex::Captures<'_>| {
            let m = &caps[0];
            if let Ok(IpAddr::V6(v6)) = m.parse::<IpAddr>() {
                if !v6.is_loopback() {
                    let seg = v6.segments();
                    return format!("{:x}:{:x}:****:****", seg[0], seg[1]);
                }
            }
            m.to_string()
        })
        .to_string()
}

fn is_official_provider_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "api.openai.com"
            | "api.anthropic.com"
            | "generativelanguage.googleapis.com"
            | "api.github.com"
            | "huggingface.co"
            | "api.deepseek.com"
            | "openrouter.ai"
            | "api.x.ai"
    )
}

pub fn redact_relay_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);

    if host_port.is_empty() {
        return "***".to_string();
    }

    // 处理 IPv6 字面量：[::1]:7897 或裸 IPv6
    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some((ip_str, after_bracket)) = rest.split_once(']') {
            let port_opt = after_bracket
                .strip_prefix(':')
                .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
            if let Ok(IpAddr::V6(v6)) = ip_str.parse::<IpAddr>() {
                let rendered = if v6.is_loopback() {
                    format!("[{ip_str}]")
                } else {
                    let seg = v6.segments();
                    format!("[{:x}:{:x}:****:****]", seg[0], seg[1])
                };
                return match port_opt {
                    Some(p) => format!("{rendered}:{p}"),
                    None => rendered,
                };
            }
        }
    }

    if let Ok(addr) = host_port.parse::<IpAddr>() {
        return redact_public_ip(&addr.to_string());
    }

    let (host_only, port_suffix) = match host_port.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h, Some(p))
        }
        _ => (host_port, None),
    };

    if host_only == "127.0.0.1"
        || host_only.eq_ignore_ascii_case("localhost")
        || is_official_provider_host(host_only)
    {
        return match port_suffix {
            Some(p) => format!("{host_only}:{p}"),
            None => host_only.to_string(),
        };
    }

    if let Ok(addr) = host_only.parse::<IpAddr>() {
        let masked_ip = match addr {
            IpAddr::V4(v4) if v4.is_private() => "[PRIVATE_IP]".to_string(),
            _ => redact_public_ip(&addr.to_string()),
        };
        return match port_suffix {
            Some(p) => format!("{masked_ip}:{p}"),
            None => masked_ip,
        };
    }

    let parts: Vec<&str> = host_only.split('.').collect();
    let masked = if parts.len() >= 3 {
        format!("{}.***.{}", parts[0], parts[parts.len() - 1])
    } else if parts.len() == 2 {
        format!("***.{}", parts[1])
    } else {
        "***".to_string()
    };
    match port_suffix {
        Some(p) => format!("{masked}:{p}"),
        None => masked,
    }
}
