use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const SERVICE_NAME: &str = "envpulse-byok";
const KEY_USERNAME: &str = "openai-compatible-api-key";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByokTestResult {
    pub ok: bool,
    pub message: String,
    pub latency_ms: u64,
}

pub fn save_byok_api_key(api_key: &str) -> Result<()> {
    let entry =
        keyring::Entry::new(SERVICE_NAME, KEY_USERNAME).context("初始化系统凭据库条目失败")?;
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => return Ok(()),
            Err(e) => return Err(e).context("清除系统凭据库 BYOK API Key 失败"),
        }
    }
    entry
        .set_password(trimmed)
        .context("保存 BYOK API Key 至系统凭据库失败")?;
    Ok(())
}

pub fn load_byok_api_key() -> Option<String> {
    keyring::Entry::new(SERVICE_NAME, KEY_USERNAME)
        .ok()
        .and_then(|e| e.get_password().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn has_byok_api_key() -> bool {
    load_byok_api_key().is_some()
}

pub fn is_local_base_url(trimmed: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(trimmed.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub async fn test_byok_connection(
    base_url: &str,
    model: &str,
    unsaved_api_key: Option<&str>,
) -> ByokTestResult {
    test_byok_connection_with_protocol(base_url, model, unsaved_api_key, "openai_chat").await
}

fn build_protocol_models_url(parsed: &mut reqwest::Url, protocol: &str) {
    let clean_path = parsed.path().trim_end_matches('/').to_string();
    match protocol {
        "anthropic" => {
            let stripped = clean_path
                .strip_suffix("/messages")
                .unwrap_or(&clean_path)
                .trim_end_matches('/');
            let next = if stripped.is_empty() {
                "/v1/models".to_string()
            } else if stripped.ends_with("/models") {
                stripped.to_string()
            } else {
                format!("{stripped}/models")
            };
            parsed.set_path(&next);
        }
        "gemini" => {
            let next = if clean_path.is_empty() {
                "/v1beta/models".to_string()
            } else if clean_path.ends_with("/models") {
                clean_path
            } else {
                format!("{clean_path}/models")
            };
            parsed.set_path(&next);
        }
        _ => {
            let stripped = clean_path
                .strip_suffix("/responses")
                .or_else(|| clean_path.strip_suffix("/chat/completions"))
                .unwrap_or(&clean_path)
                .trim_end_matches('/');
            let next = if stripped.is_empty() {
                "/models".to_string()
            } else if stripped.ends_with("/models") {
                stripped.to_string()
            } else {
                format!("{stripped}/models")
            };
            parsed.set_path(&next);
        }
    }
}

pub async fn test_byok_connection_with_protocol(
    base_url: &str,
    model: &str,
    unsaved_api_key: Option<&str>,
    protocol: &str,
) -> ByokTestResult {
    let start = std::time::Instant::now();
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return ByokTestResult {
            ok: false,
            message: "请先填写 Base URL".to_string(),
            latency_ms: 0,
        };
    }
    let Ok(mut parsed) = reqwest::Url::parse(trimmed) else {
        return ByokTestResult {
            ok: false,
            message: "Base URL 格式无效：必须以 http:// 或 https:// 开头".to_string(),
            latency_ms: 0,
        };
    };
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return ByokTestResult {
            ok: false,
            message: "Base URL 格式无效：必须为合法的 http:// 或 https:// 地址".to_string(),
            latency_ms: 0,
        };
    }
    if parsed.scheme() == "http" && !is_local_base_url(trimmed) {
        return ByokTestResult {
            ok: false,
            message: "安全拦截：远程诊断模型接口必须使用 https:// 加密传输（仅本机 127.0.0.1 / localhost 允许 http://）"
                .to_string(),
            latency_ms: 0,
        };
    }

    let key = unsaved_api_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(load_byok_api_key);

    if let Some(ref k) = key {
        if k.chars().any(|c| c.is_control()) {
            return ByokTestResult {
                ok: false,
                message: "API Key 包含非法控制字符或换行符".to_string(),
                latency_ms: 0,
            };
        }
    }

    if key.is_none() && !is_local_base_url(trimmed) {
        return ByokTestResult {
            ok: false,
            message: "请先输入或保存 API Key（本地模型 127.0.0.1 可留空）".to_string(),
            latency_ms: 0,
        };
    }

    let proto = protocol.trim().to_ascii_lowercase();
    build_protocol_models_url(&mut parsed, &proto);

    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(2500))
        .user_agent("envpulse/0.1")
        .build()
    else {
        return ByokTestResult {
            ok: false,
            message: "创建 HTTP 客户端失败".to_string(),
            latency_ms: 0,
        };
    };

    let mut req = client.get(parsed);
    match proto.as_str() {
        "anthropic" => {
            req = req.header("anthropic-version", "2023-06-01");
            if let Some(k) = key {
                req = req.header("x-api-key", k);
            }
        }
        "gemini" => {
            if let Some(k) = key {
                req = req.header("x-goog-api-key", k);
            }
        }
        _ => {
            if let Some(k) = key {
                req = req.bearer_auth(k);
            }
        }
    }

    match req.send().await {
        Ok(resp) => {
            let latency_ms = start.elapsed().as_millis() as u64;
            let code = resp.status().as_u16();
            if resp.status().is_success() {
                let body_bytes = resp.bytes().await.unwrap_or_default();
                if serde_json::from_slice::<serde_json::Value>(&body_bytes).is_err() {
                    return ByokTestResult {
                        ok: false,
                        message: format!(
                            "接口返回 HTTP {code} 但响应非有效 JSON（可能命中网关登录页或 URL 路径错误）"
                        ),
                        latency_ms,
                    };
                }
                ByokTestResult {
                    ok: true,
                    message: format!("接口连通正常 (HTTP {code}, 模型: {model})"),
                    latency_ms,
                }
            } else if code == 401 {
                ByokTestResult {
                    ok: false,
                    message: "鉴权失败 (HTTP 401)：API Key 无效或已过期".to_string(),
                    latency_ms,
                }
            } else if code == 403 {
                ByokTestResult {
                    ok: false,
                    message: "访问被拒 (HTTP 403)：当前出口地区受限或触发服务商风控".to_string(),
                    latency_ms,
                }
            } else if code == 404 {
                ByokTestResult {
                    ok: false,
                    message: "接口路径未找到 (HTTP 404)：请检查 Base URL 是否需包含 /v1"
                        .to_string(),
                    latency_ms,
                }
            } else {
                ByokTestResult {
                    ok: false,
                    message: format!("接口返回异常状态 HTTP {code}"),
                    latency_ms,
                }
            }
        }
        Err(e) => {
            let latency_ms = start.elapsed().as_millis() as u64;
            let msg = if e.is_timeout() {
                "请求超时 (2.5s)：无法直连该接口，请检查代理或切换可用中转地址".to_string()
            } else if e.is_connect() {
                "网络连接失败：请检查域名是否正确、代理端口是否存活".to_string()
            } else {
                "请求发送失败，请检查网络环境与 Base URL 配置".to_string()
            };
            ByokTestResult {
                ok: false,
                message: msg,
                latency_ms,
            }
        }
    }
}
