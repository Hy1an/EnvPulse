use crate::doctor::redact::redact_text;
use crate::model::{
    CanonicalMcpSpec, CanonicalMcpTransport, Confidence, Evidence, Finding, LocalProxyCheck,
    McpConfigError, McpHealthStatus, McpServerHealth, McpSkillReport, Severity, SharedSkillEntry,
    SkillHealth,
};
use crate::platform::{current_platform, PlatformAdapter};
use crate::repair::mcp_codec::{read_mcp_spec, McpDialect};
use crate::repair::skill_fixer::{compute_dir_content_sha256, default_shared_skills_dir};
use crate::rules::{expand_path_vars, AgentRule, AgentsRuleSet};
use crate::scanner::agent::{find_executable_in_path, is_runnable_file};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

pub const MCP_REDACTED_PLACEHOLDER: &str = "[REDACTED]";

pub fn check_command_exists(cmd: &str) -> bool {
    let trimmed = cmd.trim().trim_matches(['"', '\'']).trim();
    if trimmed.is_empty() {
        return false;
    }
    let as_path = expand_path_vars(trimmed);
    if is_runnable_file(&as_path) {
        return true;
    }
    #[cfg(windows)]
    if (trimmed.contains('/') || trimmed.contains('\\')) && as_path.extension().is_none() {
        for ext in ["exe", "cmd", "bat"] {
            if is_runnable_file(&as_path.with_extension(ext)) {
                return true;
            }
        }
    }
    !find_executable_in_path(trimmed).is_empty()
}

fn is_local_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

fn is_sensitive_key_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("KEY")
        || upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("AUTH")
        || upper.contains("COOKIE")
        || upper.contains("CREDENTIAL")
}

fn redact_kv_map(raw: BTreeMap<String, String>) -> BTreeMap<String, String> {
    raw.into_iter()
        .map(|(k, v)| {
            let t = v.trim();
            if t.is_empty() || (t.starts_with("${") && t.ends_with('}')) {
                (k, v)
            } else if is_sensitive_key_name(&k) {
                (k, MCP_REDACTED_PLACEHOLDER.to_string())
            } else {
                (k, redact_text(&v))
            }
        })
        .collect()
}

pub fn redact_mcp_spec_secrets(mut spec: CanonicalMcpSpec) -> CanonicalMcpSpec {
    spec.transport = match spec.transport {
        CanonicalMcpTransport::Stdio { command, args, env } => CanonicalMcpTransport::Stdio {
            command,
            args,
            env: redact_kv_map(env),
        },
        CanonicalMcpTransport::Http { url, headers } => CanonicalMcpTransport::Http {
            url: redact_text(&url),
            headers: redact_kv_map(headers),
        },
    };
    spec
}

/// 当从已脱敏扫描报告中发起 MCP 同步时，从本地已配置 Agent 的磁盘配置文件中回填被脱敏的原敏感值
pub fn hydrate_mcp_spec_from_rules(
    rules: &AgentsRuleSet,
    mut spec: CanonicalMcpSpec,
) -> CanonicalMcpSpec {
    let url_needs_hydration = |u: &str| {
        u == MCP_REDACTED_PLACEHOLDER
            || u.contains("[REDACTED]")
            || u.contains("***:***@")
            || redact_text(u) != u
    };
    let still_needs_hydration = |s: &CanonicalMcpSpec| match &s.transport {
        CanonicalMcpTransport::Stdio { env, .. } => {
            env.values().any(|v| v == MCP_REDACTED_PLACEHOLDER)
        }
        CanonicalMcpTransport::Http { url, headers } => {
            url_needs_hydration(url) || headers.values().any(|v| v == MCP_REDACTED_PLACEHOLDER)
        }
    };
    if !still_needs_hydration(&spec) {
        return spec;
    }

    for agent in &rules.agent {
        let Some(schema) = agent.mcp_schema.as_deref() else {
            continue;
        };
        let Some(dialect) = McpDialect::from_schema(schema) else {
            continue;
        };
        let Some(cfg_primary) = agent.effective_mcp_config() else {
            continue;
        };
        let mut cfg_paths = vec![cfg_primary];
        if schema == "opencode_jsonc" {
            let primary = cfg_paths[0].clone();
            if let Some(parent) = primary.parent() {
                cfg_paths.push(parent.join("opencode.jsonc"));
                cfg_paths.push(parent.join("opencode.json"));
            }
        }
        if agent.id == "antigravity" {
            let alt_path = expand_path_vars(if cfg!(windows) {
                r"%USERPROFILE%\.gemini\antigravity\mcp_config.json"
            } else {
                "~/.gemini/antigravity/mcp_config.json"
            });
            if !cfg_paths.contains(&alt_path) {
                cfg_paths.push(alt_path);
            }
        }
        for cfg_path in cfg_paths {
            let Ok(raw) = fs::read_to_string(&cfg_path) else {
                continue;
            };
            let lookup_name = spec
                .name
                .rsplit_once('/')
                .map(|(_, bare)| bare)
                .unwrap_or(&spec.name);
            let Ok(Some(disk_spec)) = read_mcp_spec(dialect, &raw, lookup_name) else {
                continue;
            };
            match (&mut spec.transport, disk_spec.transport) {
                (
                    CanonicalMcpTransport::Stdio { env, .. },
                    CanonicalMcpTransport::Stdio { env: disk_env, .. },
                ) => {
                    for (k, v) in env.iter_mut() {
                        if v == MCP_REDACTED_PLACEHOLDER {
                            if let Some(real) = disk_env.get(k) {
                                *v = real.clone();
                            }
                        }
                    }
                }
                (
                    CanonicalMcpTransport::Http { url, headers },
                    CanonicalMcpTransport::Http {
                        url: disk_url,
                        headers: disk_headers,
                    },
                ) => {
                    for (k, v) in headers.iter_mut() {
                        if v == MCP_REDACTED_PLACEHOLDER {
                            if let Some(real) = disk_headers.get(k) {
                                *v = real.clone();
                            }
                        }
                    }
                    if url_needs_hydration(url)
                        && (*url == MCP_REDACTED_PLACEHOLDER || redact_text(&disk_url) == *url)
                    {
                        *url = disk_url;
                    }
                }
                _ => {}
            }
            if !still_needs_hydration(&spec) {
                return spec;
            }
        }
    }

    spec
}

struct McpEntryInput<'a> {
    agent: &'a AgentRule,
    server_name: String,
    command: Option<String>,
    args: Vec<String>,
    url: Option<String>,
    enabled: bool,
    env_map: &'a HashMap<String, String>,
    headers_map: &'a HashMap<String, String>,
    config_path: &'a Path,
}

fn build_spec_from_input(
    server_name: &str,
    command: &Option<String>,
    args: &[String],
    url: &Option<String>,
    enabled: bool,
    env_map: &HashMap<String, String>,
    headers_map: &HashMap<String, String>,
) -> Option<CanonicalMcpSpec> {
    if let Some(cmd) = command {
        let env_bt = env_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        return Some(redact_mcp_spec_secrets(CanonicalMcpSpec {
            name: server_name.to_string(),
            transport: CanonicalMcpTransport::Stdio {
                command: cmd.clone(),
                args: args.to_vec(),
                env: env_bt,
            },
            enabled,
        }));
    }
    if let Some(u) = url {
        let hdr_bt = headers_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        return Some(redact_mcp_spec_secrets(CanonicalMcpSpec {
            name: server_name.to_string(),
            transport: CanonicalMcpTransport::Http {
                url: u.clone(),
                headers: hdr_bt,
            },
            enabled,
        }));
    }
    None
}

fn evaluate_mcp_entry(input: McpEntryInput<'_>, local_check: &LocalProxyCheck) -> McpServerHealth {
    let McpEntryInput {
        agent,
        server_name,
        command,
        args,
        url,
        enabled,
        env_map,
        headers_map,
        config_path,
    } = input;
    let spec = build_spec_from_input(
        &server_name,
        &command,
        &args,
        &url,
        enabled,
        env_map,
        headers_map,
    );
    if enabled {
        for (k, v) in env_map {
            if v.trim().is_empty() {
                if is_sensitive_key_name(k) {
                    return McpServerHealth {
                        agent_id: agent.id.clone(),
                        agent_name: agent.display_name.clone(),
                        server_name,
                        command_or_url: command.or(url).unwrap_or_default(),
                        enabled,
                        status: McpHealthStatus::MissingEnv,
                        detail: format!("环境变量 {k} 值为空"),
                        config_path: config_path.to_path_buf(),
                        spec,
                    };
                }
                continue;
            }
            if let Some(var_ref) = v.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
                let (var_name, default_val) = match var_ref.split_once(":-") {
                    Some((name, def)) => (name.trim(), Some(def)),
                    None => (var_ref.trim(), None),
                };
                let has_non_empty_default = default_val.is_some_and(|d| !d.trim().is_empty());
                if !has_non_empty_default
                    && std::env::var(var_name)
                        .unwrap_or_default()
                        .trim()
                        .is_empty()
                {
                    return McpServerHealth {
                        agent_id: agent.id.clone(),
                        agent_name: agent.display_name.clone(),
                        server_name,
                        command_or_url: command.or(url).unwrap_or_default(),
                        enabled,
                        status: McpHealthStatus::MissingEnv,
                        detail: format!("引用环境变量 ${{{var_name}}} 未在当前环境中设置"),
                        config_path: config_path.to_path_buf(),
                        spec,
                    };
                }
            }
        }
    }

    if let Some(ref u) = url {
        if enabled
            && is_local_url(u)
            && (local_check.system_proxy_enabled || !local_check.active_local_ports.is_empty())
            && !local_check.no_proxy_has_loopback
        {
            return McpServerHealth {
                agent_id: agent.id.clone(),
                agent_name: agent.display_name.clone(),
                server_name,
                command_or_url: u.clone(),
                enabled,
                status: McpHealthStatus::LocalProxyRisk,
                detail: "本地 URL 型 MCP 在缺少 NO_PROXY=localhost,127.0.0.1 时可能被代理劫持"
                    .to_string(),
                config_path: config_path.to_path_buf(),
                spec,
            };
        }
        return McpServerHealth {
            agent_id: agent.id.clone(),
            agent_name: agent.display_name.clone(),
            server_name,
            command_or_url: u.clone(),
            enabled,
            status: McpHealthStatus::Healthy,
            detail: "URL 型 MCP 配置正常".to_string(),
            config_path: config_path.to_path_buf(),
            spec,
        };
    }

    if let Some(ref cmd) = command {
        if enabled && !check_command_exists(cmd) {
            return McpServerHealth {
                agent_id: agent.id.clone(),
                agent_name: agent.display_name.clone(),
                server_name,
                command_or_url: cmd.clone(),
                enabled,
                status: McpHealthStatus::BrokenCommand,
                detail: format!("找不到可执行命令: {cmd}"),
                config_path: config_path.to_path_buf(),
                spec,
            };
        }
        return McpServerHealth {
            agent_id: agent.id.clone(),
            agent_name: agent.display_name.clone(),
            server_name,
            command_or_url: cmd.clone(),
            enabled,
            status: McpHealthStatus::Healthy,
            detail: "命令可执行文件已就绪".to_string(),
            config_path: config_path.to_path_buf(),
            spec,
        };
    }

    McpServerHealth {
        agent_id: agent.id.clone(),
        agent_name: agent.display_name.clone(),
        server_name,
        command_or_url: String::new(),
        enabled,
        status: McpHealthStatus::ParseError,
        detail: "未声明 command 或 url".to_string(),
        config_path: config_path.to_path_buf(),
        spec,
    }
}

fn parse_json_mcp_object(
    agent: &AgentRule,
    obj: &serde_json::Map<String, serde_json::Value>,
    prefix: &str,
    config_path: &Path,
    local_check: &LocalProxyCheck,
    out: &mut Vec<McpServerHealth>,
) {
    for (name, val) in obj {
        let full_name = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let enabled = !val
            .get("disabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);

        let (command, args) = match val.get("command") {
            Some(serde_json::Value::String(s)) => {
                let extra_args = val
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                (Some(s.clone()), extra_args)
            }
            Some(serde_json::Value::Array(arr)) => {
                let mut iter = arr.iter().filter_map(|v| v.as_str().map(str::to_string));
                let cmd = iter.next();
                let rest: Vec<String> = iter.collect();
                (cmd, rest)
            }
            _ => (None, Vec::new()),
        };
        let url = val
            .get("url")
            .and_then(|v| v.as_str())
            .or_else(|| val.get("serverUrl").and_then(|v| v.as_str()))
            .map(|s| s.to_string());

        let mut env_map = HashMap::new();
        if let Some(env_obj) = val
            .get("env")
            .or_else(|| val.get("environment"))
            .and_then(|v| v.as_object())
        {
            for (k, v) in env_obj {
                if let Some(s) = v.as_str() {
                    env_map.insert(k.clone(), s.to_string());
                }
            }
        }
        let mut headers_map = HashMap::new();
        if let Some(hdr_obj) = val.get("headers").and_then(|v| v.as_object()) {
            for (k, v) in hdr_obj {
                if let Some(s) = v.as_str() {
                    headers_map.insert(k.clone(), s.to_string());
                }
            }
        }

        out.push(evaluate_mcp_entry(
            McpEntryInput {
                agent,
                server_name: full_name,
                command,
                args,
                url,
                enabled,
                env_map: &env_map,
                headers_map: &headers_map,
                config_path,
            },
            local_check,
        ));
    }
}

fn parse_json_or_jsonc_value(raw: &str) -> std::result::Result<serde_json::Value, String> {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(v) => Ok(v),
        Err(strict_err) => match jsonc_parser::parse_to_serde_value(raw, &Default::default()) {
            Ok(Some(v)) => Ok(v),
            _ => Err(strict_err.to_string()),
        },
    }
}

fn scan_agent_mcp_file(
    agent: &AgentRule,
    cfg_path: &Path,
    schema: &str,
    local_check: &LocalProxyCheck,
    out: &mut Vec<McpServerHealth>,
    out_errors: &mut Vec<McpConfigError>,
) {
    if !cfg_path.is_file() {
        return;
    }

    let Ok(content_raw) = fs::read_to_string(cfg_path) else {
        return;
    };
    let content = content_raw.strip_prefix('\u{feff}').unwrap_or(&content_raw);

    // 0 字节或纯空白文件视作未配置，绝不伪造 <config> 服务器条目
    if content.trim().is_empty() {
        return;
    }

    match schema {
        "claude_json" => match parse_json_or_jsonc_value(content) {
            Ok(root) => {
                if let Some(obj) = root.get("mcpServers").and_then(|v| v.as_object()) {
                    parse_json_mcp_object(agent, obj, "", cfg_path, local_check, out);
                }
                if let Some(projects) = root.get("projects").and_then(|v| v.as_object()) {
                    for (proj_path, proj_val) in projects {
                        if let Some(obj) = proj_val.get("mcpServers").and_then(|v| v.as_object()) {
                            let label = Path::new(proj_path)
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| "project".to_string());
                            parse_json_mcp_object(agent, obj, &label, cfg_path, local_check, out);
                        }
                    }
                }
            }
            Err(e) => out_errors.push(McpConfigError {
                agent_id: agent.id.clone(),
                agent_name: agent.display_name.clone(),
                config_path: cfg_path.to_path_buf(),
                detail: format!("JSON 解析失败: {e}"),
            }),
        },
        "standard_mcp_json" => match parse_json_or_jsonc_value(content) {
            Ok(root) => {
                if let Some(obj) = root.get("mcpServers").and_then(|v| v.as_object()) {
                    parse_json_mcp_object(agent, obj, "", cfg_path, local_check, out);
                }
            }
            Err(e) => out_errors.push(McpConfigError {
                agent_id: agent.id.clone(),
                agent_name: agent.display_name.clone(),
                config_path: cfg_path.to_path_buf(),
                detail: format!("JSON 解析失败: {e}"),
            }),
        },
        "opencode_jsonc" => {
            match jsonc_parser::parse_to_serde_value(content, &Default::default()) {
                Ok(Some(root)) => {
                    if let Some(mcp_obj) = root
                        .get("mcp")
                        .or_else(|| root.get("mcpServers"))
                        .and_then(|v| v.as_object())
                    {
                        if let Some(servers_obj) =
                            mcp_obj.get("servers").and_then(|v| v.as_object())
                        {
                            parse_json_mcp_object(
                                agent,
                                servers_obj,
                                "",
                                cfg_path,
                                local_check,
                                out,
                            );
                        } else {
                            parse_json_mcp_object(agent, mcp_obj, "", cfg_path, local_check, out);
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => out_errors.push(McpConfigError {
                    agent_id: agent.id.clone(),
                    agent_name: agent.display_name.clone(),
                    config_path: cfg_path.to_path_buf(),
                    detail: format!("JSONC 解析失败: {e}"),
                }),
            }
        }
        "codex_toml" => match toml::from_str::<toml::Value>(content) {
            Ok(root) => {
                if let Some(tbl) = root.get("mcp_servers").and_then(|v| v.as_table()) {
                    for (name, val) in tbl {
                        let enabled = val.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                        let command = val
                            .get("command")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                        let args = val
                            .get("args")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let url = val
                            .get("url")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                        let mut env_map = HashMap::new();
                        if let Some(env_tbl) = val.get("env").and_then(|v| v.as_table()) {
                            for (k, v) in env_tbl {
                                if let Some(s) = v.as_str() {
                                    env_map.insert(k.clone(), s.to_string());
                                }
                            }
                        }
                        let mut headers_map = HashMap::new();
                        if let Some(hdr_tbl) = val
                            .get("http_headers")
                            .or_else(|| val.get("headers"))
                            .and_then(|v| v.as_table())
                        {
                            for (k, v) in hdr_tbl {
                                if let Some(s) = v.as_str() {
                                    headers_map.insert(k.clone(), s.to_string());
                                }
                            }
                        }
                        out.push(evaluate_mcp_entry(
                            McpEntryInput {
                                agent,
                                server_name: name.clone(),
                                command,
                                args,
                                url,
                                enabled,
                                env_map: &env_map,
                                headers_map: &headers_map,
                                config_path: cfg_path,
                            },
                            local_check,
                        ));
                    }
                }
            }
            Err(e) => out_errors.push(McpConfigError {
                agent_id: agent.id.clone(),
                agent_name: agent.display_name.clone(),
                config_path: cfg_path.to_path_buf(),
                detail: format!("TOML 解析失败: {e}"),
            }),
        },
        _ => {}
    }
}

fn scan_agent_mcp(
    agent: &AgentRule,
    local_check: &LocalProxyCheck,
    out: &mut Vec<McpServerHealth>,
    out_errors: &mut Vec<McpConfigError>,
) {
    let Some(schema) = agent.mcp_schema.as_deref() else {
        return;
    };
    let Some(mut cfg_path) = agent.effective_mcp_config() else {
        return;
    };
    if schema == "opencode_jsonc" && !cfg_path.is_file() {
        if let Some(parent) = cfg_path.parent() {
            let alt_jsonc = parent.join("opencode.jsonc");
            if alt_jsonc.is_file() {
                cfg_path = alt_jsonc;
            }
        }
    }
    scan_agent_mcp_file(agent, &cfg_path, schema, local_check, out, out_errors);

    // Antigravity 同时兼容 IDE 目录 ~/.gemini/antigravity/mcp_config.json 与 CLI/Magpie 目录 ~/.gemini/config/mcp_config.json
    if agent.id == "antigravity" {
        let alt_raw = if cfg!(windows) {
            r"%USERPROFILE%\.gemini\antigravity\mcp_config.json"
        } else {
            "~/.gemini/antigravity/mcp_config.json"
        };
        let alt_path = expand_path_vars(alt_raw);
        if alt_path != cfg_path {
            scan_agent_mcp_file(agent, &alt_path, schema, local_check, out, out_errors);
        }
    }
}

fn validate_skill_frontmatter(skill_dir: &Path) -> (bool, Option<String>, String) {
    let skill_md = skill_dir.join("SKILL.md");
    let Ok(raw) = fs::read_to_string(&skill_md) else {
        return (false, None, "缺少 SKILL.md 或无法读取".to_string());
    };

    // 若 skill_dir 本身是符号链接 / NTFS Junction，解析规范真实目录以正确计算目录内容 SHA-256
    let real_dir = fs::canonicalize(skill_dir).unwrap_or_else(|_| skill_dir.to_path_buf());
    // 使用确定性目录内容指纹（忽略 .git / .DS_Store / __pycache__）
    let sha = compute_dir_content_sha256(&real_dir);

    let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let normalized = cleaned.replace("\r\n", "\n");
    let mut lines = normalized.lines().skip_while(|l| l.trim().is_empty());
    if lines.next().map(|l| l.trim()) != Some("---") {
        return (
            false,
            sha,
            "SKILL.md 缺少 YAML Frontmatter 起始分隔符 ---".to_string(),
        );
    }
    let mut yaml_lines = Vec::new();
    let mut closed = false;
    for line in lines {
        if line.trim() == "---" {
            closed = true;
            break;
        }
        yaml_lines.push(line);
    }
    if !closed {
        return (
            false,
            sha,
            "SKILL.md 缺少 YAML Frontmatter 结束分隔符 ---".to_string(),
        );
    }

    let yaml_block = yaml_lines.join("\n");
    match serde_yml::from_str::<serde_yml::Value>(&yaml_block) {
        Ok(val) => {
            let has_name = val
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let has_desc = val
                .get("description")
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);

            if !has_name || !has_desc {
                (
                    false,
                    sha,
                    "Frontmatter 缺少必填字段 name 或 description".to_string(),
                )
            } else {
                (true, sha, "SKILL.md 校验通过".to_string())
            }
        }
        Err(e) => (false, sha, format!("Frontmatter YAML 语法错误: {e}")),
    }
}

pub fn scan_custom_skills_dir(dir: &Path) -> Vec<SkillHealth> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return out;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    let platform = current_platform();
    for entry_res in entries.flatten() {
        let path = entry_res.path();
        let Ok(sym_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let target_path = platform.read_skill_link_target(&path);
        let is_link = sym_meta.file_type().is_symlink() || target_path.is_some();
        if !(sym_meta.is_dir() || is_link) {
            continue;
        }
        if is_link && path.exists() && !path.is_dir() {
            continue;
        }
        let skill_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if skill_name.starts_with('.') {
            continue;
        }
        if is_link && !path.exists() {
            out.push(SkillHealth {
                agent_id: "custom_dir".to_string(),
                agent_name: "自定义目录".to_string(),
                skill_name,
                path,
                is_link: true,
                broken_link: true,
                frontmatter_valid: false,
                content_sha256: None,
                version_drifted: false,
                detail: "符号链接/Junction 已断链（目标目录不存在）".to_string(),
                target_path,
                read_only: false,
                read_only_reason: None,
            });
            continue;
        }
        let (frontmatter_valid, content_sha256, detail) = validate_skill_frontmatter(&path);
        out.push(SkillHealth {
            agent_id: "custom_dir".to_string(),
            agent_name: "自定义目录".to_string(),
            skill_name,
            path,
            is_link,
            broken_link: false,
            frontmatter_valid,
            content_sha256,
            version_drifted: false,
            detail,
            target_path,
            read_only: false,
            read_only_reason: None,
        });
    }
    out
}

pub fn scan_shared_skills(shared_dir: Option<&Path>) -> Vec<SharedSkillEntry> {
    let dir = shared_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(default_shared_skills_dir);
    let mut out = Vec::new();
    if !dir.is_dir() {
        return out;
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return out;
    };
    for entry_res in entries.flatten() {
        let path = entry_res.path();
        if !path.is_dir() {
            continue;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if name.starts_with('.') {
            continue;
        }
        let (frontmatter_valid, content_sha256, detail) = validate_skill_frontmatter(&path);
        out.push(SharedSkillEntry {
            name,
            path,
            frontmatter_valid,
            content_sha256,
            detail,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn scan_skills_subdir(
    agent: &AgentRule,
    dir: &Path,
    builtin_system: bool,
    non_default_reason: Option<&str>,
    platform: &dyn PlatformAdapter,
    seen_paths: &mut HashSet<std::path::PathBuf>,
    out: &mut Vec<SkillHealth>,
) {
    if !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry_res in entries.flatten() {
        let path = entry_res.path();
        if !seen_paths.insert(path.clone()) {
            continue;
        }
        let Ok(sym_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let target_path = platform.read_skill_link_target(&path);
        let is_link = sym_meta.file_type().is_symlink() || target_path.is_some();
        let is_dir_or_link = sym_meta.is_dir() || is_link;
        if !is_dir_or_link {
            continue;
        }
        if is_link && path.exists() && !path.is_dir() {
            continue;
        }

        let skill_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if skill_name == ".system" && !builtin_system && !is_link {
            // 扫描 Codex 等工具的 .system 内置技能目录（严格只读）
            scan_skills_subdir(
                agent,
                &path,
                true,
                non_default_reason,
                platform,
                seen_paths,
                out,
            );
            continue;
        }
        if skill_name.starts_with('.') {
            continue;
        }

        let (read_only, read_only_reason) = if builtin_system {
            (true, Some("内置技能（.system），仅只读展示".to_string()))
        } else if let Some(reason) = non_default_reason {
            (true, Some(reason.to_string()))
        } else {
            (false, None)
        };

        if is_link && !path.exists() {
            let detail = if builtin_system {
                "内置技能（.system）· 符号链接/Junction 已断链（目标目录不存在）".to_string()
            } else if non_default_reason.is_some() {
                "非默认目录（只读）· 符号链接/Junction 已断链（目标目录不存在）".to_string()
            } else {
                "符号链接/Junction 已断链（目标目录不存在）".to_string()
            };
            out.push(SkillHealth {
                agent_id: agent.id.clone(),
                agent_name: agent.display_name.clone(),
                skill_name,
                path,
                is_link: true,
                broken_link: true,
                frontmatter_valid: false,
                content_sha256: None,
                version_drifted: false,
                detail,
                target_path,
                read_only,
                read_only_reason,
            });
            continue;
        }

        let (frontmatter_valid, content_sha256, raw_detail) = validate_skill_frontmatter(&path);
        let detail = if builtin_system {
            format!("内置技能（.system）· {raw_detail}")
        } else if non_default_reason.is_some() {
            format!("非默认目录（只读）· {raw_detail}")
        } else {
            raw_detail
        };

        out.push(SkillHealth {
            agent_id: agent.id.clone(),
            agent_name: agent.display_name.clone(),
            skill_name,
            path,
            is_link,
            broken_link: false,
            frontmatter_valid,
            content_sha256,
            version_drifted: false,
            detail,
            target_path,
            read_only,
            read_only_reason,
        });
    }
}

fn scan_agent_skills(
    agent: &AgentRule,
    platform: &dyn PlatformAdapter,
    out: &mut Vec<SkillHealth>,
) {
    let Some(skills_dir) = agent.effective_skills_dir() else {
        return;
    };
    let mut seen_paths = HashSet::new();
    scan_skills_subdir(
        agent,
        &skills_dir,
        false,
        None,
        platform,
        &mut seen_paths,
        out,
    );

    // Antigravity 同时兼容 ~/.gemini/antigravity/skills 与 ~/.gemini/antigravity/global_skills
    // global_skills 属非默认目录，明确标记为只读以防止误对默认 skills/<name> 执行 link/unlink/unify
    if agent.id == "antigravity" {
        let global_skills = expand_path_vars(if cfg!(windows) {
            r"%USERPROFILE%\.gemini\antigravity\global_skills"
        } else {
            "~/.gemini/antigravity/global_skills"
        });
        if global_skills != skills_dir {
            scan_skills_subdir(
                agent,
                &global_skills,
                false,
                Some("非默认技能目录（global_skills），暂仅只读展示"),
                platform,
                &mut seen_paths,
                out,
            );
        }
    }
}

pub fn scan_mcp_and_skills(
    rules: &AgentsRuleSet,
    local_check: &LocalProxyCheck,
    platform: &dyn PlatformAdapter,
) -> (McpSkillReport, Vec<Finding>) {
    let mut mcp_servers = Vec::new();
    let mut config_errors = Vec::new();
    let mut skills = Vec::new();

    for agent in &rules.agent {
        scan_agent_mcp(agent, local_check, &mut mcp_servers, &mut config_errors);
        scan_agent_skills(agent, platform, &mut skills);
    }

    // 跨 Agent 同名 Skill 哈希漂移检测
    let mut hashes_by_skill: HashMap<String, HashSet<String>> = HashMap::new();
    for sk in &skills {
        if let Some(ref sha) = sk.content_sha256 {
            hashes_by_skill
                .entry(sk.skill_name.clone())
                .or_default()
                .insert(sha.clone());
        }
    }
    for sk in &mut skills {
        if let Some(set) = hashes_by_skill.get(&sk.skill_name) {
            if set.len() > 1 {
                sk.version_drifted = true;
            }
        }
    }

    let mut findings = Vec::new();

    let broken_mcps: Vec<&McpServerHealth> = mcp_servers
        .iter()
        .filter(|m| m.status != McpHealthStatus::Healthy)
        .collect();
    if !broken_mcps.is_empty() {
        let broken_cmd_cnt = broken_mcps
            .iter()
            .filter(|m| m.status == McpHealthStatus::BrokenCommand)
            .count();
        let missing_env_cnt = broken_mcps
            .iter()
            .filter(|m| m.status == McpHealthStatus::MissingEnv)
            .count();
        let proxy_risk_cnt = broken_mcps
            .iter()
            .filter(|m| m.status == McpHealthStatus::LocalProxyRisk)
            .count();
        let parse_err_cnt = broken_mcps
            .iter()
            .filter(|m| m.status == McpHealthStatus::ParseError)
            .count();
        let mut reason_parts = Vec::new();
        if broken_cmd_cnt > 0 {
            reason_parts.push(format!("{broken_cmd_cnt} 项启动命令在本地不存在"));
        }
        if missing_env_cnt > 0 {
            reason_parts.push(format!("{missing_env_cnt} 项缺少必需环境变量"));
        }
        if proxy_risk_cnt > 0 {
            reason_parts.push(format!("{proxy_risk_cnt} 项本地连接可能被代理拦截"));
        }
        if parse_err_cnt > 0 {
            reason_parts.push(format!("{parse_err_cnt} 项配置格式存在问题"));
        }
        let has_blocker = broken_cmd_cnt > 0 || parse_err_cnt > 0;
        let affected: Vec<String> = broken_mcps
            .iter()
            .map(|m| m.agent_name.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        findings.push(Finding {
            id: "finding_mcp_issues".to_string(),
            rule_code: "MCP_HEALTH_ISSUES".to_string(),
            severity: if has_blocker {
                Severity::Warning
            } else {
                Severity::Info
            },
            confidence: Confidence::Confirmed,
            title: format!("{} 个 MCP Server 配置存在运行异常", broken_mcps.len()),
            explanation: format!(
                "具体原因：{}。请前往「MCP / Skills」查看对应配置详情并修复。",
                reason_parts.join("；")
            ),
            affected_tools: affected,
            evidences: vec![Evidence {
                source: "scanner:mcp".to_string(),
                summary: format!(
                    "异常服务：{}",
                    broken_mcps
                        .iter()
                        .take(4)
                        .map(|m| format!("{} / {}", m.agent_name, m.server_name))
                        .collect::<Vec<_>>()
                        .join("、")
                ),
                raw_detail: broken_mcps
                    .iter()
                    .map(|m| {
                        format!(
                            "[{}] {}：{}（配置文件：{}）",
                            m.agent_name,
                            m.server_name,
                            m.detail,
                            m.config_path.display()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    let drifted_or_broken_skills: Vec<&SkillHealth> = skills
        .iter()
        .filter(|s| s.broken_link || !s.frontmatter_valid || s.version_drifted)
        .collect();
    if !drifted_or_broken_skills.is_empty() {
        let broken_cnt = drifted_or_broken_skills
            .iter()
            .filter(|s| s.broken_link)
            .count();
        let front_cnt = drifted_or_broken_skills
            .iter()
            .filter(|s| !s.frontmatter_valid)
            .count();
        let drift_cnt = drifted_or_broken_skills
            .iter()
            .filter(|s| s.version_drifted)
            .count();
        let mut parts = Vec::new();
        if broken_cnt > 0 {
            parts.push(format!("{broken_cnt} 处软链接指向的目标目录已丢失"));
        }
        if front_cnt > 0 {
            parts.push(format!("{front_cnt} 处 SKILL.md 头部元数据不完整"));
        }
        if drift_cnt > 0 {
            parts.push(format!("{drift_cnt} 处同名 Skill 在多个工具间内容不一致"));
        }
        findings.push(Finding {
            id: "finding_skill_issues".to_string(),
            rule_code: "SKILL_HEALTH_OR_DRIFT".to_string(),
            severity: if broken_cnt > 0 {
                Severity::Warning
            } else {
                Severity::Info
            },
            confidence: Confidence::Confirmed,
            title: format!("{} 处 Skill 存在同步或链接异常", drifted_or_broken_skills.len()),
            explanation: format!(
                "检测到 {}。在「MCP / Skills」中可通过共享中心使用免权限目录联接（Junction）实现多端实时同步。",
                parts.join("；")
            ),
            affected_tools: drifted_or_broken_skills
                .iter()
                .map(|s| s.agent_name.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect(),
            evidences: vec![Evidence {
                source: "scanner:skill".to_string(),
                summary: format!(
                    "涉及 Skill：{}",
                    drifted_or_broken_skills
                        .iter()
                        .take(5)
                        .map(|s| s.skill_name.clone())
                        .collect::<Vec<_>>()
                        .join("、")
                ),
                raw_detail: drifted_or_broken_skills
                    .iter()
                    .map(|s| {
                        format!(
                            "[{}] {}：{}（断链={}, 元数据有效={}, 版本漂移={}）",
                            s.agent_name,
                            s.skill_name,
                            s.detail,
                            if s.broken_link { "是" } else { "否" },
                            if s.frontmatter_valid { "是" } else { "否" },
                            if s.version_drifted { "是" } else { "否" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    if !config_errors.is_empty() {
        findings.push(Finding {
            id: "finding_mcp_config_parse_errors".to_string(),
            rule_code: "MCP_CONFIG_PARSE_ERROR".to_string(),
            severity: Severity::Warning,
            confidence: Confidence::Confirmed,
            title: format!("{} 份 Agent MCP 配置文件无法解析", config_errors.len()),
            explanation: "对应配置文件非空，但存在 JSON / JSONC / TOML 语法错误（常见于多余逗号、未闭合引号或括号）。修正确保格式有效后方可正常加载 MCP。".to_string(),
            affected_tools: config_errors.iter().map(|e| e.agent_name.clone()).collect(),
            evidences: vec![Evidence {
                source: "scanner:mcp_config".to_string(),
                summary: config_errors
                    .iter()
                    .map(|e| format!("{}：{}", e.agent_name, e.detail))
                    .collect::<Vec<_>>()
                    .join("；"),
                raw_detail: config_errors
                    .iter()
                    .map(|e| format!("[{}] {} -> {}", e.agent_name, e.config_path.display(), e.detail))
                    .collect::<Vec<_>>()
                    .join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    (
        McpSkillReport {
            mcp_servers,
            skills,
            config_errors,
        },
        findings,
    )
}
