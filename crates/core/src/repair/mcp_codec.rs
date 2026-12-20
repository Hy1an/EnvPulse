use crate::doctor::redact::redact_text;
use crate::model::{CanonicalMcpSpec, CanonicalMcpTransport};
use anyhow::{Context, Result};
use jsonc_parser::cst::{CstInputValue, CstObject, CstRootNode};
use jsonc_parser::ParseOptions;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use toml_edit::{Array, DocumentMut, Item, Table, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpDialect {
    StandardJson,
    ClaudeJson,
    CodexToml,
    OpenCodeJsonc,
}

impl McpDialect {
    pub fn from_schema(schema: &str) -> Option<Self> {
        match schema {
            "standard_mcp_json" => Some(Self::StandardJson),
            "claude_json" => Some(Self::ClaudeJson),
            "codex_toml" => Some(Self::CodexToml),
            "opencode_jsonc" => Some(Self::OpenCodeJsonc),
            _ => None,
        }
    }
}

static SENSITIVE_JSON_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)("(?:[^"\\]*(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL|COOKIE)[^"\\]*)"\s*:\s*")((?:\\.|[^"\\])+)(")"#)
        .ok()
});

static SENSITIVE_TOML_DQ_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?im)((?:^|[{,\s])[A-Za-z0-9_.-]*(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL|COOKIE)[A-Za-z0-9_.-]*\s*=\s*")((?:\\.|[^"\\])+)(")"#)
        .ok()
});

static SENSITIVE_TOML_SQ_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?im)((?:^|[{,\s])[A-Za-z0-9_.-]*(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL|COOKIE)[A-Za-z0-9_.-]*\s*=\s*')([^']+)(')"#)
        .ok()
});

/// 预览 Diff 专用脱敏：隐藏包含 KEY / TOKEN / SECRET / PASSWORD / AUTH / COOKIE 的敏感键值及常见凭据，本地写入保留原值
pub fn redact_sensitive_diff(text: &str) -> String {
    let pass1 = match SENSITIVE_JSON_LINE.as_ref() {
        Some(re) => re.replace_all(text, "${1}[REDACTED]${3}").into_owned(),
        None => text.to_string(),
    };
    let pass2 = match SENSITIVE_TOML_DQ_LINE.as_ref() {
        Some(re) => re.replace_all(&pass1, "${1}[REDACTED]${3}").into_owned(),
        None => pass1,
    };
    let pass3 = match SENSITIVE_TOML_SQ_LINE.as_ref() {
        Some(re) => re.replace_all(&pass2, "${1}[REDACTED]${3}").into_owned(),
        None => pass2,
    };
    redact_text(&pass3)
}

/// `jsonc-parser` 0.26 `CstStringLit::new_escaped` 仅将 `"` 转义为 `\"`，未转义 `\` 与控制字符。
/// 因此在构造 CST 字符串/属性键前，必须先将 `\` 与控制字符转义，并刻意保留 `"` 交由其内部转义。
pub(crate) fn escape_for_cst_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            other => out.push(other),
        }
    }
    out
}

fn split_utf8_bom(content: &str) -> (bool, &str) {
    if let Some(stripped) = content.strip_prefix('\u{feff}') {
        (true, stripped)
    } else {
        (false, content)
    }
}

fn restore_utf8_bom(had_bom: bool, text: String) -> String {
    if had_bom && !text.starts_with('\u{feff}') {
        format!("\u{feff}{text}")
    } else {
        text
    }
}

fn ensure_root_object(root: &CstRootNode) -> Result<CstObject> {
    if let Some(obj) = root.object_value() {
        return Ok(obj);
    }
    if root.value().is_some() {
        anyhow::bail!("配置文件根节点不是 JSON 对象");
    }
    Ok(root.object_value_or_set())
}

fn ensure_child_object(parent: &CstObject, key: &str) -> Result<CstObject> {
    match parent.get(key) {
        Some(prop) => prop
            .object_value()
            .with_context(|| format!("字段 '{key}' 存在但不是有效的 JSON 对象")),
        None => Ok(parent.object_value_or_set(key)),
    }
}

fn cst_str(s: &str) -> CstInputValue {
    CstInputValue::String(escape_for_cst_string(s))
}

fn set_or_append_cst_prop(obj: &CstObject, key: &str, val: CstInputValue) {
    if let Some(p) = obj.get(key) {
        p.set_value(val);
    } else {
        obj.append(&escape_for_cst_string(key), val);
    }
}

fn remove_cst_prop(obj: &CstObject, key: &str) {
    if let Some(p) = obj.get(key) {
        p.remove();
    }
}

fn sync_cst_string_map(parent: &CstObject, key: &str, map: &BTreeMap<String, String>) {
    if map.is_empty() {
        remove_cst_prop(parent, key);
        return;
    }
    if let Some(existing_map) = parent.get(key).and_then(|p| p.object_value()) {
        let to_remove: Vec<String> = existing_map
            .properties()
            .into_iter()
            .filter_map(|prop| {
                let prop_name = prop.name()?.decoded_value().ok()?;
                if !map.contains_key(&prop_name) {
                    Some(prop_name)
                } else {
                    None
                }
            })
            .collect();
        for rk in to_remove {
            if let Some(p) = existing_map.get(&rk) {
                p.remove();
            }
        }
        for (k, v) in map {
            set_or_append_cst_prop(&existing_map, k, cst_str(v));
        }
    } else {
        let fields = map
            .iter()
            .map(|(k, v)| (escape_for_cst_string(k), cst_str(v)))
            .collect();
        set_or_append_cst_prop(parent, key, CstInputValue::Object(fields));
    }
}

fn upsert_standard_json_server_in_place(obj: &CstObject, spec: &CanonicalMcpSpec) {
    match &spec.transport {
        CanonicalMcpTransport::Stdio { command, args, env } => {
            remove_cst_prop(obj, "url");
            remove_cst_prop(obj, "headers");
            set_or_append_cst_prop(obj, "command", cst_str(command));
            if args.is_empty() {
                remove_cst_prop(obj, "args");
            } else {
                set_or_append_cst_prop(
                    obj,
                    "args",
                    CstInputValue::Array(args.iter().map(|a| cst_str(a)).collect()),
                );
            }
            sync_cst_string_map(obj, "env", env);
        }
        CanonicalMcpTransport::Http { url, headers } => {
            remove_cst_prop(obj, "command");
            remove_cst_prop(obj, "args");
            remove_cst_prop(obj, "env");
            set_or_append_cst_prop(obj, "url", cst_str(url));
            sync_cst_string_map(obj, "headers", headers);
        }
    }
    if spec.enabled {
        remove_cst_prop(obj, "disabled");
        if obj.get("enabled").is_some() {
            set_or_append_cst_prop(obj, "enabled", CstInputValue::Bool(true));
        }
    } else {
        set_or_append_cst_prop(obj, "disabled", CstInputValue::Bool(true));
        if obj.get("enabled").is_some() {
            set_or_append_cst_prop(obj, "enabled", CstInputValue::Bool(false));
        }
    }
}

fn upsert_opencode_server_in_place(obj: &CstObject, spec: &CanonicalMcpSpec) {
    match &spec.transport {
        CanonicalMcpTransport::Stdio { command, args, env } => {
            remove_cst_prop(obj, "url");
            remove_cst_prop(obj, "headers");
            remove_cst_prop(obj, "args");
            set_or_append_cst_prop(obj, "type", cst_str("local"));
            let mut cmd_arr = vec![cst_str(command)];
            for a in args {
                cmd_arr.push(cst_str(a));
            }
            set_or_append_cst_prop(obj, "command", CstInputValue::Array(cmd_arr));
            let env_key = if obj.get("environment").is_some() || obj.get("env").is_none() {
                remove_cst_prop(obj, "env");
                "environment"
            } else {
                "env"
            };
            sync_cst_string_map(obj, env_key, env);
        }
        CanonicalMcpTransport::Http { url, headers } => {
            remove_cst_prop(obj, "command");
            remove_cst_prop(obj, "args");
            remove_cst_prop(obj, "environment");
            remove_cst_prop(obj, "env");
            set_or_append_cst_prop(obj, "type", cst_str("remote"));
            set_or_append_cst_prop(obj, "url", cst_str(url));
            sync_cst_string_map(obj, "headers", headers);
        }
    }
    set_or_append_cst_prop(obj, "enabled", CstInputValue::Bool(spec.enabled));
}

fn spec_to_cst_value(spec: &CanonicalMcpSpec, dialect: McpDialect) -> CstInputValue {
    let mut fields: Vec<(String, CstInputValue)> = Vec::new();
    match &spec.transport {
        CanonicalMcpTransport::Stdio { command, args, env } => match dialect {
            McpDialect::OpenCodeJsonc => {
                let mut cmd_arr = vec![cst_str(command)];
                for a in args {
                    cmd_arr.push(cst_str(a));
                }
                fields.push(("type".to_string(), cst_str("local")));
                fields.push(("command".to_string(), CstInputValue::Array(cmd_arr)));
                if !env.is_empty() {
                    let env_fields = env
                        .iter()
                        .map(|(k, v)| (escape_for_cst_string(k), cst_str(v)))
                        .collect();
                    fields.push(("environment".to_string(), CstInputValue::Object(env_fields)));
                }
                fields.push(("enabled".to_string(), CstInputValue::Bool(spec.enabled)));
            }
            _ => {
                fields.push(("command".to_string(), cst_str(command)));
                if !args.is_empty() {
                    fields.push((
                        "args".to_string(),
                        CstInputValue::Array(args.iter().map(|a| cst_str(a)).collect()),
                    ));
                }
                if !env.is_empty() {
                    let env_fields = env
                        .iter()
                        .map(|(k, v)| (escape_for_cst_string(k), cst_str(v)))
                        .collect();
                    fields.push(("env".to_string(), CstInputValue::Object(env_fields)));
                }
                if !spec.enabled {
                    fields.push(("disabled".to_string(), CstInputValue::Bool(true)));
                }
            }
        },
        CanonicalMcpTransport::Http { url, headers } => match dialect {
            McpDialect::OpenCodeJsonc => {
                fields.push(("type".to_string(), cst_str("remote")));
                fields.push(("url".to_string(), cst_str(url)));
                if !headers.is_empty() {
                    let h_fields = headers
                        .iter()
                        .map(|(k, v)| (escape_for_cst_string(k), cst_str(v)))
                        .collect();
                    fields.push(("headers".to_string(), CstInputValue::Object(h_fields)));
                }
                fields.push(("enabled".to_string(), CstInputValue::Bool(spec.enabled)));
            }
            _ => {
                fields.push(("url".to_string(), cst_str(url)));
                if !headers.is_empty() {
                    let h_fields = headers
                        .iter()
                        .map(|(k, v)| (escape_for_cst_string(k), cst_str(v)))
                        .collect();
                    fields.push(("headers".to_string(), CstInputValue::Object(h_fields)));
                }
                if !spec.enabled {
                    fields.push(("disabled".to_string(), CstInputValue::Bool(true)));
                }
            }
        },
    }
    CstInputValue::Object(fields)
}

pub fn validate_syntax(dialect: McpDialect, content: &str) -> Result<()> {
    let (_, body) = split_utf8_bom(content);
    match dialect {
        McpDialect::CodexToml => {
            body.parse::<DocumentMut>()
                .map_err(|e| anyhow::anyhow!("Codex TOML 语法损坏，已中止操作: {e}"))?;
        }
        McpDialect::StandardJson | McpDialect::ClaudeJson | McpDialect::OpenCodeJsonc => {
            CstRootNode::parse(body, &ParseOptions::default())
                .map_err(|e| anyhow::anyhow!("JSON/JSONC 语法损坏，已中止操作: {e}"))?;
        }
    }
    Ok(())
}

pub fn upsert_mcp(dialect: McpDialect, content: &str, spec: &CanonicalMcpSpec) -> Result<String> {
    let (had_bom, body) = split_utf8_bom(content);
    let base = if body.trim().is_empty() {
        match dialect {
            McpDialect::CodexToml => String::new(),
            _ => "{\n}".to_string(),
        }
    } else {
        body.to_string()
    };

    let next = match dialect {
        McpDialect::CodexToml => {
            let mut doc = base
                .parse::<DocumentMut>()
                .context("解析 Codex TOML 失败")?;

            if !doc.contains_key("mcp_servers") {
                let mut t = Table::new();
                t.set_implicit(true);
                doc["mcp_servers"] = Item::Table(t);
            }
            let is_inline = doc.get("mcp_servers").is_some_and(|v| v.is_inline_table());
            let servers = doc
                .get_mut("mcp_servers")
                .and_then(|v| v.as_table_like_mut())
                .context("Codex config.toml 中 mcp_servers 不是有效的 TOML Table")?;

            // 若已有同名表，优先就地更新核心字段，保留用户扩展字段（如 startup_timeout_sec / bearer_token_env_var）与注释
            let existing_is_inline = servers.get(&spec.name).is_some_and(|v| v.is_inline_table());
            if let Some(existing_entry) = servers
                .get_mut(&spec.name)
                .and_then(|v| v.as_table_like_mut())
            {
                let use_inline = is_inline || existing_is_inline;
                match &spec.transport {
                    CanonicalMcpTransport::Stdio { command, args, env } => {
                        existing_entry.remove("url");
                        existing_entry.remove("headers");
                        existing_entry.remove("http_headers");
                        existing_entry.insert("command", toml_edit::value(command.clone()));
                        let mut arr = Array::new();
                        for a in args {
                            arr.push(a.clone());
                        }
                        existing_entry.insert("args", Item::Value(Value::Array(arr)));
                        if env.is_empty() {
                            existing_entry.remove("env");
                        } else if let Some(env_tbl) = existing_entry
                            .get_mut("env")
                            .and_then(|v| v.as_table_like_mut())
                        {
                            env_tbl.clear();
                            for (k, v) in env {
                                env_tbl.insert(k, toml_edit::value(v.clone()));
                            }
                        } else {
                            let mut env_tbl = Table::new();
                            for (k, v) in env {
                                env_tbl[k] = toml_edit::value(v.clone());
                            }
                            if use_inline {
                                existing_entry.insert(
                                    "env",
                                    Item::Value(Value::InlineTable(env_tbl.into_inline_table())),
                                );
                            } else {
                                existing_entry.insert("env", Item::Table(env_tbl));
                            }
                        }
                    }
                    CanonicalMcpTransport::Http { url, headers } => {
                        existing_entry.remove("command");
                        existing_entry.remove("args");
                        existing_entry.remove("env");
                        existing_entry.insert("url", toml_edit::value(url.clone()));
                        let hdr_key = if existing_entry.contains_key("http_headers") {
                            "http_headers"
                        } else {
                            "headers"
                        };
                        if headers.is_empty() {
                            existing_entry.remove("headers");
                            existing_entry.remove("http_headers");
                        } else if let Some(h_tbl) = existing_entry
                            .get_mut(hdr_key)
                            .and_then(|v| v.as_table_like_mut())
                        {
                            h_tbl.clear();
                            for (k, v) in headers {
                                h_tbl.insert(k, toml_edit::value(v.clone()));
                            }
                        } else {
                            let mut h_tbl = Table::new();
                            for (k, v) in headers {
                                h_tbl[k] = toml_edit::value(v.clone());
                            }
                            if use_inline {
                                existing_entry.insert(
                                    hdr_key,
                                    Item::Value(Value::InlineTable(h_tbl.into_inline_table())),
                                );
                            } else {
                                existing_entry.insert(hdr_key, Item::Table(h_tbl));
                            }
                        }
                    }
                }
                existing_entry.insert("enabled", toml_edit::value(spec.enabled));
            } else {
                let mut entry = Table::new();
                match &spec.transport {
                    CanonicalMcpTransport::Stdio { command, args, env } => {
                        entry["command"] = toml_edit::value(command.clone());
                        let mut arr = Array::new();
                        for a in args {
                            arr.push(a.clone());
                        }
                        entry["args"] = Item::Value(Value::Array(arr));
                        if !env.is_empty() {
                            let mut env_tbl = Table::new();
                            for (k, v) in env {
                                env_tbl[k] = toml_edit::value(v.clone());
                            }
                            if is_inline {
                                entry["env"] =
                                    Item::Value(Value::InlineTable(env_tbl.into_inline_table()));
                            } else {
                                entry["env"] = Item::Table(env_tbl);
                            }
                        }
                    }
                    CanonicalMcpTransport::Http { url, headers } => {
                        entry["url"] = toml_edit::value(url.clone());
                        if !headers.is_empty() {
                            let mut h_tbl = Table::new();
                            for (k, v) in headers {
                                h_tbl[k] = toml_edit::value(v.clone());
                            }
                            if is_inline {
                                entry["headers"] =
                                    Item::Value(Value::InlineTable(h_tbl.into_inline_table()));
                            } else {
                                entry["headers"] = Item::Table(h_tbl);
                            }
                        }
                    }
                }
                entry["enabled"] = toml_edit::value(spec.enabled);
                if is_inline {
                    servers.insert(
                        &spec.name,
                        Item::Value(Value::InlineTable(entry.into_inline_table())),
                    );
                } else {
                    servers.insert(&spec.name, Item::Table(entry));
                }
            }
            doc.to_string()
        }
        McpDialect::StandardJson | McpDialect::ClaudeJson => {
            let root = CstRootNode::parse(&base, &ParseOptions::default())
                .map_err(|e| anyhow::anyhow!("解析 JSON/JSONC 失败: {e}"))?;
            let root_obj = ensure_root_object(&root)?;
            let servers = ensure_child_object(&root_obj, "mcpServers")?;
            if let Some(prop) = servers.get(&spec.name) {
                if let Some(existing_obj) = prop.object_value() {
                    upsert_standard_json_server_in_place(&existing_obj, spec);
                } else {
                    prop.set_value(spec_to_cst_value(spec, dialect));
                }
            } else {
                servers.append(
                    &escape_for_cst_string(&spec.name),
                    spec_to_cst_value(spec, dialect),
                );
            }
            root.to_string()
        }
        McpDialect::OpenCodeJsonc => {
            let root = CstRootNode::parse(&base, &ParseOptions::default())
                .map_err(|e| anyhow::anyhow!("解析 OpenCode JSONC 失败: {e}"))?;
            let root_obj = ensure_root_object(&root)?;
            let legacy_has_target = root_obj
                .get("mcpServers")
                .and_then(|p| p.object_value())
                .and_then(|obj| obj.get(&spec.name))
                .is_some();
            let mcp_has_target = root_obj
                .get("mcp")
                .and_then(|p| p.object_value())
                .is_some_and(|mcp_obj| {
                    if let Some(servers) = mcp_obj.get("servers").and_then(|p| p.object_value()) {
                        servers.get(&spec.name).is_some()
                    } else {
                        mcp_obj.get(&spec.name).is_some()
                    }
                });
            let use_legacy = !mcp_has_target
                && (legacy_has_target
                    || (root_obj.get("mcp").is_none() && root_obj.get("mcpServers").is_some()));
            let target_container = if use_legacy {
                ensure_child_object(&root_obj, "mcpServers")?
            } else {
                let mcp_obj = ensure_child_object(&root_obj, "mcp")?;
                if mcp_obj.get("servers").is_some() {
                    ensure_child_object(&mcp_obj, "servers")?
                } else {
                    mcp_obj
                }
            };
            if let Some(prop) = target_container.get(&spec.name) {
                if let Some(existing_obj) = prop.object_value() {
                    upsert_opencode_server_in_place(&existing_obj, spec);
                } else {
                    prop.set_value(spec_to_cst_value(spec, dialect));
                }
            } else {
                target_container.append(
                    &escape_for_cst_string(&spec.name),
                    spec_to_cst_value(spec, dialect),
                );
            }
            root.to_string()
        }
    };
    Ok(restore_utf8_bom(had_bom, next))
}

pub fn remove_mcp(dialect: McpDialect, content: &str, name: &str) -> Result<String> {
    let (had_bom, body) = split_utf8_bom(content);
    if body.trim().is_empty() {
        return Ok(content.to_string());
    }
    let next = match dialect {
        McpDialect::CodexToml => {
            let mut doc = body
                .parse::<DocumentMut>()
                .context("解析 Codex TOML 失败")?;
            if let Some(servers) = doc
                .get_mut("mcp_servers")
                .and_then(|v| v.as_table_like_mut())
            {
                servers.remove(name);
            }
            doc.to_string()
        }
        McpDialect::StandardJson | McpDialect::ClaudeJson => {
            let root = CstRootNode::parse(body, &ParseOptions::default())
                .map_err(|e| anyhow::anyhow!("解析 JSON/JSONC 失败: {e}"))?;
            if let Some(root_obj) = root.object_value() {
                if let Some(servers) = root_obj.get("mcpServers").and_then(|p| p.object_value()) {
                    if let Some(prop) = servers.get(name) {
                        prop.remove();
                    }
                }
            }
            root.to_string()
        }
        McpDialect::OpenCodeJsonc => {
            let root = CstRootNode::parse(body, &ParseOptions::default())
                .map_err(|e| anyhow::anyhow!("解析 OpenCode JSONC 失败: {e}"))?;
            if let Some(root_obj) = root.object_value() {
                if let Some(mcp_obj) = root_obj.get("mcp").and_then(|p| p.object_value()) {
                    if let Some(servers) = mcp_obj.get("servers").and_then(|p| p.object_value()) {
                        if let Some(prop) = servers.get(name) {
                            prop.remove();
                        }
                    } else if mcp_obj.get("servers").is_none() {
                        if let Some(prop) = mcp_obj.get(name) {
                            prop.remove();
                        }
                    }
                }
                if let Some(legacy_servers) =
                    root_obj.get("mcpServers").and_then(|p| p.object_value())
                {
                    if let Some(prop) = legacy_servers.get(name) {
                        prop.remove();
                    }
                }
            }
            root.to_string()
        }
    };
    Ok(restore_utf8_bom(had_bom, next))
}

pub fn patch_mcp_env(
    dialect: McpDialect,
    content: &str,
    name: &str,
    env_updates: &BTreeMap<String, String>,
) -> Result<String> {
    let (had_bom, body) = split_utf8_bom(content);
    let next = match dialect {
        McpDialect::CodexToml => {
            let mut doc = body
                .parse::<DocumentMut>()
                .context("解析 Codex TOML 失败")?;
            let servers = doc
                .get_mut("mcp_servers")
                .and_then(|v| v.as_table_like_mut())
                .context("找不到 mcp_servers 表")?;
            let is_inline = servers.get(name).is_some_and(|v| v.is_inline_table());
            let entry = servers
                .get_mut(name)
                .and_then(|v| v.as_table_like_mut())
                .with_context(|| format!("找不到 MCP Server: {name}"))?;
            if !entry.contains_key("env") {
                if is_inline {
                    entry.insert(
                        "env",
                        Item::Value(Value::InlineTable(toml_edit::InlineTable::new())),
                    );
                } else {
                    entry.insert("env", Item::Table(Table::new()));
                }
            }
            let env_tbl = entry
                .get_mut("env")
                .and_then(|v| v.as_table_like_mut())
                .context("env 字段不是 TOML Table")?;
            for (k, v) in env_updates {
                env_tbl.insert(k, toml_edit::value(v.clone()));
            }
            doc.to_string()
        }
        McpDialect::StandardJson | McpDialect::ClaudeJson => {
            let root = CstRootNode::parse(body, &ParseOptions::default())
                .map_err(|e| anyhow::anyhow!("解析 JSON/JSONC 失败: {e}"))?;
            let root_obj = root.object_value().context("根节点不是 JSON 对象")?;
            let servers = root_obj
                .get("mcpServers")
                .and_then(|p| p.object_value())
                .context("找不到 mcpServers 对象")?;
            let entry = servers
                .get(name)
                .and_then(|p| p.object_value())
                .with_context(|| format!("找不到 MCP Server: {name}"))?;
            let env_obj = ensure_child_object(&entry, "env")?;
            for (k, v) in env_updates {
                if let Some(p) = env_obj.get(k) {
                    p.set_value(cst_str(v));
                } else {
                    env_obj.append(&escape_for_cst_string(k), cst_str(v));
                }
            }
            root.to_string()
        }
        McpDialect::OpenCodeJsonc => {
            let root = CstRootNode::parse(body, &ParseOptions::default())
                .map_err(|e| anyhow::anyhow!("解析 OpenCode JSONC 失败: {e}"))?;
            let root_obj = root.object_value().context("根节点不是 JSON 对象")?;
            let entry = if let Some(mcp_obj) = root_obj.get("mcp").and_then(|p| p.object_value()) {
                let container = if mcp_obj.get("servers").is_some() {
                    mcp_obj
                        .get("servers")
                        .and_then(|p| p.object_value())
                        .context("字段 'servers' 存在但不是有效的 JSON 对象")?
                } else {
                    mcp_obj
                };
                container.get(name).and_then(|p| p.object_value())
            } else {
                None
            }
            .or_else(|| {
                root_obj
                    .get("mcpServers")
                    .and_then(|p| p.object_value())
                    .and_then(|c| c.get(name))
                    .and_then(|p| p.object_value())
            })
            .with_context(|| format!("找不到 MCP Server: {name}"))?;
            let env_key = if entry.get("environment").is_some() || entry.get("env").is_none() {
                "environment"
            } else {
                "env"
            };
            let env_obj = ensure_child_object(&entry, env_key)?;
            for (k, v) in env_updates {
                if let Some(p) = env_obj.get(k) {
                    p.set_value(cst_str(v));
                } else {
                    env_obj.append(&escape_for_cst_string(k), cst_str(v));
                }
            }
            root.to_string()
        }
    };
    Ok(restore_utf8_bom(had_bom, next))
}

pub fn read_mcp_spec(
    dialect: McpDialect,
    content: &str,
    name: &str,
) -> Result<Option<CanonicalMcpSpec>> {
    let (_, body) = split_utf8_bom(content);
    if body.trim().is_empty() {
        return Ok(None);
    }
    match dialect {
        McpDialect::CodexToml => {
            let val: toml::Value = toml::from_str(body)?;
            let Some(entry) = val
                .get("mcp_servers")
                .and_then(|v| v.get(name))
                .and_then(|v| v.as_table())
            else {
                return Ok(None);
            };
            let enabled = entry
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let mut env = BTreeMap::new();
            if let Some(env_tbl) = entry.get("env").and_then(|v| v.as_table()) {
                for (k, v) in env_tbl {
                    if let Some(s) = v.as_str() {
                        env.insert(k.clone(), s.to_string());
                    }
                }
            }
            if let Some(cmd) = entry.get("command").and_then(|v| v.as_str()) {
                let args = entry
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                return Ok(Some(CanonicalMcpSpec {
                    name: name.to_string(),
                    transport: CanonicalMcpTransport::Stdio {
                        command: cmd.to_string(),
                        args,
                        env,
                    },
                    enabled,
                }));
            }
            if let Some(url) = entry.get("url").and_then(|v| v.as_str()) {
                let mut headers = BTreeMap::new();
                if let Some(h_tbl) = entry
                    .get("http_headers")
                    .or_else(|| entry.get("headers"))
                    .and_then(|v| v.as_table())
                {
                    for (k, v) in h_tbl {
                        if let Some(s) = v.as_str() {
                            headers.insert(k.clone(), s.to_string());
                        }
                    }
                }
                return Ok(Some(CanonicalMcpSpec {
                    name: name.to_string(),
                    transport: CanonicalMcpTransport::Http {
                        url: url.to_string(),
                        headers,
                    },
                    enabled,
                }));
            }
            Ok(None)
        }
        McpDialect::StandardJson | McpDialect::ClaudeJson => {
            let Some(root) = jsonc_parser::parse_to_serde_value(body, &Default::default())? else {
                return Ok(None);
            };
            let Some(entry) = root
                .get("mcpServers")
                .and_then(|v| v.get(name))
                .and_then(|v| v.as_object())
            else {
                return Ok(None);
            };
            Ok(parse_json_mcp_spec(name, entry, false))
        }
        McpDialect::OpenCodeJsonc => {
            let Some(root) = jsonc_parser::parse_to_serde_value(body, &Default::default())? else {
                return Ok(None);
            };
            let entry = root
                .get("mcp")
                .and_then(|v| v.as_object())
                .and_then(|obj| {
                    let container = obj
                        .get("servers")
                        .and_then(|v| v.as_object())
                        .unwrap_or(obj);
                    container.get(name).and_then(|v| v.as_object())
                })
                .or_else(|| {
                    root.get("mcpServers")
                        .and_then(|v| v.as_object())
                        .and_then(|obj| {
                            let container = obj
                                .get("servers")
                                .and_then(|v| v.as_object())
                                .unwrap_or(obj);
                            container.get(name).and_then(|v| v.as_object())
                        })
                });
            let Some(entry) = entry else {
                return Ok(None);
            };
            Ok(parse_json_mcp_spec(name, entry, true))
        }
    }
}

fn parse_json_mcp_spec(
    name: &str,
    entry: &serde_json::Map<String, serde_json::Value>,
    is_opencode: bool,
) -> Option<CanonicalMcpSpec> {
    let enabled = if is_opencode {
        entry
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
    } else {
        !entry
            .get("disabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            && entry
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true)
    };

    let env_key = if is_opencode { "environment" } else { "env" };
    let mut env = BTreeMap::new();
    if let Some(env_obj) = entry
        .get(env_key)
        .or_else(|| entry.get("env"))
        .or_else(|| entry.get("environment"))
        .and_then(|v| v.as_object())
    {
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                env.insert(k.clone(), s.to_string());
            }
        }
    }

    match entry.get("command") {
        Some(serde_json::Value::String(cmd)) => {
            let args = entry
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            return Some(CanonicalMcpSpec {
                name: name.to_string(),
                transport: CanonicalMcpTransport::Stdio {
                    command: cmd.clone(),
                    args,
                    env,
                },
                enabled,
            });
        }
        Some(serde_json::Value::Array(arr)) => {
            let mut iter = arr.iter().filter_map(|x| x.as_str().map(str::to_string));
            let cmd = iter.next()?;
            let args: Vec<String> = iter.collect();
            return Some(CanonicalMcpSpec {
                name: name.to_string(),
                transport: CanonicalMcpTransport::Stdio {
                    command: cmd,
                    args,
                    env,
                },
                enabled,
            });
        }
        _ => {}
    }

    if let Some(url) = entry
        .get("url")
        .or_else(|| entry.get("serverUrl"))
        .and_then(|v| v.as_str())
    {
        let mut headers = BTreeMap::new();
        if let Some(h_obj) = entry.get("headers").and_then(|v| v.as_object()) {
            for (k, v) in h_obj {
                if let Some(s) = v.as_str() {
                    headers.insert(k.clone(), s.to_string());
                }
            }
        }
        return Some(CanonicalMcpSpec {
            name: name.to_string(),
            transport: CanonicalMcpTransport::Http {
                url: url.to_string(),
                headers,
            },
            enabled,
        });
    }

    None
}
