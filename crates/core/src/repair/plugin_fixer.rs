use crate::doctor::redact::redact_text;
use crate::model::{FileDiff, FixPlan, PluginHost, TargetFingerprint, VerifyStatus};
use crate::platform::{current_platform, PlatformAdapter};
use crate::repair::guard::{
    assert_fingerprints_unchanged, compute_file_fingerprint, compute_text_fingerprint, GuardError,
    SafeFixer, SnapshotReceipt,
};
use crate::repair::mcp_codec::{escape_for_cst_string, redact_sensitive_diff};
use crate::repair::snapshot::{
    atomic_write_bytes, create_snapshot_with_diffs, create_snapshot_with_diffs_in,
    record_after_fingerprints_in, rollback_snapshot_verified,
    rollback_snapshot_with_platform_force_in, update_snapshot_audit_in,
};
use crate::rules::{app_data_dir, expand_path_vars};
use crate::scanner::agent::find_executable_in_path;
use crate::scanner::cache::norm_path_str;
use crate::scanner::plugin::{claude_dir, opencode_config_dir};
use anyhow::{Context, Result};
use jsonc_parser::cst::{CstArray, CstInputValue, CstObject, CstRootNode};
use jsonc_parser::ParseOptions;
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, UNIX_EPOCH};
use yaml_edit::{Mapping, YamlFile, YamlValue};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DshCliResult {
    pub snapshot_id: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub(crate) fn dsh_home_dir() -> PathBuf {
    if let Ok(v) = std::env::var("DSH_HOME") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            let p = expand_path_vars(trimmed);
            if p.is_absolute() {
                return p;
            }
        }
    }
    #[cfg(windows)]
    {
        expand_path_vars(r"%USERPROFILE%\.dsh")
    }
    #[cfg(not(windows))]
    {
        expand_path_vars("~/.dsh")
    }
}

pub(crate) fn pi_agent_dir() -> PathBuf {
    if let Ok(v) = std::env::var("PI_CODING_AGENT_DIR") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            let p = expand_path_vars(trimmed);
            if p.is_absolute() {
                return p;
            }
        }
    }
    #[cfg(windows)]
    {
        expand_path_vars(r"%USERPROFILE%\.pi\agent")
    }
    #[cfg(not(windows))]
    {
        expand_path_vars("~/.pi/agent")
    }
}

fn is_protected_plugin_filename(raw_name: &str) -> bool {
    let lower = raw_name.trim_end_matches(['.', ' ']).to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    lower == "cordis.yml"
        || lower == "cordis.yaml"
        || lower.contains(".credentials")
        || lower.contains("credential")
        || lower == "auth.json"
        || lower == "oauth_creds.json"
}

/// 强制安全红线校验：严禁触碰 DSH 基座文件 cordis.yml/yaml、凭据文件及非法 NTFS ADS / 遍历路径
pub fn assert_safe_plugin_target_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        anyhow::bail!("安全拦截：插件路径不能为空");
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                anyhow::bail!("安全拦截：插件路径禁止包含父目录跳转 '..'");
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') || s.contains('\0') {
                    anyhow::bail!(
                        "安全拦截：插件路径包含非法字符（如 NTFS ADS ':'）：{}",
                        path.display()
                    );
                }
            }
            _ => {}
        }
    }

    let fname_raw = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if fname_raw.ends_with('.') || fname_raw.ends_with(' ') {
        anyhow::bail!(
            "安全拦截：插件文件名禁止以 '.' 或空格结尾：{}",
            path.display()
        );
    }
    if is_protected_plugin_filename(&fname_raw) {
        anyhow::bail!(
            "安全拦截：{} 属于受保护基座或凭据文件，禁止读取、修改或清理",
            path.display()
        );
    }

    if let Ok(resolved) = fs::canonicalize(path) {
        if let Some(res_name) = resolved.file_name().map(|n| n.to_string_lossy()) {
            if is_protected_plugin_filename(&res_name) {
                anyhow::bail!(
                    "安全拦截：{} 解析指向受保护基座或凭据文件，已阻断",
                    path.display()
                );
            }
        }
    }

    Ok(())
}

/// 递归检查目录内是否包含任意受保护基座或凭据文件（不跟随符号链接）
pub fn assert_dir_contains_no_protected_files(dir: &Path) -> Result<()> {
    for entry_res in WalkDir::new(dir).follow_links(false).skip_hidden(false) {
        let entry = entry_res
            .map_err(|e| anyhow::anyhow!("安全拦截：遍历插件目录 {} 失败: {e}", dir.display()))?;
        assert_safe_plugin_target_path(&entry.path())?;
    }
    Ok(())
}

fn validate_plugin_host_filename(host: PluginHost, config_path: &Path) -> Result<()> {
    let fname = config_path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let allowed = match host {
        PluginHost::Dsh => matches!(fname.as_str(), "cordis.patch.yml" | "cordis.patch.yaml"),
        PluginHost::ClaudeCode => fname == "settings.json",
        PluginHost::OpenCode => matches!(fname.as_str(), "opencode.json" | "opencode.jsonc"),
        PluginHost::Pi => fname == "settings.json",
    };
    if !allowed {
        anyhow::bail!(
            "安全拦截：宿主 {:?} 不支持修改配置文件 {}",
            host,
            config_path.display()
        );
    }
    Ok(())
}

fn canonicalize_or_norm(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    let mut cur = path;
    let mut suffix = Vec::new();
    while let Some(name) = cur.file_name() {
        suffix.push(name.to_os_string());
        if let Some(parent) = cur.parent() {
            if parent.as_os_str().is_empty() {
                break;
            }
            if let Ok(c) = fs::canonicalize(parent) {
                let mut out = c;
                for s in suffix.into_iter().rev() {
                    out.push(s);
                }
                return out;
            }
            cur = parent;
        } else {
            break;
        }
    }
    path.to_path_buf()
}

/// 面向桌面端 IPC 的纵深防御校验：确保目标插件配置文件位于对应宿主规范配置目录内
pub fn validate_plugin_toggle_path_in_host_dir(host: PluginHost, config_path: &Path) -> Result<()> {
    assert_safe_plugin_target_path(config_path)?;
    validate_plugin_host_filename(host, config_path)?;
    if fs::symlink_metadata(config_path).is_ok_and(|m| m.file_type().is_symlink()) {
        anyhow::bail!("安全拦截：禁止修改指向外部的符号链接配置文件");
    }
    let parent = config_path.parent().context("插件配置文件缺少父目录")?;
    let parent_norm = norm_path_str(&canonicalize_or_norm(parent));
    let matched = match host {
        PluginHost::ClaudeCode => {
            parent_norm == norm_path_str(&canonicalize_or_norm(&claude_dir()))
        }
        PluginHost::OpenCode => {
            parent_norm == norm_path_str(&canonicalize_or_norm(&opencode_config_dir()))
        }
        PluginHost::Pi => parent_norm == norm_path_str(&canonicalize_or_norm(&pi_agent_dir())),
        PluginHost::Dsh => {
            let profiles_root = canonicalize_or_norm(&dsh_home_dir().join("profiles"));
            let parent_canon = canonicalize_or_norm(parent);
            parent_canon
                .parent()
                .is_some_and(|grand| norm_path_str(grand) == norm_path_str(&profiles_root))
        }
    };
    if !matched {
        anyhow::bail!(
            "安全拦截：插件配置文件 {} 不在宿主 {:?} 规范配置目录内",
            config_path.display(),
            host
        );
    }
    Ok(())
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

/// 无损切换 DSH cordis.patch.yml 中指定插件的禁用状态（保留全部注释与缩进）
pub fn toggle_dsh_patch_yaml(content: &str, plugin_key: &str, enable: bool) -> Result<String> {
    assert_not_empty_key(plugin_key)?;
    let (had_bom, body) = split_utf8_bom(content);

    if body.trim().is_empty() {
        if enable {
            anyhow::bail!("cordis.patch.yml 为空，未找到插件条目: {plugin_key}");
        }
        let mut entry = serde_yml::Mapping::new();
        entry.insert(
            serde_yml::Value::String("id".to_string()),
            serde_yml::Value::String(plugin_key.to_string()),
        );
        entry.insert(
            serde_yml::Value::String("disabled".to_string()),
            serde_yml::Value::Bool(true),
        );
        let seq_val = serde_yml::Value::Sequence(vec![serde_yml::Value::Mapping(entry)]);
        let serialized = serde_yml::to_string(&seq_val)?;
        return Ok(restore_utf8_bom(had_bom, serialized));
    }

    let parsed = YamlFile::parse(body);
    if !parsed.positioned_errors().is_empty() {
        let first = &parsed.positioned_errors()[0];
        anyhow::bail!(
            "cordis.patch.yml YAML 语法异常，已中止写入: {}",
            first.message
        );
    }
    let yaml_file = parsed.tree();
    let Some(doc) = yaml_file.document() else {
        anyhow::bail!("cordis.patch.yml 为空或缺少 YAML 文档节点");
    };
    let Some(seq) = doc.as_sequence() else {
        anyhow::bail!("cordis.patch.yml 顶层必须是 YAML 序列（- id: ...）");
    };

    let mut found = false;
    for idx in 0..seq.len() {
        let Some(node) = seq.get(idx) else {
            continue;
        };
        if let Some(m) = node.as_mapping() {
            if let Some(insert_seq) = m.get_sequence("insert") {
                for sub_idx in 0..insert_seq.len() {
                    if let Some(ins_node) = insert_seq.get(sub_idx) {
                        if let Some(ins_map) = ins_node.as_mapping() {
                            if mapping_matches_plugin(ins_map, plugin_key) {
                                apply_dsh_mapping_toggle(ins_map, enable);
                                found = true;
                            }
                        }
                    }
                }
            }
            if mapping_matches_plugin(m, plugin_key) {
                apply_dsh_mapping_toggle(m, enable);
                found = true;
            }
        }
    }

    if !found && !enable {
        // 若插件来自 bundle 且 patch 层尚无覆盖条目，追加一条最小 disabled patch
        let mut entry = std::collections::BTreeMap::new();
        entry.insert("id".to_string(), YamlValue::from(plugin_key));
        entry.insert("disabled".to_string(), YamlValue::from(true));
        seq.push(entry);
        found = true;
    }

    if !found {
        anyhow::bail!("未在 cordis.patch.yml 中找到插件条目: {plugin_key}");
    }

    Ok(restore_utf8_bom(had_bom, yaml_file.to_string()))
}

fn assert_not_empty_key(key: &str) -> Result<()> {
    if key.trim().is_empty() {
        anyhow::bail!("插件标识不能为空");
    }
    Ok(())
}

fn mapping_matches_plugin(m: &Mapping, plugin_key: &str) -> bool {
    let id_match = m
        .get("id")
        .and_then(|n| n.as_scalar().map(|s| s.unquoted_value()))
        .is_some_and(|s| s.trim() == plugin_key);
    let name_match = m
        .get("name")
        .and_then(|n| n.as_scalar().map(|s| s.unquoted_value()))
        .is_some_and(|s| s.trim() == plugin_key);
    id_match || name_match
}

fn apply_dsh_mapping_toggle(m: &Mapping, enable: bool) {
    if enable {
        if m.get("disabled").is_some() {
            m.remove("disabled");
        }
        if m.get("disable").is_some() {
            m.remove("disable");
        }
    } else {
        m.set("disabled", true);
    }
}

fn ensure_json_root_object(root: &CstRootNode) -> Result<CstObject> {
    if let Some(obj) = root.object_value() {
        return Ok(obj);
    }
    if root.value().is_some() {
        anyhow::bail!("配置文件根节点不是 JSON 对象");
    }
    Ok(root.object_value_or_set())
}

fn ensure_json_child_object(parent: &CstObject, key: &str) -> Result<CstObject> {
    match parent.get(key) {
        Some(prop) => prop
            .object_value()
            .with_context(|| format!("字段 '{key}' 存在但不是有效的 JSON 对象")),
        None => Ok(parent.object_value_or_set(key)),
    }
}

fn ensure_json_child_array(parent: &CstObject, key: &str) -> Result<CstArray> {
    match parent.get(key) {
        Some(prop) => prop
            .array_value()
            .with_context(|| format!("字段 '{key}' 存在但不是有效的 JSON 数组")),
        None => Ok(parent.array_value_or_set(key)),
    }
}

/// 无损切换 Claude Code ~/.claude/settings.json 的 enabledPlugins
pub fn toggle_claude_plugin_json(content: &str, plugin_key: &str, enable: bool) -> Result<String> {
    assert_not_empty_key(plugin_key)?;
    let (had_bom, body) = split_utf8_bom(content);
    let base = if body.trim().is_empty() {
        "{\n}".to_string()
    } else {
        body.to_string()
    };
    let root = CstRootNode::parse(&base, &ParseOptions::default())
        .map_err(|e| anyhow::anyhow!("Claude settings.json 语法损坏: {e}"))?;
    let root_obj = ensure_json_root_object(&root)?;
    let enabled_plugins = ensure_json_child_object(&root_obj, "enabledPlugins")?;
    if let Some(prop) = enabled_plugins.get(plugin_key) {
        prop.set_value(CstInputValue::Bool(enable));
    } else {
        enabled_plugins.append(
            &escape_for_cst_string(plugin_key),
            CstInputValue::Bool(enable),
        );
    }
    Ok(restore_utf8_bom(had_bom, root.to_string()))
}

/// 无损切换 OpenCode opencode.json(c) plugins 数组
pub fn toggle_opencode_plugin_jsonc(
    content: &str,
    plugin_spec: &str,
    enable: bool,
) -> Result<String> {
    assert_not_empty_key(plugin_spec)?;
    let (had_bom, body) = split_utf8_bom(content);
    let base = if body.trim().is_empty() {
        "{\n}".to_string()
    } else {
        body.to_string()
    };
    let root = CstRootNode::parse(&base, &ParseOptions::default())
        .map_err(|e| anyhow::anyhow!("OpenCode 配置语法损坏: {e}"))?;
    let root_obj = ensure_json_root_object(&root)?;
    let key = if root_obj.get("plugin").is_some() && root_obj.get("plugins").is_none() {
        "plugin"
    } else {
        "plugins"
    };
    let arr = ensure_json_child_array(&root_obj, key)?;
    let existing = arr.elements();

    if enable {
        let already = existing.iter().any(|el| {
            el.as_string_lit()
                .and_then(|s| s.decoded_value().ok())
                .is_some_and(|v| v == plugin_spec)
        });
        if !already {
            arr.append(CstInputValue::String(escape_for_cst_string(plugin_spec)));
        }
    } else {
        for el in existing {
            if el
                .as_string_lit()
                .and_then(|s| s.decoded_value().ok())
                .is_some_and(|v| v == plugin_spec)
            {
                el.remove();
            }
        }
    }

    Ok(restore_utf8_bom(had_bom, root.to_string()))
}

/// 规范化 Pi 1.10.0 `extensions` 中的精确路径模式（对齐 package-manager.js `normalizeExactPattern`）。
pub(crate) fn normalize_pi_exact_pattern(raw: &str) -> String {
    let trimmed = raw
        .strip_prefix("./")
        .or_else(|| raw.strip_prefix(r".\"))
        .unwrap_or(raw);
    trimmed.replace(std::path::MAIN_SEPARATOR, "/")
}

fn pi_exact_matches_target(
    candidate: &str,
    ext_rel_key: &str,
    abs_file_path: Option<&Path>,
) -> bool {
    let norm_cand = normalize_pi_exact_pattern(candidate);
    let norm_rel = normalize_pi_exact_pattern(ext_rel_key);
    if norm_cand == norm_rel {
        return true;
    }
    if let Some(abs) = abs_file_path {
        let abs_str = abs.to_string_lossy();
        let abs_stripped = abs_str.strip_prefix(r"\\?\").unwrap_or(&abs_str);
        if norm_cand == normalize_pi_exact_pattern(abs_stripped) {
            return true;
        }
    }
    false
}

/// 校验 Pi 1.10.0 全局自动发现单文件扩展键：仅允许 `extensions/<single_file.(ts|js)>`。
pub fn validate_pi_global_ext_key(ext_rel_key: &str) -> Result<()> {
    let Some(fname) = ext_rel_key.strip_prefix("extensions/") else {
        anyhow::bail!("安全拦截：Pi 全局扩展键必须以 extensions/ 开头: {ext_rel_key}");
    };
    if fname.is_empty()
        || fname.starts_with('.')
        || fname.ends_with('.')
        || fname.ends_with(' ')
        || fname.contains('/')
        || fname.contains('\\')
        || fname.contains('*')
        || fname.contains('?')
        || fname.contains(':')
        || fname.chars().any(|c| (c as u32) < 0x20)
    {
        anyhow::bail!("安全拦截：非法的 Pi 全局单文件扩展键: {ext_rel_key}");
    }
    let ext = Path::new(fname)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    if ext != "ts" && ext != "js" {
        anyhow::bail!("安全拦截：Pi 1.10.0 仅自动发现 .ts/.js 单文件扩展: {ext_rel_key}");
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct PiExtensionRuleState {
    pub enabled: bool,
    pub can_toggle: bool,
    pub reason: Option<String>,
}

/// 对齐 Pi 1.10.0 `isEnabledByOverrides` 语义评估全局单文件扩展状态：
/// - `!pattern` glob 排除无法在无 minimatch 依赖下精确求值 -> 保守只读；
/// - 显式 plain 项声明同一文件 -> 保守只读；
/// - `-path`（精确禁用）优先于 `+path`（精确启用）。
pub(crate) fn evaluate_pi_global_extension_state(
    extensions_entries: &[String],
    ext_rel_key: &str,
    abs_file_path: Option<&Path>,
) -> PiExtensionRuleState {
    let mut has_glob_exclude = false;
    let mut has_plain_match = false;
    let mut has_force_include = false;
    let mut has_force_exclude = false;

    for raw in extensions_entries {
        if raw.starts_with('!') {
            has_glob_exclude = true;
        } else if let Some(rest) = raw.strip_prefix('+') {
            if pi_exact_matches_target(rest, ext_rel_key, abs_file_path) {
                has_force_include = true;
            }
        } else if let Some(rest) = raw.strip_prefix('-') {
            if pi_exact_matches_target(rest, ext_rel_key, abs_file_path) {
                has_force_exclude = true;
            }
        } else if pi_exact_matches_target(raw, ext_rel_key, abs_file_path) {
            has_plain_match = true;
        }
    }

    if has_plain_match {
        return PiExtensionRuleState {
            enabled: !has_force_exclude,
            can_toggle: false,
            reason: Some(
                "settings.json 的 extensions 数组已显式声明该文件，已保守设为只读".to_string(),
            ),
        };
    }

    if has_glob_exclude {
        let enabled = if has_force_exclude {
            false
        } else {
            has_force_include
        };
        return PiExtensionRuleState {
            enabled,
            can_toggle: false,
            reason: Some("settings.json 的 extensions 含 ! glob 规则，已保守设为只读".to_string()),
        };
    }

    PiExtensionRuleState {
        enabled: !has_force_exclude,
        can_toggle: true,
        reason: None,
    }
}

/// 按 Pi 1.10.0 宿主真实语义无损切换全局单文件扩展：
/// 写入/移除 `settings.json` 中 `extensions` 数组的 `-extensions/<filename.(ts|js)>`，
/// 完整保留注释、其他字段与历史 `disabledExtensions` 字段。
pub fn toggle_pi_extension_entry_json(
    content: &str,
    ext_rel_key: &str,
    enable: bool,
) -> Result<String> {
    toggle_pi_extension_entry_json_with_base(content, ext_rel_key, enable, None)
}

pub fn toggle_pi_extension_entry_json_with_base(
    content: &str,
    ext_rel_key: &str,
    enable: bool,
    abs_file_path: Option<&Path>,
) -> Result<String> {
    validate_pi_global_ext_key(ext_rel_key)?;
    let (had_bom, body) = split_utf8_bom(content);
    let base = if body.trim().is_empty() {
        "{\n}".to_string()
    } else {
        body.to_string()
    };
    let root = CstRootNode::parse(&base, &ParseOptions::default())
        .map_err(|e| anyhow::anyhow!("Pi settings.json 语法损坏: {e}"))?;
    let root_obj = ensure_json_root_object(&root)?;

    // 检查现有 extensions 字段（若为启用且尚无该字段则无需创建）
    let existing_prop = root_obj.get("extensions");
    if existing_prop.is_none() && enable {
        return Ok(restore_utf8_bom(had_bom, root.to_string()));
    }

    let arr = ensure_json_child_array(&root_obj, "extensions")?;
    let existing = arr.elements();

    let mut entries = Vec::new();
    for el in &existing {
        let entry = el
            .as_string_lit()
            .and_then(|value| value.decoded_value().ok())
            .context("Pi extensions 数组包含非字符串项，无法安全切换")?;
        entries.push(entry);
    }
    let state = evaluate_pi_global_extension_state(&entries, ext_rel_key, abs_file_path);
    if !state.can_toggle {
        anyhow::bail!(
            "{}",
            state
                .reason
                .unwrap_or_else(|| "settings.json 规则复杂，已保守拒绝自动修改".to_string())
        );
    }

    if enable {
        for el in existing {
            if let Some(v) = el.as_string_lit().and_then(|s| s.decoded_value().ok()) {
                if let Some(rest) = v.strip_prefix('-') {
                    if pi_exact_matches_target(rest, ext_rel_key, abs_file_path) {
                        el.remove();
                    }
                }
            }
        }
    } else if state.enabled {
        let entry = format!("-{ext_rel_key}");
        arr.append(CstInputValue::String(escape_for_cst_string(&entry)));
    }

    Ok(restore_utf8_bom(had_bom, root.to_string()))
}

/// 无损切换 Pi 旧版 settings.json 的 disabledExtensions 数组（保留供兼容旧测试，宿主 1.10.0 请使用 `toggle_pi_extension_entry_json`）
pub fn toggle_pi_extension_json(content: &str, ext_name: &str, enable: bool) -> Result<String> {
    assert_not_empty_key(ext_name)?;
    let (had_bom, body) = split_utf8_bom(content);
    let base = if body.trim().is_empty() {
        "{\n}".to_string()
    } else {
        body.to_string()
    };
    let root = CstRootNode::parse(&base, &ParseOptions::default())
        .map_err(|e| anyhow::anyhow!("Pi settings.json 语法损坏: {e}"))?;
    let root_obj = ensure_json_root_object(&root)?;
    let arr = ensure_json_child_array(&root_obj, "disabledExtensions")?;
    let existing = arr.elements();

    if enable {
        for el in existing {
            if el
                .as_string_lit()
                .and_then(|s| s.decoded_value().ok())
                .is_some_and(|v| v == ext_name)
            {
                el.remove();
            }
        }
    } else {
        let already = existing.iter().any(|el| {
            el.as_string_lit()
                .and_then(|s| s.decoded_value().ok())
                .is_some_and(|v| v == ext_name)
        });
        if !already {
            arr.append(CstInputValue::String(escape_for_cst_string(ext_name)));
        }
    }
    Ok(restore_utf8_bom(had_bom, root.to_string()))
}

pub struct PluginToggleFixer {
    host: PluginHost,
    scope: String,
    plugin_key: String,
    plugin_display: String,
    config_path: PathBuf,
    enable: bool,
    snapshots_root: PathBuf,
}

impl PluginToggleFixer {
    pub fn new(
        host: PluginHost,
        scope: String,
        plugin_key: String,
        plugin_display: String,
        config_path: PathBuf,
        enable: bool,
    ) -> Result<Self> {
        assert_safe_plugin_target_path(&config_path)?;
        assert_not_empty_key(&plugin_key)?;
        validate_plugin_host_filename(host, &config_path)?;
        if host == PluginHost::Pi {
            if scope != "global" {
                anyhow::bail!("安全拦截：项目级 Pi 扩展不支持写入全局 settings.json");
            }
            validate_pi_global_ext_key(&plugin_key)?;
        }
        if fs::symlink_metadata(&config_path).is_ok_and(|m| m.file_type().is_symlink()) {
            anyhow::bail!("安全拦截：禁止修改指向外部的符号链接配置文件");
        }
        Ok(Self {
            host,
            scope,
            plugin_key,
            plugin_display,
            config_path,
            enable,
            snapshots_root: app_data_dir().join("snapshots"),
        })
    }

    pub fn with_snapshots_root(mut self, snapshots_root: PathBuf) -> Self {
        self.snapshots_root = snapshots_root;
        self
    }

    fn compute_next(&self, current: &str) -> Result<String> {
        match self.host {
            PluginHost::Dsh => toggle_dsh_patch_yaml(current, &self.plugin_key, self.enable),
            PluginHost::ClaudeCode => {
                toggle_claude_plugin_json(current, &self.plugin_key, self.enable)
            }
            PluginHost::OpenCode => {
                toggle_opencode_plugin_jsonc(current, &self.plugin_key, self.enable)
            }
            PluginHost::Pi => {
                let abs_path = self.config_path.parent().map(|d| d.join(&self.plugin_key));
                toggle_pi_extension_entry_json_with_base(
                    current,
                    &self.plugin_key,
                    self.enable,
                    abs_path.as_deref(),
                )
            }
        }
    }

    fn current_state(&self) -> Result<(bool, String, TargetFingerprint)> {
        assert_safe_plugin_target_path(&self.config_path)?;
        let uri = format!("file://{}", self.config_path.display());
        match fs::read(&self.config_path) {
            Ok(bytes) => {
                let mut hasher = Sha256::new();
                hasher.update(&bytes);
                let content_sha256 = format!("{:x}", hasher.finalize());
                let modified_epoch_ms = fs::metadata(&self.config_path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64);
                let content = String::from_utf8(bytes).with_context(|| {
                    format!(
                        "配置文件不是有效的 UTF-8 文本: {}",
                        self.config_path.display()
                    )
                })?;
                Ok((
                    true,
                    content,
                    TargetFingerprint {
                        target_uri: uri,
                        content_sha256,
                        modified_epoch_ms,
                    },
                ))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok((
                false,
                String::new(),
                TargetFingerprint {
                    target_uri: uri,
                    content_sha256: "__ENVPULSE_FILE_ABSENT__".to_string(),
                    modified_epoch_ms: None,
                },
            )),
            Err(e) => Err(GuardError::FingerprintReadFailed {
                target_uri: uri,
                source: e,
            }
            .into()),
        }
    }
}

impl SafeFixer for PluginToggleFixer {
    fn plan(&self) -> Result<(FixPlan, Vec<TargetFingerprint>)> {
        let (existed, before_content, fp) = self.current_state()?;
        let after_content = self.compute_next(&before_content)?;

        let verb = if self.enable { "启用" } else { "禁用" };
        let host_label = match self.host {
            PluginHost::Dsh => format!("DSH ({})", self.scope),
            PluginHost::Pi => "Pi".to_string(),
            PluginHost::OpenCode => "OpenCode".to_string(),
            PluginHost::ClaudeCode => "Claude Code".to_string(),
        };
        let hint = match self.host {
            PluginHost::Dsh => "YAML (yaml-edit 无损)",
            PluginHost::OpenCode => "JSONC (CST 无损)",
            _ => "JSON (CST 无损)",
        };

        let diff = FileDiff {
            target_uri: format!("file://{}", self.config_path.display()),
            value_kind_hint: Some(hint.to_string()),
            before: redact_sensitive_diff(&before_content),
            after: redact_sensitive_diff(&after_content),
            existed: Some(existed),
        };

        Ok((
            FixPlan {
                plan_id: format!("plan_plugin_{}", &uuid::Uuid::new_v4().to_string()[..8]),
                finding_id: format!("PLUGIN_TOGGLE_{}", self.plugin_key),
                summary: format!("{verb} {host_label} 插件 {}", self.plugin_display),
                impact: Some(
                    "仅调整插件启用开关，不触碰核心凭据与 cordis.yml，可随时回滚还原。".to_string(),
                ),
                diffs: vec![diff],
                requires_elevation: false,
                can_rollback: true,
            },
            vec![fp],
        ))
    }

    fn apply_verified(&self, receipt: &SnapshotReceipt) -> Result<VerifyStatus> {
        let (_existed, before_content, current_fp) = self.current_state()?;
        assert_fingerprints_unchanged(receipt.fingerprints(), &[current_fp])?;

        let next_content = self.compute_next(&before_content)?;
        atomic_write_bytes(&self.config_path, next_content.as_bytes())?;

        // 写后回读校验
        let verify_ok = match fs::read_to_string(&self.config_path) {
            Ok(reread) => {
                let clean = reread.trim_start_matches('\u{feff}');
                match self.host {
                    PluginHost::Dsh => {
                        if let Ok(serde_yml::Value::Sequence(seq)) = serde_yml::from_str(clean) {
                            seq.iter().any(|item| {
                                let check = |m: &serde_yml::Mapping| {
                                    let matched = m.get("id").and_then(|v| v.as_str())
                                        == Some(self.plugin_key.as_str())
                                        || m.get("name").and_then(|v| v.as_str())
                                            == Some(self.plugin_key.as_str());
                                    if !matched {
                                        return false;
                                    }
                                    let disabled = m
                                        .get("disabled")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(false);
                                    disabled == !self.enable
                                };
                                if let Some(ins) = item.get("insert").and_then(|v| v.as_sequence())
                                {
                                    return ins.iter().any(|x| x.as_mapping().is_some_and(check));
                                }
                                item.as_mapping().is_some_and(check)
                            })
                        } else {
                            false
                        }
                    }
                    PluginHost::ClaudeCode => {
                        serde_json::from_str::<serde_json::Value>(clean)
                            .ok()
                            .and_then(|v| {
                                v.get("enabledPlugins")
                                    .and_then(|ep| ep.get(&self.plugin_key))
                                    .and_then(|b| b.as_bool())
                            })
                            == Some(self.enable)
                    }
                    PluginHost::OpenCode => {
                        jsonc_parser::parse_to_serde_value(clean, &Default::default())
                            .ok()
                            .flatten()
                            .and_then(|v| {
                                v.get("plugins")
                                    .or_else(|| v.get("plugin"))
                                    .and_then(|a| a.as_array())
                                    .map(|arr| {
                                        let has = arr
                                            .iter()
                                            .any(|x| x.as_str() == Some(self.plugin_key.as_str()));
                                        has == self.enable
                                    })
                            })
                            .unwrap_or(false)
                    }
                    PluginHost::Pi => {
                        let abs_path = self.config_path.parent().map(|d| d.join(&self.plugin_key));
                        jsonc_parser::parse_to_serde_value(clean, &Default::default())
                            .ok()
                            .flatten()
                            .is_some_and(|v| {
                                let ext_entries: Vec<String> = match v.get("extensions") {
                                    None => Vec::new(),
                                    Some(serde_json::Value::Array(arr)) => arr
                                        .iter()
                                        .filter_map(|x| x.as_str().map(str::to_string))
                                        .collect(),
                                    Some(_) => return false,
                                };
                                let st = evaluate_pi_global_extension_state(
                                    &ext_entries,
                                    &self.plugin_key,
                                    abs_path.as_deref(),
                                );
                                st.can_toggle && st.enabled == self.enable
                            })
                    }
                }
            }
            Err(_) => false,
        };

        if verify_ok {
            if let Ok(after_fp) = compute_file_fingerprint(&self.config_path) {
                let _ = record_after_fingerprints_in(
                    &self.snapshots_root,
                    receipt.snapshot_id(),
                    vec![after_fp],
                );
            }
            return Ok(VerifyStatus::Passed {
                message: format!(
                    "已安全{}插件「{}」（保留原注释与缩进），写后回读校验通过",
                    if self.enable { "启用" } else { "禁用" },
                    self.plugin_display
                ),
            });
        }

        let platform = current_platform();
        match rollback_snapshot_with_platform_force_in(
            &self.snapshots_root,
            receipt.snapshot_id(),
            platform.as_ref(),
            true,
        ) {
            Ok(rep) if rep.verified && !rep.needs_confirmation => {
                Ok(VerifyStatus::FailedAndRolledBack {
                    reason: "插件配置写后回读校验失败，已自动回滚原配置".to_string(),
                })
            }
            Ok(rep) => Ok(VerifyStatus::RollbackFailed {
                reason: format!("插件配置校验失败且自动回滚校验未通过: {}", rep.message),
                snapshot_id: receipt.snapshot_id().to_string(),
            }),
            Err(e) => Ok(VerifyStatus::RollbackFailed {
                reason: format!("插件配置校验失败且回滚失败: {e}"),
                snapshot_id: receipt.snapshot_id().to_string(),
            }),
        }
    }
}

fn validate_dsh_profile_name(profile: &str) -> Result<()> {
    if profile.is_empty()
        || profile.len() > 64
        || profile == "."
        || profile == ".."
        || profile.starts_with('-')
        || !profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        anyhow::bail!("非法的 DSH profile 名称: {profile}");
    }
    Ok(())
}

fn validate_dsh_cli_args(args: &[String]) -> Result<()> {
    const ALLOWED_SUBCMDS: &[&str] = &[
        "add",
        "remove",
        "rm",
        "list",
        "ls",
        "why",
        "info",
        "update",
        "install",
        "uninstall",
        "enable",
        "disable",
        "sync",
    ];
    let first = args
        .first()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .context("DSH plugin 命令参数不能为空")?;
    if !ALLOWED_SUBCMDS.contains(&first) {
        anyhow::bail!(
            "安全拦截：不支持的 dsh plugin 子命令 '{first}'（允许：{}）",
            ALLOWED_SUBCMDS.join(", ")
        );
    }
    for a in args {
        if a.chars().any(|c| {
            matches!(
                c,
                '&' | '|' | ';' | '<' | '>' | '%' | '!' | '`' | '$' | '\r' | '\n' | '\0' | '"'
            )
        }) {
            anyhow::bail!("安全拦截：命令参数包含危险 Shell 元字符: {a}");
        }
    }
    Ok(())
}

fn verify_dsh_profile_config_files(pkg: &Path, patch: &Path) -> bool {
    if pkg.is_file() {
        let Ok(raw) = fs::read_to_string(pkg) else {
            return false;
        };
        if serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{feff}')).is_err() {
            return false;
        }
    }
    if patch.is_file() {
        let Ok(raw) = fs::read_to_string(patch) else {
            return false;
        };
        let clean = raw.trim_start_matches('\u{feff}');
        if !clean.trim().is_empty()
            && !matches!(
                serde_yml::from_str::<serde_yml::Value>(clean),
                Ok(serde_yml::Value::Sequence(_))
            )
        {
            return false;
        }
    }
    true
}

/// 委托调用原生 `dsh plugin --profile <name> ...`（执行前对 package.json 与 cordis.patch.yml 自动快照）
pub fn run_dsh_plugin_cli(profile: &str, args: &[String]) -> Result<DshCliResult> {
    validate_dsh_profile_name(profile)?;
    validate_dsh_cli_args(args)?;

    let exe = find_executable_in_path("dsh")
        .into_iter()
        .next()
        .context("未在 PATH 中找到 dsh 可执行文件")?;

    let dsh_home = dsh_home_dir();
    let pdir = dsh_home.join("profiles").join(profile);
    let pkg = pdir.join("package.json");
    let patch = pdir.join("cordis.patch.yml");
    let mut backups = Vec::new();
    let mut fps = Vec::new();
    for p in [&pkg, &patch] {
        backups.push(p.as_path());
        if p.is_file() {
            fps.push(compute_file_fingerprint(p)?);
        } else {
            fps.push(compute_text_fingerprint(
                format!("file://{}", p.display()),
                "__ENVPULSE_FILE_ABSENT__",
            ));
        }
    }
    let desc = redact_text(&format!(
        "委托 dsh plugin --profile {profile} {}",
        args.join(" ")
    ));
    let receipt = create_snapshot_with_diffs("dsh_cli_plugin", &desc, fps, &backups, &[])?;

    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut c = Command::new(&exe);
        c.creation_flags(CREATE_NO_WINDOW);
        c
    };
    #[cfg(not(windows))]
    let mut cmd = Command::new(&exe);

    let mut child = cmd
        .arg("plugin")
        .arg("--profile")
        .arg(profile)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("执行 dsh plugin 命令失败")?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let timeout = Duration::from_secs(30);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    let stdout = redact_text(&String::from_utf8_lossy(&stdout_bytes));
    let mut stderr = redact_text(&String::from_utf8_lossy(&stderr_bytes));

    if timed_out {
        let _ = rollback_snapshot_verified(receipt.snapshot_id(), true);
        anyhow::bail!("dsh plugin 命令执行超过 30 秒已强行中止并自动回滚快照");
    }

    let exit_code = status.and_then(|s| s.code()).unwrap_or(-1);
    let files_valid = verify_dsh_profile_config_files(&pkg, &patch);
    if exit_code != 0 || !files_valid {
        match rollback_snapshot_verified(receipt.snapshot_id(), true) {
            Ok(rep) => {
                if !stderr.is_empty() {
                    stderr.push('\n');
                }
                stderr.push_str(&format!(
                    "[EnvPulse 自动回滚] dsh 命令失败或配置损坏，已恢复原文件：{}",
                    rep.message
                ));
            }
            Err(e) => {
                if !stderr.is_empty() {
                    stderr.push('\n');
                }
                stderr.push_str(&format!("[EnvPulse 回滚警告] 自动回滚失败: {e}"));
            }
        }
    } else {
        let mut after_fps = Vec::new();
        for p in [&pkg, &patch] {
            if p.is_file() {
                if let Ok(fp) = compute_file_fingerprint(p) {
                    after_fps.push(fp);
                }
            }
        }
        if !after_fps.is_empty() {
            let _ = record_after_fingerprints_in(
                &app_data_dir().join("snapshots"),
                receipt.snapshot_id(),
                after_fps,
            );
        }
    }

    Ok(DshCliResult {
        snapshot_id: receipt.snapshot_id().to_string(),
        exit_code,
        stdout,
        stderr,
    })
}

/// 安全移除本地插件文件/目录至回收站/隔离区（写前强制落盘审计快照，归入操作审计记录）
pub fn trash_local_plugin_path(
    plugin_name: &str,
    path: &Path,
    platform: &dyn PlatformAdapter,
) -> Result<String> {
    let mut allowed_roots = vec![
        claude_dir().join("plugins"),
        opencode_config_dir().join("plugins"),
        pi_agent_dir().join("extensions"),
        pi_agent_dir().join("plugins"),
    ];
    if let Ok(cwd) = std::env::current_dir() {
        allowed_roots.push(cwd.join(".pi").join("extensions"));
    }
    trash_local_plugin_path_in(
        plugin_name,
        path,
        platform,
        &app_data_dir().join("snapshots"),
        &allowed_roots,
    )
}

pub fn trash_local_plugin_path_in(
    plugin_name: &str,
    path: &Path,
    platform: &dyn PlatformAdapter,
    snapshots_root: &Path,
    allowed_roots: &[PathBuf],
) -> Result<String> {
    assert_safe_plugin_target_path(path)?;
    if let Ok(md) = fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            anyhow::bail!("安全拦截：目标是符号链接而非本地插件实体目录，禁止直接清理");
        }
    }
    if !path.exists() {
        anyhow::bail!("插件路径不存在: {}", path.display());
    }

    let canonical_target =
        fs::canonicalize(path).with_context(|| format!("无法解析插件路径: {}", path.display()))?;
    let in_allowed_root = allowed_roots
        .iter()
        .filter_map(|r| fs::canonicalize(r).ok())
        .any(|root| canonical_target != root && canonical_target.starts_with(&root));
    if !in_allowed_root {
        anyhow::bail!(
            "安全拦截：路径 {} 不在受控插件白名单目录内，拒绝移入回收站",
            path.display()
        );
    }

    if canonical_target.is_dir() {
        assert_dir_contains_no_protected_files(&canonical_target)?;
    }

    // 写前强制快照：任何文件移入回收站前先写审计快照，失败则中止
    let fp = compute_text_fingerprint(format!("trash://{}", path.display()), plugin_name);
    let pre_diff = FileDiff {
        target_uri: format!("trash://{}", path.display()),
        value_kind_hint: Some("系统回收站 / 隔离区（待执行）".to_string()),
        before: format!("{}（准备移入回收站）", path.display()),
        after: String::new(),
        existed: Some(true),
    };
    let receipt = create_snapshot_with_diffs_in(
        snapshots_root,
        "plugin_trash",
        &format!("准备安全移除本地插件「{plugin_name}」至回收站"),
        vec![fp],
        &[],
        &[pre_diff],
    )
    .context("创建本地插件清理前审计快照失败，已中止移除")?;
    let snapshot_id = receipt.snapshot_id().to_string();

    let dest_opt = match platform.move_to_safe_trash(path) {
        Ok(dest) => dest,
        Err(e) => {
            let _ = update_snapshot_audit_in(
                snapshots_root,
                &snapshot_id,
                &format!("安全移除本地插件「{plugin_name}」失败（原路径未移动）"),
                &[FileDiff {
                    target_uri: format!("trash://{}", path.display()),
                    value_kind_hint: Some("移除失败".to_string()),
                    before: path.display().to_string(),
                    after: format!("失败: {e}"),
                    existed: Some(true),
                }],
            );
            return Err(e);
        }
    };

    let note = match dest_opt {
        Some(q) => format!("{} -> 隔离区 {}", path.display(), q.display()),
        None => format!("{} -> 系统回收站", path.display()),
    };
    let _ = update_snapshot_audit_in(
        snapshots_root,
        &snapshot_id,
        &format!("安全移除本地插件「{plugin_name}」至回收站"),
        &[FileDiff {
            target_uri: format!("trash://{}", path.display()),
            value_kind_hint: Some("系统回收站 / 隔离区".to_string()),
            before: note,
            after: String::new(),
            existed: Some(true),
        }],
    );
    Ok(snapshot_id)
}
