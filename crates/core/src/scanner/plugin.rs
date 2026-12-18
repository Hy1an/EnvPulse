use crate::model::{
    Confidence, Evidence, Finding, PluginAsset, PluginHealth, PluginHost, PluginReport,
    PluginSourceKind, Severity,
};
use crate::platform::PlatformAdapter;
use crate::rules::expand_path_vars;
use crate::scanner::agent::find_executable_in_path;
use crate::scanner::cache::measure_dirs_bytes;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

fn dsh_home_dir() -> PathBuf {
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

fn pi_agent_dir() -> PathBuf {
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

pub fn opencode_config_dir() -> PathBuf {
    if let Ok(v) = std::env::var("OPENCODE_CONFIG_DIR") {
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
        expand_path_vars(r"%USERPROFILE%\.config\opencode")
    }
    #[cfg(not(windows))]
    {
        expand_path_vars("~/.config/opencode")
    }
}

pub fn claude_dir() -> PathBuf {
    if let Ok(v) = std::env::var("CLAUDE_CONFIG_DIR") {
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
        expand_path_vars(r"%USERPROFILE%\.claude")
    }
    #[cfg(not(windows))]
    {
        expand_path_vars("~/.claude")
    }
}

fn claude_plugin_cache_dir() -> PathBuf {
    if let Ok(v) = std::env::var("CLAUDE_CODE_PLUGIN_CACHE_DIR") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            let p = expand_path_vars(trimmed);
            if p.is_absolute() {
                return p;
            }
        }
    }
    claude_dir().join("plugins")
}

fn measure_path_bytes(path: &Path, platform: &dyn PlatformAdapter) -> u64 {
    let Ok(sym_meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if sym_meta.file_type().is_symlink() || platform.is_metadata_cloud_placeholder(&sym_meta) {
        return 0;
    }
    if sym_meta.is_file() {
        return sym_meta.len();
    }
    if sym_meta.is_dir() {
        return measure_dirs_bytes(std::slice::from_ref(&path.to_path_buf()), false, platform).0;
    }
    0
}

fn scan_dsh_plugins(
    platform: &dyn PlatformAdapter,
    out_plugins: &mut Vec<PluginAsset>,
    out_profiles: &mut Vec<String>,
) {
    let home = dsh_home_dir();
    let profiles_dir = home.join("profiles");
    if !profiles_dir.is_dir() {
        return;
    }

    let Ok(rd) = fs::read_dir(&profiles_dir) else {
        return;
    };

    let mut profile_dirs: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.is_dir() {
                let name = p.file_name()?.to_string_lossy().to_string();
                Some((name, p))
            } else {
                None
            }
        })
        .collect();
    profile_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (profile_name, pdir) in profile_dirs {
        out_profiles.push(profile_name.clone());
        let pkg_path = pdir.join("package.json");
        let patch_path = pdir.join("cordis.patch.yml");
        let node_modules = pdir.join("node_modules");

        // 1. 解析 package.json 中的 dsh.profile.bundles 与 dependencies
        // 严格忽略 cordis.yml 与 .credentials.yaml
        let mut seen_names: HashSet<String> = HashSet::new();
        if let Ok(raw_pkg) = fs::read_to_string(&pkg_path) {
            if let Ok(pkg_json) = serde_json::from_str::<serde_json::Value>(&raw_pkg) {
                if let Some(bundles) = pkg_json
                    .get("dsh")
                    .and_then(|d| d.get("profile"))
                    .and_then(|p| p.get("bundles"))
                    .and_then(|b| b.as_array())
                {
                    for b in bundles {
                        let Some(bname) = b.as_str() else {
                            continue;
                        };
                        seen_names.insert(bname.to_string());
                        let nm_path =
                            node_modules.join(bname.replace('/', std::path::MAIN_SEPARATOR_STR));
                        let disk_bytes = measure_path_bytes(&nm_path, platform);
                        let mut bundle_health = PluginHealth::Healthy;
                        let mut bundle_diags = Vec::new();
                        // @deepseek-ai/dsh-* 属于 DSH 运行时内置核心包，不安装在 profile node_modules 中
                        let is_builtin_dsh_bundle = bname.starts_with("@deepseek-ai/dsh-");
                        if !nm_path.exists() && node_modules.exists() && !is_builtin_dsh_bundle {
                            bundle_health = PluginHealth::MissingEntry;
                            bundle_diags.push("Bundle 尚未安装至 profile node_modules".to_string());
                        }
                        out_plugins.push(PluginAsset {
                            id: format!("dsh:{profile_name}:bundle:{bname}"),
                            name: bname.to_string(),
                            host_agent: PluginHost::Dsh,
                            scope: profile_name.clone(),
                            source_kind: PluginSourceKind::Bundle,
                            enabled: true,
                            path: if nm_path.exists() {
                                nm_path
                            } else {
                                pkg_path.clone()
                            },
                            config_path: Some(patch_path.clone()),
                            disk_bytes,
                            health: bundle_health,
                            diagnostics: bundle_diags,
                            can_toggle: true,
                            can_trash: false,
                            toggle_key: Some(bname.to_string()),
                        });
                    }
                }

                if let Some(deps) = pkg_json.get("dependencies").and_then(|d| d.as_object()) {
                    for (dep_name, dep_ver_val) in deps {
                        let dep_ver = dep_ver_val.as_str().unwrap_or("");
                        if seen_names.contains(dep_name)
                            && !dep_ver.starts_with("link:")
                            && !dep_ver.starts_with("file:")
                        {
                            continue;
                        }
                        seen_names.insert(dep_name.clone());
                        let mut source_kind = PluginSourceKind::PackageRef;
                        let mut health = PluginHealth::Healthy;
                        let mut diags = Vec::new();
                        let mut target_path =
                            node_modules.join(dep_name.replace('/', std::path::MAIN_SEPARATOR_STR));

                        if let Some(local_raw) = dep_ver
                            .strip_prefix("link:")
                            .or_else(|| dep_ver.strip_prefix("file:"))
                        {
                            source_kind = PluginSourceKind::LocalDir;
                            let resolved = if Path::new(local_raw).is_absolute() {
                                PathBuf::from(local_raw)
                            } else {
                                pdir.join(local_raw)
                            };
                            target_path = resolved.clone();
                            if !resolved.exists() {
                                health = PluginHealth::MissingEntry;
                                diags.push(format!("本地依赖路径不存在: {}", resolved.display()));
                            }
                        } else if !target_path.exists() {
                            health = PluginHealth::MissingEntry;
                            diags.push("依赖尚未安装至 profile node_modules".to_string());
                        }

                        let disk_bytes = measure_path_bytes(&target_path, platform);
                        out_plugins.push(PluginAsset {
                            id: format!("dsh:{profile_name}:dep:{dep_name}"),
                            name: dep_name.clone(),
                            host_agent: PluginHost::Dsh,
                            scope: profile_name.clone(),
                            source_kind,
                            enabled: true,
                            path: target_path,
                            config_path: Some(pkg_path.clone()),
                            disk_bytes,
                            health,
                            diagnostics: diags,
                            can_toggle: false,
                            can_trash: false,
                            toggle_key: None,
                        });
                    }
                }
            }
        }

        // 2. 先解析 cordis.patch.yml，以便将禁用状态精准回写到 Bundle 条目并补齐独立 Patch 条目
        let mut patch_assets: Vec<PluginAsset> = Vec::new();
        let mut disabled_in_patch: HashSet<String> = HashSet::new();
        if let Ok(raw_patch) = fs::read_to_string(&patch_path) {
            let clean_patch = raw_patch.strip_prefix('\u{feff}').unwrap_or(&raw_patch);
            match serde_yml::from_str::<serde_yml::Value>(clean_patch) {
                Ok(serde_yml::Value::Null) => {}
                Ok(serde_yml::Value::Sequence(seq)) => {
                    for (idx, item) in seq.iter().enumerate() {
                        if let Some(insert_seq) = item.get("insert").and_then(|v| v.as_sequence()) {
                            for (sub_idx, ins_item) in insert_seq.iter().enumerate() {
                                if let Some(asset) = parse_dsh_patch_entry(
                                    &profile_name,
                                    &patch_path,
                                    &format!("insert:{idx}:{sub_idx}"),
                                    ins_item,
                                ) {
                                    if !asset.enabled {
                                        if let Some(ref tk) = asset.toggle_key {
                                            disabled_in_patch.insert(tk.clone());
                                        }
                                        disabled_in_patch.insert(asset.name.clone());
                                    }
                                    patch_assets.push(asset);
                                }
                            }
                            continue;
                        }
                        if let Some(asset) = parse_dsh_patch_entry(
                            &profile_name,
                            &patch_path,
                            &format!("patch:{idx}"),
                            item,
                        ) {
                            if !asset.enabled {
                                if let Some(ref tk) = asset.toggle_key {
                                    disabled_in_patch.insert(tk.clone());
                                }
                                disabled_in_patch.insert(asset.name.clone());
                            }
                            patch_assets.push(asset);
                        }
                    }
                }
                _ if !clean_patch.trim().is_empty() => {
                    patch_assets.push(PluginAsset {
                        id: format!("dsh:{profile_name}:patch_syntax_error"),
                        name: "cordis.patch.yml".to_string(),
                        host_agent: PluginHost::Dsh,
                        scope: profile_name.clone(),
                        source_kind: PluginSourceKind::UserPatch,
                        enabled: true,
                        path: patch_path.clone(),
                        config_path: Some(patch_path),
                        disk_bytes: 0,
                        health: PluginHealth::ConfigMismatch,
                        diagnostics: vec![
                            "cordis.patch.yml 顶层不是有效的 YAML 数组，导致补丁静默失效"
                                .to_string(),
                        ],
                        can_toggle: false,
                        can_trash: false,
                        toggle_key: None,
                    });
                }
                _ => {}
            }
        }

        // 同步 Bundle 状态：若 patch 中明确 disabled 对应名称或 id，将 Bundle 标为 enabled = false 防止自相矛盾
        let bundle_prefix = format!("dsh:{profile_name}:bundle:");
        for plugin in out_plugins.iter_mut() {
            if plugin.id.starts_with(&bundle_prefix) {
                let short = plugin.name.rsplit('/').next().unwrap_or(&plugin.name);
                if disabled_in_patch.contains(&plugin.name) || disabled_in_patch.contains(short) {
                    plugin.enabled = false;
                }
            }
        }

        for asset in patch_assets {
            let short = asset.name.rsplit('/').next().unwrap_or(&asset.name);
            let matches_bundle = seen_names.contains(&asset.name)
                || asset
                    .toggle_key
                    .as_deref()
                    .is_some_and(|tk| seen_names.contains(tk))
                || seen_names
                    .iter()
                    .any(|bn| bn.rsplit('/').next() == Some(short));
            if matches_bundle {
                // 若只是补充配置或同步禁用已列出的 Bundle 且无语法/路径告警，避免重复条目刷屏
                if asset.health != PluginHealth::Healthy {
                    out_plugins.push(asset);
                }
            } else {
                out_plugins.push(asset);
            }
        }
    }
}

fn parse_dsh_patch_entry(
    profile_name: &str,
    patch_path: &Path,
    entry_key: &str,
    item: &serde_yml::Value,
) -> Option<PluginAsset> {
    let mapping = item.as_mapping()?;
    let id_str = mapping
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let name_str = mapping
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let display = name_str
        .clone()
        .or_else(|| id_str.clone())
        .unwrap_or_else(|| format!("<unnamed:{entry_key}>"));

    let mut diagnostics = Vec::new();
    let mut health = PluginHealth::Healthy;

    if id_str.is_none() {
        health = PluginHealth::ConfigMismatch;
        diagnostics.push("Patch 条目缺少 id 字段，Cordis 加载器将静默跳过".to_string());
    }

    // 常见拼写错误提示：disable / enable -> disabled
    if mapping.get("disable").is_some() || mapping.get("enable").is_some() {
        health = PluginHealth::ConfigMismatch;
        diagnostics.push("检测到疑似拼写异常字段（应使用 disabled: true/false）".to_string());
    }

    let disabled = mapping
        .get("disabled")
        .and_then(|v| v.as_bool())
        .or_else(|| mapping.get("disable").and_then(|v| v.as_bool()))
        .unwrap_or(false);

    // 检查 config.command 指向的本地可执行文件是否存在
    if let Some(cmd) = mapping
        .get("config")
        .and_then(|c| c.get("command"))
        .and_then(|v| v.as_str())
    {
        let p = expand_path_vars(cmd);
        if (cmd.contains('\\') || cmd.contains('/')) && !p.exists() {
            health = PluginHealth::MissingEntry;
            diagnostics.push(format!("Patch 中的 command 路径不存在: {cmd}"));
        }
    }

    let stable_id = id_str.unwrap_or_else(|| display.clone());
    Some(PluginAsset {
        id: format!("dsh:{profile_name}:patch:{stable_id}"),
        name: display,
        host_agent: PluginHost::Dsh,
        scope: profile_name.to_string(),
        source_kind: PluginSourceKind::UserPatch,
        enabled: !disabled,
        path: patch_path.to_path_buf(),
        config_path: Some(patch_path.to_path_buf()),
        disk_bytes: 0,
        health,
        diagnostics,
        can_toggle: true,
        can_trash: false,
        toggle_key: Some(stable_id),
    })
}

fn scan_pi_plugins(platform: &dyn PlatformAdapter, out_plugins: &mut Vec<PluginAsset>) {
    let pi_dir = pi_agent_dir();
    let settings_path = pi_dir.join("settings.json");

    let mut disabled_set: HashSet<String> = HashSet::new();
    let mut declared_packages: Vec<String> = Vec::new();
    if let Ok(raw) = fs::read_to_string(&settings_path) {
        if let Ok(Some(json)) = jsonc_parser::parse_to_serde_value(&raw, &Default::default()) {
            if let Some(arr) = json.get("disabledExtensions").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        disabled_set.insert(s.to_string());
                    }
                }
            }
            for key in ["extensions", "packages"] {
                if let Some(arr) = json.get(key).and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            declared_packages.push(s.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut ext_roots: Vec<(&str, PathBuf)> = vec![("global", pi_dir.join("extensions"))];
    if let Ok(cwd) = std::env::current_dir() {
        let proj_ext = cwd.join(".pi").join("extensions");
        if proj_ext.is_dir() && proj_ext != ext_roots[0].1 {
            ext_roots.push(("project", proj_ext));
        }
    }

    let mut seen_names: HashSet<String> = HashSet::new();
    for (scope, ext_dir) in ext_roots {
        let Ok(rd) = fs::read_dir(&ext_dir) else {
            continue;
        };
        for entry_res in rd.flatten() {
            let path = entry_res.path();
            let Some(fname) = path.file_name().map(|n| n.to_string_lossy().to_string()) else {
                continue;
            };
            if fname.starts_with('.') {
                continue;
            }

            let is_file_ext = path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e == "ts" || e == "js" || e == "mjs");
            let is_dir_ext = path.is_dir();
            if !is_file_ext && !is_dir_ext {
                continue;
            }

            let ext_name = if is_file_ext {
                path.file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| fname.clone())
            } else {
                fname.clone()
            };
            seen_names.insert(ext_name.clone());
            seen_names.insert(fname.clone());

            let mut health = PluginHealth::Healthy;
            let mut diags = Vec::new();
            if is_dir_ext {
                let has_entry = path.join("index.ts").is_file()
                    || path.join("index.js").is_file()
                    || path.join("package.json").is_file();
                if !has_entry {
                    health = PluginHealth::MissingEntry;
                    diags.push("扩展目录缺少 index.ts / index.js 或 package.json 入口".to_string());
                }
            }

            let enabled = !disabled_set.contains(&ext_name) && !disabled_set.contains(&fname);
            let disk_bytes = measure_path_bytes(&path, platform);
            out_plugins.push(PluginAsset {
                id: format!("pi:{scope}:{ext_name}"),
                name: ext_name.clone(),
                host_agent: PluginHost::Pi,
                scope: scope.to_string(),
                source_kind: PluginSourceKind::LocalDir,
                enabled,
                path,
                config_path: Some(settings_path.clone()),
                disk_bytes,
                health,
                diagnostics: diags,
                can_toggle: true,
                can_trash: true,
                toggle_key: Some(ext_name),
            });
        }
    }

    for pkg in declared_packages {
        if seen_names.contains(&pkg) {
            continue;
        }
        let enabled = !disabled_set.contains(&pkg);
        let is_local = pkg.starts_with("./")
            || pkg.starts_with("../")
            || pkg.starts_with('/')
            || pkg.contains('\\')
            || (pkg.len() >= 2 && pkg.as_bytes()[1] == b':');
        let p = if pkg.starts_with("./") || pkg.starts_with("../") {
            pi_dir.join(&pkg)
        } else {
            expand_path_vars(&pkg)
        };
        let (health, diags) = if is_local && !p.exists() {
            (
                PluginHealth::MissingEntry,
                vec![format!("settings.json 引用的扩展路径不存在: {pkg}")],
            )
        } else {
            (PluginHealth::Healthy, Vec::new())
        };
        let disk_bytes = if is_local && p.exists() {
            measure_path_bytes(&p, platform)
        } else {
            0
        };
        out_plugins.push(PluginAsset {
            id: format!("pi:global:pkg:{pkg}"),
            name: pkg.clone(),
            host_agent: PluginHost::Pi,
            scope: "global".to_string(),
            source_kind: PluginSourceKind::PackageRef,
            enabled,
            path: if p.exists() { p } else { settings_path.clone() },
            config_path: Some(settings_path.clone()),
            disk_bytes,
            health,
            diagnostics: diags,
            can_toggle: true,
            can_trash: false,
            toggle_key: Some(pkg),
        });
    }
}

fn scan_opencode_plugins(platform: &dyn PlatformAdapter, out_plugins: &mut Vec<PluginAsset>) {
    let oc_dir = opencode_config_dir();
    let cfg_path = if oc_dir.join("opencode.jsonc").is_file() {
        oc_dir.join("opencode.jsonc")
    } else {
        oc_dir.join("opencode.json")
    };
    let plugins_dir = oc_dir.join("plugins");

    let mut seen_local: HashSet<String> = HashSet::new();
    if let Ok(rd) = fs::read_dir(&plugins_dir) {
        for entry_res in rd.flatten() {
            let path = entry_res.path();
            let Some(fname) = path.file_name().map(|n| n.to_string_lossy().to_string()) else {
                continue;
            };
            let lower_fname = fname.to_ascii_lowercase();
            if fname.starts_with('.')
                || lower_fname == "cordis.yml"
                || lower_fname == "cordis.yaml"
                || lower_fname.contains("credential")
                || lower_fname == "package.json"
                || lower_fname == "package-lock.json"
                || lower_fname == "pnpm-lock.yaml"
                || lower_fname == "node_modules"
            {
                continue;
            }
            seen_local.insert(fname.clone());
            let disk_bytes = measure_path_bytes(&path, platform);
            out_plugins.push(PluginAsset {
                id: format!("opencode:global:local:{fname}"),
                name: fname,
                host_agent: PluginHost::OpenCode,
                scope: "global".to_string(),
                source_kind: PluginSourceKind::LocalDir,
                enabled: true,
                path,
                config_path: Some(cfg_path.clone()),
                disk_bytes,
                health: PluginHealth::Healthy,
                diagnostics: Vec::new(),
                can_toggle: false,
                can_trash: true,
                toggle_key: None,
            });
        }
    }

    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(Some(json)) = jsonc_parser::parse_to_serde_value(&raw, &Default::default()) {
            let arr_opt = json
                .get("plugins")
                .or_else(|| json.get("plugin"))
                .and_then(|v| v.as_array());
            if let Some(arr) = arr_opt {
                for item in arr {
                    let Some(spec) = item.as_str() else {
                        continue;
                    };
                    if seen_local.contains(spec) {
                        continue;
                    }
                    let is_local = spec.starts_with("file://")
                        || spec.starts_with("./")
                        || spec.starts_with("../")
                        || spec.starts_with('/')
                        || spec.contains('\\')
                        || (spec.len() >= 2 && spec.as_bytes()[1] == b':');
                    let mut source_kind = PluginSourceKind::PackageRef;
                    let mut health = PluginHealth::Healthy;
                    let mut diags = Vec::new();
                    let mut path = cfg_path.clone();
                    let mut disk_bytes = 0u64;

                    if is_local {
                        source_kind = PluginSourceKind::LocalDir;
                        let mut clean = spec.strip_prefix("file://").unwrap_or(spec);
                        if cfg!(windows) && clean.starts_with('/') {
                            let b = clean.as_bytes();
                            if b.len() >= 3 && b[1].is_ascii_alphabetic() && b[2] == b':' {
                                clean = &clean[1..];
                            }
                        }
                        let resolved = if Path::new(clean).is_absolute() {
                            PathBuf::from(clean)
                        } else {
                            oc_dir.join(clean)
                        };
                        path = resolved.clone();
                        if !resolved.exists() {
                            health = PluginHealth::MissingEntry;
                            diags.push(format!(
                                "OpenCode 本地插件路径不存在: {}",
                                resolved.display()
                            ));
                        } else {
                            disk_bytes = measure_path_bytes(&resolved, platform);
                        }
                    }

                    out_plugins.push(PluginAsset {
                        id: format!("opencode:global:ref:{spec}"),
                        name: spec.to_string(),
                        host_agent: PluginHost::OpenCode,
                        scope: "global".to_string(),
                        source_kind,
                        enabled: true,
                        path,
                        config_path: Some(cfg_path.clone()),
                        disk_bytes,
                        health,
                        diagnostics: diags,
                        can_toggle: true,
                        can_trash: false,
                        toggle_key: Some(spec.to_string()),
                    });
                }
            }
        }
    }
}

fn scan_claude_plugins(platform: &dyn PlatformAdapter, out_plugins: &mut Vec<PluginAsset>) {
    let claude = claude_dir();
    let settings_path = claude.join("settings.json");
    let plugins_cache = claude_plugin_cache_dir();

    let mut enabled_map: HashMap<String, bool> = HashMap::new();
    if let Ok(raw) = fs::read_to_string(&settings_path) {
        if let Ok(Some(json)) = jsonc_parser::parse_to_serde_value(&raw, &Default::default()) {
            if let Some(obj) = json.get("enabledPlugins").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    if let Some(b) = v.as_bool() {
                        enabled_map.insert(k.clone(), b);
                    }
                }
            }
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    for (plugin_key, enabled) in &enabled_map {
        seen.insert(plugin_key.clone());
        let short_name = plugin_key.split('@').next().unwrap_or(plugin_key);
        let cache_sub = plugins_cache.join(short_name);
        let disk_bytes = measure_path_bytes(&cache_sub, platform);

        out_plugins.push(PluginAsset {
            id: format!("claude_code:global:{plugin_key}"),
            name: plugin_key.clone(),
            host_agent: PluginHost::ClaudeCode,
            scope: "global".to_string(),
            source_kind: PluginSourceKind::Marketplace,
            enabled: *enabled,
            path: if cache_sub.exists() {
                cache_sub
            } else {
                settings_path.clone()
            },
            config_path: Some(settings_path.clone()),
            disk_bytes,
            health: PluginHealth::Healthy,
            diagnostics: Vec::new(),
            can_toggle: true,
            can_trash: false,
            toggle_key: Some(plugin_key.clone()),
        });
    }

    // 扫描缓存目录下未在 enabledPlugins 注册的孤儿/本地插件目录
    if let Ok(rd) = fs::read_dir(&plugins_cache) {
        for entry_res in rd.flatten() {
            let path = entry_res.path();
            if !path.is_dir() {
                continue;
            }
            let Some(fname) = path.file_name().map(|n| n.to_string_lossy().to_string()) else {
                continue;
            };
            if fname.starts_with('.') || fname == "cache" || fname == "marketplaces" {
                continue;
            }
            let already = seen
                .iter()
                .any(|k| k == &fname || k.split('@').next() == Some(fname.as_str()));
            if already {
                continue;
            }
            let disk_bytes = measure_path_bytes(&path, platform);
            out_plugins.push(PluginAsset {
                id: format!("claude_code:global:local:{fname}"),
                name: fname,
                host_agent: PluginHost::ClaudeCode,
                scope: "global".to_string(),
                source_kind: PluginSourceKind::LocalDir,
                enabled: true,
                path,
                config_path: Some(settings_path.clone()),
                disk_bytes,
                health: PluginHealth::Orphan,
                diagnostics: vec!["插件目录未在 settings.json 的 enabledPlugins 中声明".to_string()],
                can_toggle: false,
                can_trash: true,
                toggle_key: None,
            });
        }
    }
}

pub fn scan_plugins(platform: &dyn PlatformAdapter) -> (PluginReport, Vec<Finding>) {
    let mut plugins = Vec::new();
    let mut dsh_profiles = Vec::new();

    scan_dsh_plugins(platform, &mut plugins, &mut dsh_profiles);
    scan_pi_plugins(platform, &mut plugins);
    scan_opencode_plugins(platform, &mut plugins);
    scan_claude_plugins(platform, &mut plugins);

    let dsh_cli_available = !find_executable_in_path("dsh").is_empty();

    let mut findings = Vec::new();
    let bad_plugins: Vec<&PluginAsset> = plugins
        .iter()
        .filter(|p| {
            p.health == PluginHealth::MissingEntry || p.health == PluginHealth::ConfigMismatch
        })
        .collect();

    if !bad_plugins.is_empty() {
        let has_missing = bad_plugins
            .iter()
            .any(|p| p.health == PluginHealth::MissingEntry);
        findings.push(Finding {
            id: "finding_plugin_issues".to_string(),
            rule_code: "PLUGIN_HEALTH_ISSUES".to_string(),
            severity: if has_missing {
                Severity::Warning
            } else {
                Severity::Info
            },
            confidence: Confidence::Confirmed,
            title: format!("{} 个插件或扩展存在入口缺失 / 配置异常", bad_plugins.len()),
            explanation: "部分插件在宿主配置文件或 cordis.patch.yml 中登记了已不存在的本地路径、缺少入口文件或依赖未就绪，运行时将被宿主静默跳过。".to_string(),
            affected_tools: bad_plugins
                .iter()
                .map(|p| p.host_agent.display_name().to_string())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect(),
            evidences: vec![Evidence {
                source: "scanner:plugin".to_string(),
                summary: bad_plugins
                    .iter()
                    .take(4)
                    .map(|p| format!("{}（{}）", p.name, p.scope))
                    .collect::<Vec<_>>()
                    .join("、"),
                raw_detail: bad_plugins
                    .iter()
                    .map(|p| format!("[{} · {}] {}：{}", p.host_agent.display_name(), p.scope, p.name, p.diagnostics.join("；")))
                    .collect::<Vec<_>>()
                    .join("\n"),
            }],
            fix_plan_id: None,
            ..Default::default()
        });
    }

    (
        PluginReport {
            plugins,
            dsh_profiles,
            dsh_cli_available,
        },
        findings,
    )
}
