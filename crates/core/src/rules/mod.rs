use crate::model::{CacheRiskLevel, SupportLevel};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_AGENTS_TOML: &str = include_str!("../../../../rules/agents.toml");
const DEFAULT_CACHES_TOML: &str = include_str!("../../../../rules/caches.toml");
const DEFAULT_PROBES_TOML: &str = include_str!("../../../../rules/probes.toml");

#[derive(Debug, Clone, Deserialize)]
pub struct AgentsRuleSet {
    pub schema_version: String,
    #[serde(default)]
    pub agent: Vec<AgentRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentRule {
    pub id: String,
    pub display_name: String,
    pub category: String,
    #[serde(deserialize_with = "deserialize_support_level")]
    pub support_level: SupportLevel,
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default)]
    pub gui_executables: Vec<String>,
    #[serde(default)]
    pub version_args: Vec<String>,
    #[serde(default)]
    pub process_keywords: Vec<String>,
    pub mcp_schema: Option<String>,
    pub default_local_port: Option<u16>,
    #[serde(default)]
    pub config_dir_env_vars: Vec<String>,
    #[serde(default)]
    pub home_override_env_vars: Vec<String>,
    #[serde(default)]
    pub config_markers: Vec<String>,
    #[serde(default)]
    pub host_tools: Vec<String>,
    #[serde(default)]
    pub allow_orphan_cleanup: Option<bool>,
    #[serde(default)]
    pub paths: Option<PlatformAgentPaths>,
}

impl Default for AgentRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            display_name: String::new(),
            category: String::new(),
            support_level: SupportLevel::Discovery,
            binaries: Vec::new(),
            gui_executables: Vec::new(),
            version_args: Vec::new(),
            process_keywords: Vec::new(),
            mcp_schema: None,
            default_local_port: None,
            config_dir_env_vars: Vec::new(),
            home_override_env_vars: Vec::new(),
            config_markers: Vec::new(),
            host_tools: Vec::new(),
            allow_orphan_cleanup: None,
            paths: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PlatformAgentPaths {
    pub windows: Option<AgentPathSpec>,
    pub linux: Option<AgentPathSpec>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AgentPathSpec {
    pub config_dir: Option<String>,
    #[serde(default)]
    pub extra_config_dirs: Vec<String>,
    pub mcp_config: Option<String>,
    pub skills_dir: Option<String>,
    #[serde(default)]
    pub cache_dirs: Vec<String>,
    #[serde(default)]
    pub data_dirs: Vec<String>,
    #[serde(default)]
    pub bin_dirs: Vec<String>,
}

impl AgentRule {
    pub fn current_paths(&self) -> Option<&AgentPathSpec> {
        let p = self.paths.as_ref()?;
        #[cfg(windows)]
        {
            p.windows.as_ref()
        }
        #[cfg(not(windows))]
        {
            p.linux.as_ref()
        }
    }

    fn default_config_dir_expanded(&self) -> Option<PathBuf> {
        self.current_paths()
            .and_then(|p| p.config_dir.as_deref())
            .map(expand_path_vars)
    }

    /// 解析环境变量重定向后的生效配置根目录
    pub fn effective_config_dir(&self) -> Option<PathBuf> {
        for var in &self.config_dir_env_vars {
            if let Ok(val) = std::env::var(var) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    let expanded = expand_path_vars(trimmed);
                    if expanded.is_absolute() {
                        return Some(expanded);
                    }
                }
            }
        }
        let default_cfg = self.default_config_dir_expanded();
        for var in &self.home_override_env_vars {
            if let Ok(val) = std::env::var(var) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    let base = expand_path_vars(trimmed);
                    if base.is_absolute() {
                        if let Some(def_raw) =
                            self.current_paths().and_then(|p| p.config_dir.as_deref())
                        {
                            if let Some(leaf) = Path::new(def_raw).file_name() {
                                return Some(base.join(leaf));
                            }
                        }
                        return Some(base);
                    }
                }
            }
        }
        default_cfg
    }

    fn rebase_under_effective_config(&self, expanded: PathBuf) -> PathBuf {
        let Some(default_cfg) = self.default_config_dir_expanded() else {
            return expanded;
        };
        let Some(effective_cfg) = self.effective_config_dir() else {
            return expanded;
        };
        if effective_cfg == default_cfg {
            return expanded;
        }
        if let Ok(rel) = expanded.strip_prefix(&default_cfg) {
            return effective_cfg.join(rel);
        }
        // 兼容 Claude Code CLAUDE_CONFIG_DIR：将同级 ~/.claude.json 重定向至 $CLAUDE_CONFIG_DIR/.claude.json
        if let (Some(def_parent), Some(exp_parent), Some(exp_name)) = (
            default_cfg.parent(),
            expanded.parent(),
            expanded.file_name(),
        ) {
            if exp_parent == def_parent {
                return effective_cfg.join(exp_name);
            }
        }
        expanded
    }

    pub fn effective_extra_config_dirs(&self) -> Vec<PathBuf> {
        self.current_paths()
            .map(|p| {
                p.extra_config_dirs
                    .iter()
                    .map(|raw| expand_path_vars(raw))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn effective_mcp_config(&self) -> Option<PathBuf> {
        self.current_paths()
            .and_then(|p| p.mcp_config.as_deref())
            .map(|raw| self.rebase_under_effective_config(expand_path_vars(raw)))
    }

    pub fn effective_skills_dir(&self) -> Option<PathBuf> {
        self.current_paths()
            .and_then(|p| p.skills_dir.as_deref())
            .map(|raw| self.rebase_under_effective_config(expand_path_vars(raw)))
    }

    pub fn effective_cache_dirs(&self) -> Vec<PathBuf> {
        self.current_paths()
            .map(|p| {
                p.cache_dirs
                    .iter()
                    .map(|raw| self.rebase_under_effective_config(expand_path_vars(raw)))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn effective_data_dirs(&self) -> Vec<PathBuf> {
        self.current_paths()
            .map(|p| {
                p.data_dirs
                    .iter()
                    .map(|raw| self.rebase_under_effective_config(expand_path_vars(raw)))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn effective_bin_dirs(&self) -> Vec<PathBuf> {
        self.current_paths()
            .map(|p| p.bin_dirs.iter().map(|raw| expand_path_vars(raw)).collect())
            .unwrap_or_default()
    }

    /// 校验候选配置目录是否包含本工具特征标志文件/子目录（防止共享根目录如 ~/.gemini 误归属）
    pub fn config_dir_matches_markers(&self, dir: &Path) -> bool {
        if !dir.is_dir() {
            return false;
        }
        if self.config_markers.is_empty() {
            return true;
        }
        self.config_markers.iter().any(|m| dir.join(m).exists())
    }

    /// 收集该 Agent 规则声明的所有归属路径（用于跨工具互斥排重与共享父目录保护）
    pub fn declared_owned_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(cfg) = self.effective_config_dir() {
            out.push(cfg);
        }
        out.extend(self.effective_extra_config_dirs());
        if let Some(mcp) = self.effective_mcp_config() {
            out.push(mcp);
        }
        if let Some(sk) = self.effective_skills_dir() {
            out.push(sk);
        }
        out.extend(self.effective_cache_dirs());
        out.extend(self.effective_data_dirs());
        out
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CachesRuleSet {
    pub schema_version: String,
    #[serde(default)]
    pub cache_target: Vec<CacheTargetRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CacheTargetRule {
    pub id: String,
    pub display_name: String,
    pub owner_tool: String,
    #[serde(deserialize_with = "deserialize_risk_level")]
    pub risk_level: CacheRiskLevel,
    #[serde(default)]
    pub hardlink_heavy: bool,
    pub description: String,
    pub paths: PlatformCachePaths,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PlatformCachePaths {
    pub windows: Option<CacheDirsSpec>,
    pub linux: Option<CacheDirsSpec>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CacheDirsSpec {
    #[serde(default)]
    pub dirs: Vec<String>,
}

impl CacheTargetRule {
    pub fn current_dirs(&self) -> &[String] {
        #[cfg(windows)]
        {
            self.paths
                .windows
                .as_ref()
                .map(|s| s.dirs.as_slice())
                .unwrap_or(&[])
        }
        #[cfg(not(windows))]
        {
            self.paths
                .linux
                .as_ref()
                .map(|s| s.dirs.as_slice())
                .unwrap_or(&[])
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProbesRuleSet {
    pub schema_version: String,
    pub local_proxy: LocalProxyRule,
    pub egress_ip: EgressIpRule,
    #[serde(default)]
    pub endpoint: Vec<EndpointRule>,
    #[serde(default)]
    pub tool_proxy_config: Vec<ToolProxyConfigRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LocalProxyRule {
    #[serde(default)]
    pub common_ports: Vec<u16>,
    #[serde(default)]
    pub required_no_proxy: Vec<String>,
    #[serde(default = "default_local_port_timeout")]
    pub local_port_timeout_ms: u64,
    #[serde(default = "default_probe_timeout")]
    pub probe_timeout_ms: u64,
    #[serde(default = "default_total_budget")]
    pub total_network_budget_ms: u64,
    #[serde(default)]
    pub tun_interface_keywords: Vec<String>,
}

fn default_local_port_timeout() -> u64 {
    200
}
fn default_probe_timeout() -> u64 {
    1800
}
fn default_total_budget() -> u64 {
    2500
}

#[derive(Debug, Clone, Deserialize)]
pub struct EgressIpRule {
    #[serde(default)]
    pub ai_restricted_countries: Vec<String>,
    #[serde(default)]
    pub providers: Vec<EgressProviderRule>,
    #[serde(default)]
    pub external_lookup_links: Vec<ExternalLookupLinkRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EgressProviderRule {
    pub id: String,
    pub name: String,
    pub url: String,
    pub parser: String,
    pub priority: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExternalLookupLinkRule {
    pub id: String,
    pub name: String,
    pub url_template: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EndpointRule {
    pub id: String,
    pub name: String,
    pub url: String,
    pub category: String,
    #[serde(default = "default_method")]
    pub method: String,
    #[serde(default)]
    pub reachable_statuses: Vec<u16>,
}

fn default_method() -> String {
    "HEAD".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolProxyConfigRule {
    pub id: String,
    pub display_name: String,
    pub format: String,
    pub paths: PlatformToolFilePaths,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PlatformToolFilePaths {
    pub windows: Option<ToolFilePathSpec>,
    pub linux: Option<ToolFilePathSpec>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolFilePathSpec {
    pub file: String,
}

impl ToolProxyConfigRule {
    pub fn current_file(&self) -> Option<&str> {
        #[cfg(windows)]
        {
            self.paths.windows.as_ref().map(|p| p.file.as_str())
        }
        #[cfg(not(windows))]
        {
            self.paths.linux.as_ref().map(|p| p.file.as_str())
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedRules {
    pub agents: AgentsRuleSet,
    pub caches: CachesRuleSet,
    pub probes: ProbesRuleSet,
    pub source_label: String,
}

impl LoadedRules {
    /// 双层规则加载：
    /// --rules-dir > 用户数据目录 rules/ > 可执行文件同级 rules/ > 编译期内嵌默认规则
    pub fn load(explicit_dir: Option<&Path>) -> Result<Self> {
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();

        if let Some(dir) = explicit_dir {
            if !dir.is_dir() {
                anyhow::bail!("指定的规则目录不存在或不可访问: {}", dir.display());
            }
            candidates.push((format!("--rules-dir: {}", dir.display()), dir.to_path_buf()));
        }

        let user_rules = app_data_dir().join("rules");
        candidates.push((format!("user: {}", user_rules.display()), user_rules));

        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                let sibling = exe_dir.join("rules");
                candidates.push((format!("exe: {}", sibling.display()), sibling));
                if exe_dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("cli"))
                {
                    if let Some(parent) = exe_dir.parent() {
                        let parent_rules = parent.join("rules");
                        candidates.push((
                            format!("exe-parent: {}", parent_rules.display()),
                            parent_rules,
                        ));
                    }
                }
            }
        }

        let (agents_raw, agents_src) =
            read_with_fallback(&candidates, "agents.toml", DEFAULT_AGENTS_TOML);
        let (caches_raw, caches_src) =
            read_with_fallback(&candidates, "caches.toml", DEFAULT_CACHES_TOML);
        let (probes_raw, probes_src) =
            read_with_fallback(&candidates, "probes.toml", DEFAULT_PROBES_TOML);

        let agents: AgentsRuleSet = toml::from_str(&agents_raw).context("解析 agents.toml 失败")?;
        let caches: CachesRuleSet = toml::from_str(&caches_raw).context("解析 caches.toml 失败")?;
        let probes: ProbesRuleSet = toml::from_str(&probes_raw).context("解析 probes.toml 失败")?;

        let source_label =
            if agents_src == "embedded" && caches_src == "embedded" && probes_src == "embedded" {
                "embedded (built-in defaults)".to_string()
            } else {
                format!("agents={agents_src}, caches={caches_src}, probes={probes_src}")
            };

        Ok(Self {
            agents,
            caches,
            probes,
            source_label,
        })
    }
}

/// 返回编译期内嵌的默认 Agent 与缓存规则集（供安全护栏兜底，防止外置用户规则降级内置保护）
pub fn builtin_default_rules() -> (AgentsRuleSet, CachesRuleSet) {
    let agents = toml::from_str(DEFAULT_AGENTS_TOML).unwrap_or(AgentsRuleSet {
        schema_version: "0.1".to_string(),
        agent: Vec::new(),
    });
    let caches = toml::from_str(DEFAULT_CACHES_TOML).unwrap_or(CachesRuleSet {
        schema_version: "0.1".to_string(),
        cache_target: Vec::new(),
    });
    (agents, caches)
}

fn read_with_fallback(
    candidates: &[(String, PathBuf)],
    file_name: &str,
    default_content: &str,
) -> (String, String) {
    for (label, dir) in candidates {
        let path = dir.join(file_name);
        if path.is_file() {
            if let Ok(content) = fs::read_to_string(&path) {
                return (content, label.clone());
            }
        }
    }
    (default_content.to_string(), "embedded".to_string())
}

/// 检测指定目录是否存在绿色便携标记文件（`portable.flag` 或 `.portable`）
pub fn is_portable_mode_in(exe_dir: &Path) -> bool {
    exe_dir.join("portable.flag").is_file() || exe_dir.join(".portable").is_file()
}

/// 检测当前可执行文件同级目录（或其 cli/ 子目录的上级目录）是否处于绿色便携模式
pub fn is_portable_mode() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .map(|dir| {
            if is_portable_mode_in(&dir) {
                return true;
            }
            if dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("cli"))
            {
                if let Some(parent) = dir.parent() {
                    return is_portable_mode_in(parent);
                }
            }
            false
        })
        .unwrap_or(false)
}

/// 根据可执行文件目录解析应用数据目录（便携模式统一重定向至同级 `./data/`）
pub fn resolve_app_data_dir_for_exe(exe_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = exe_dir {
        if is_portable_mode_in(dir) {
            return dir.join("data");
        }
        // 兼容 Windows 便携包 cli/envpulse.exe 子目录布局，共享上层 ./data/
        if dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("cli"))
        {
            if let Some(parent) = dir.parent() {
                if is_portable_mode_in(parent) {
                    return parent.join("data");
                }
            }
        }
    }
    if let Some(base) = dirs::data_local_dir() {
        // 与 NSIS 默认安装目录 %LOCALAPPDATA%\EnvPulse 彻底隔离，防止覆盖/卸载冲突
        return base.join("EnvPulseData");
    }
    if let Some(home) = dirs::home_dir() {
        return home.join(".envpulse");
    }
    PathBuf::from(".envpulse")
}

pub fn app_data_dir() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    resolve_app_data_dir_for_exe(exe_dir.as_deref())
}

/// 返回结构化日志目录（遵循便携模式重定向）
pub fn app_logs_dir() -> PathBuf {
    app_data_dir().join("logs")
}

/// 导出内置默认规则到用户数据目录 rules/，方便用户自定义覆盖
pub fn init_user_rules_dir() -> Result<PathBuf> {
    let dir = app_data_dir().join("rules");
    fs::create_dir_all(&dir).with_context(|| format!("创建规则目录失败: {}", dir.display()))?;
    for (name, content) in [
        ("agents.toml", DEFAULT_AGENTS_TOML),
        ("caches.toml", DEFAULT_CACHES_TOML),
        ("probes.toml", DEFAULT_PROBES_TOML),
    ] {
        let target = dir.join(name);
        if !target.exists() {
            use std::io::Write;
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)
                .with_context(|| format!("创建临时规则文件失败: {}", dir.display()))?;
            tmp.write_all(content.as_bytes())
                .and_then(|_| tmp.as_file().sync_all())
                .with_context(|| format!("写入临时规则失败: {}", target.display()))?;
            tmp.persist(&target).map_err(|e| {
                anyhow::anyhow!("原子写入默认规则失败 {}: {}", target.display(), e.error)
            })?;
        }
    }
    Ok(dir)
}

fn resolve_named_var(var_name: &str) -> Option<String> {
    if let Ok(val) = std::env::var(var_name) {
        if !val.is_empty() {
            return Some(val);
        }
    }
    match var_name.to_ascii_uppercase().as_str() {
        "HOME" | "USERPROFILE" => dirs::home_dir().map(|p| p.to_string_lossy().to_string()),
        "LOCALAPPDATA" => dirs::data_local_dir().map(|p| p.to_string_lossy().to_string()),
        "APPDATA" => dirs::config_dir().map(|p| p.to_string_lossy().to_string()),
        _ => None,
    }
}

/// 跨平台展开常见环境变量与波浪线路径（%USERPROFILE%、%LOCALAPPDATA%、%APPDATA%、$HOME、${VAR}、~）
pub fn expand_path_vars(raw: &str) -> PathBuf {
    let normalized_leading: String;
    let work_str: &str = if raw == "~" {
        if let Some(home) = dirs::home_dir() {
            return home;
        }
        raw
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(home) = dirs::home_dir() {
            normalized_leading = format!(
                "{}{}{}",
                home.to_string_lossy(),
                std::path::MAIN_SEPARATOR,
                rest.replace(['/', '\\'], std::path::MAIN_SEPARATOR_STR)
            );
            normalized_leading.as_str()
        } else {
            raw
        }
    } else {
        raw
    };

    let mut out = String::with_capacity(work_str.len());
    let chars: Vec<char> = work_str.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end_rel) = chars[i + 1..].iter().position(|&c| c == '%') {
                let var_name: String = chars[i + 1..i + 1 + end_rel].iter().collect();
                if !var_name.is_empty()
                    && !var_name
                        .chars()
                        .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '%'))
                {
                    if let Some(val) = resolve_named_var(&var_name) {
                        out.push_str(&val);
                        i += end_rel + 2;
                        continue;
                    }
                }
            }
            out.push('%');
            i += 1;
            continue;
        }

        if chars[i] == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '{' {
                if let Some(end_rel) = chars[i + 2..].iter().position(|&c| c == '}') {
                    let var_name: String = chars[i + 2..i + 2 + end_rel].iter().collect();
                    if !var_name.is_empty()
                        && var_name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        if let Some(val) = resolve_named_var(&var_name) {
                            out.push_str(&val);
                            i += end_rel + 3;
                            continue;
                        }
                    }
                }
            } else if chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_' {
                let mut end = i + 2;
                while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_')
                {
                    end += 1;
                }
                let var_name: String = chars[i + 1..end].iter().collect();
                if let Some(val) = resolve_named_var(&var_name) {
                    out.push_str(&val);
                    i = end;
                    continue;
                }
            }
        }

        out.push(chars[i]);
        i += 1;
    }

    PathBuf::from(out)
}

fn deserialize_support_level<'de, D>(deserializer: D) -> std::result::Result<SupportLevel, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.to_ascii_lowercase().as_str() {
        "full" => Ok(SupportLevel::Full),
        "basic" => Ok(SupportLevel::Basic),
        "discovery" => Ok(SupportLevel::Discovery),
        other => Err(serde::de::Error::custom(format!(
            "未知 support_level: {other}"
        ))),
    }
}

fn deserialize_risk_level<'de, D>(deserializer: D) -> std::result::Result<CacheRiskLevel, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.to_ascii_lowercase().as_str() {
        "safe_cache" => Ok(CacheRiskLevel::SafeCache),
        "orphan_residue" => Ok(CacheRiskLevel::OrphanResidue),
        "protected_asset" => Ok(CacheRiskLevel::ProtectedAsset),
        "restricted" => Ok(CacheRiskLevel::Restricted),
        other => Err(serde::de::Error::custom(format!(
            "未知 risk_level: {other}"
        ))),
    }
}
