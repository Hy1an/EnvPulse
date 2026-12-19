use crate::platform::PathEntry;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

// ============================================================================
// 基础分级与证据模型
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SupportLevel {
    /// 识别 + 解析 + 深度体检 + 受控无损写入 + 快照与 Verify
    Full,
    /// 识别 + 只读解析 + 体检（不开放自动写回）
    Basic,
    /// 仅识别安装位置、版本、进程与磁盘占用
    Discovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum Severity {
    Blocker,
    Warning,
    #[default]
    Info,
}

/// UX 两级告警口径：需要处理的故障/风险 vs 可按需处理的优化建议
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueTier {
    ActionRequired,
    #[default]
    Optional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Confidence {
    /// 有直接实测或文件证据支撑
    #[default]
    Confirmed,
    /// 存在外部黑盒歧义（如代理分流规则、闭源内部设置），需人工核对
    NeedsReview,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    /// 证据来源，例如 "registry:HKCU\\Environment"、"probe:ipapi.is"
    pub source: String,
    /// 面向用户的简短中文摘要
    pub summary: String,
    /// 展开后可见的原始路径、命令输出或脱敏片段
    pub raw_detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    /// 规则码，例如 "NET_NO_PROXY_MISSING_LOOPBACK"
    pub rule_code: String,
    pub severity: Severity,
    #[serde(default)]
    pub issue_tier: IssueTier,
    pub confidence: Confidence,
    pub title: String,
    pub explanation: String,
    #[serde(default)]
    pub impact: String,
    pub affected_tools: Vec<String>,
    pub evidences: Vec<Evidence>,
    /// 若存在白名单安全修复器，则绑定对应计划 ID
    pub fix_plan_id: Option<String>,
}

pub fn classify_issue_tier(rule_code: &str) -> IssueTier {
    match rule_code {
        "READINESS_RUNTIME_MISSING"
        | "READINESS_POWERSHELL_POLICY"
        | "READINESS_BIN_NOT_IN_PATH"
        | "READINESS_MCP_COMMAND_MISSING"
        | "NET_DEAD_SYSTEM_PROXY"
        | "NET_PORT_DEAD_OR_MISMATCH"
        | "NET_IPV6_LEAK"
        | "NET_DNS_LEAK"
        | "NET_WEBRTC_LEAK"
        | "NET_AGENT_GEO_BLOCKED"
        | "NET_AGENT_DIRECT_LEAK"
        | "NET_MISSING_NO_PROXY_LOOPBACK"
        | "NET_NO_PROXY_MISSING_LOOPBACK"
        | "NET_SYS_ENV_DRIFT"
        | "NET_ENV_CASE_CONFLICT"
        | "NET_TOOL_OVERRIDE_CONFLICT"
        | "NET_TOOL_PROXY_CONFLICT"
        | "PATH_REG_TYPE_DOWNGRADED"
        | "MCP_HEALTH_ISSUES"
        | "MCP_CONFIG_PARSE_ERROR"
        | "PLUGIN_HEALTH_ISSUES" => IssueTier::ActionRequired,
        _ => IssueTier::Optional,
    }
}

pub fn default_impact_for_rule(rule_code: &str) -> &'static str {
    match rule_code {
        "READINESS_RUNTIME_MISSING" => {
            "依赖该运行时的 Agent 或 MCP 服务将无法启动；请前往「运行依赖」复制官方命令安装。"
        }
        "READINESS_POWERSHELL_POLICY" => {
            "通过 npm / pnpm 全局安装的命令行工具（如 claude、codex）在 PowerShell 中将被拦截；建议一键设为 RemoteSigned。"
        }
        "READINESS_BIN_NOT_IN_PATH" => {
            "终端输入相关 CLI 命令会提示“无法识别命令”；建议前往「运行依赖」将其一键追加到用户级 PATH。"
        }
        "READINESS_MCP_COMMAND_MISSING" => {
            "对应 Agent 启动时将无法拉起该 MCP 服务；请核对命令是否已安装或桌面端内置路径是否已更新。"
        }
        "READINESS_WIN_LONG_PATHS" => {
            "日常使用不受影响；仅在安装超深层依赖（超过 260 字符）时可能报路径错，可按需开启。"
        }
        "NET_DEAD_SYSTEM_PROXY" | "NET_PORT_DEAD_OR_MISMATCH" => {
            "系统代理指向了未启动的端口，网页、终端与 AI 客户端可能直接断网；请启动代理或关闭系统代理。"
        }
        "NET_IPV6_LEAK" | "NET_DNS_LEAK" | "NET_WEBRTC_LEAK" => {
            "部分流量绕过代理直连出网，可能暴露真实网络归属并触发接口风控；建议开启代理 TUN / Fake-IP 模式。"
        }
        "NET_AGENT_GEO_BLOCKED" | "NET_AGENT_DIRECT_LEAK" => {
            "对应工具连接官方网关受阻（直连漏网或出口地区受限）；建议开启 TUN 接管、配置终端代理或切换至可用节点 / 中转。"
        }
        "NET_MISSING_NO_PROXY_LOOPBACK" | "NET_NO_PROXY_MISSING_LOOPBACK" => {
            "访问本地 Ollama、LM Studio 或本地 MCP 服务时可能误走代理导致连接失败；建议补齐 localhost / 127.0.0.1 放行。"
        }
        "NET_TOOL_PROXY_CONFLICT"
        | "NET_SYS_ENV_DRIFT"
        | "NET_ENV_CASE_CONFLICT"
        | "NET_TOOL_OVERRIDE_CONFLICT" => {
            "终端、Git 或包管理器可能使用了与当前代理不一致的端口；建议统一代理环境变量或清理过期配置文件。"
        }
        "PATH_REG_TYPE_DOWNGRADED" => {
            "会导致 %USERPROFILE% 等系统变量无法自动展开，引发部分命令失效；建议前往「环境变量」一键恢复 REG_EXPAND_SZ。"
        }
        "MCP_HEALTH_ISSUES" | "MCP_CONFIG_PARSE_ERROR" => {
            "受影响的 MCP 服务将无法正常加载或鉴权报错；请根据明细补齐环境变量、修正语法或调整启动命令。"
        }
        "PLUGIN_HEALTH_ISSUES" => {
            "受影响的插件在运行时会被静默跳过或功能失效；建议前往「插件管理」检查入口路径并修复。"
        }
        "PATH_BROKEN_OR_DUPLICATE" => {
            "通常不影响当前运行，仅存在失效目录或冗余条目；可前往「环境变量」一键预览并清理用户级 PATH。"
        }
        "PATH_COMMAND_SHADOWING" => {
            "通常不影响当前运行，仅存在同名命令多版本优先级覆盖；可前往「环境变量」核对生效顺序或停用商店执行别名。"
        }
        "CACHE_SAFE_RECLAIMABLE" => {
            "不影响任何功能、模型权重或历史会话，仅占用磁盘空间；可前往「缓存清理」按需安全移入回收站。"
        }
        "SKILL_HEALTH_OR_DRIFT" => {
            "各工具仍可独立运行，但同一 Skill 在不同目录内容可能不一致；可在「MCP / Skills」通过共享目录统一复用。"
        }
        "AGENT_ORPHAN_CONFIG_RESIDUE" => {
            "可能是已卸载工具留下的历史目录，也可能是未加入 PATH 的桌面客户端；不影响当前使用，核对后可按需清理。"
        }
        "NET_EGRESS_RESTRICTED_REGION" | "NET_EGRESS_PROBE_FAILED" => {
            "仅作参考提示；若当前已使用自定义中转 API 或无需直连海外官方服务，可直接忽略。"
        }
        _ => "不影响核心功能，可根据实际使用需要选择处理或忽略。",
    }
}

pub fn enrich_finding(f: &mut Finding) {
    f.issue_tier = classify_issue_tier(&f.rule_code);
    if f.impact.trim().is_empty() {
        f.impact = default_impact_for_rule(&f.rule_code).to_string();
    }
}

// ============================================================================
// 简化版网络与出口 IP 体检模型
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpType {
    Residential,
    Datacenter,
    ProxyOrVpn,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitIpInfo {
    pub ip: String,
    pub country_code: String,
    pub region: Option<String>,
    pub isp: Option<String>,
    pub asn: Option<String>,
    pub ip_type: IpType,
    /// 是否处于常见 AI 服务受限地区（仅作客观参考提示）
    pub is_restricted_region: bool,
    /// 数据源名称，例如 "ipapi.is" / "ipinfo.io"
    pub provider: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EndpointStatus {
    DirectOk { latency_ms: u64 },
    ProxyOk { latency_ms: u64 },
    BlockedOrForbidden { status_code: u16 },
    TimeoutOrFailed { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointProbeResult {
    pub name: String,
    pub url: String,
    pub status: EndpointStatus,
}

/// 保留的 3 项高性价比本地代理防呆检查
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalProxyCheck {
    pub system_proxy_enabled: bool,
    pub system_proxy_server: Option<String>,
    /// 本机实测存活的常见代理端口（如 7897, 7890, 10808）
    pub active_local_ports: Vec<u16>,
    pub tun_detected: bool,
    /// 终端环境变量与本机存活代理/系统代理是否对齐
    pub env_aligned: bool,
    /// NO_PROXY 是否已放行 localhost 与 127.0.0.1
    pub no_proxy_has_loopback: bool,
    /// Git / npm / pip / uv 中与当前代理冲突的配置项
    pub tool_proxy_conflicts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Ipv6LeakStatus {
    #[default]
    Ipv6Disabled,
    Safe {
        direct_ipv6: Option<String>,
        proxy_ipv6: Option<String>,
        country_code: Option<String>,
    },
    Ipv6Leak {
        direct_ipv6: String,
        direct_country: String,
        proxy_country: Option<String>,
    },
    CheckFailed {
        reason: String,
    },
    Offline,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DnsLeakStatus {
    FakeIpTakenOver {
        resolved_ip: String,
    },
    Safe {
        dns_exit_ip: Option<String>,
        country_code: Option<String>,
    },
    DnsLeak {
        dns_exit_ip: String,
        dns_country: String,
        proxy_country: Option<String>,
    },
    CheckFailed {
        reason: String,
    },
    #[default]
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebRtcCandidate {
    pub candidate_type: String,
    pub ip: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebRtcGatherOutcome {
    #[default]
    Complete,
    Timeout,
    StunError,
    Unavailable,
    SetupFailed,
}

impl WebRtcGatherOutcome {
    pub fn description(self) -> &'static str {
        match self {
            Self::Complete => "采集完成，未获公网反射地址",
            Self::Timeout => "候选采集超时，未获公网反射地址",
            Self::StunError => "STUN 返回错误，未获公网反射地址",
            Self::Unavailable => "当前环境不支持 WebRTC",
            Self::SetupFailed => "无法启动 WebRTC 探测",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WebRtcLeakStatus {
    CheckFailed {
        reason: WebRtcGatherOutcome,
    },
    Safe {
        srflx_ips: Vec<String>,
    },
    WebRtcUdpLeak {
        exposed_ip: String,
        exposed_country: String,
        proxy_country: Option<String>,
    },
    Offline,
    #[default]
    Unchecked,
}

impl WebRtcLeakStatus {
    /// 生成不含任何 IP 明文的安全日志摘要（仅记录状态类型、候选数量与国家码）。
    pub fn log_summary(&self) -> String {
        match self {
            WebRtcLeakStatus::CheckFailed { reason } => format!("check_failed({reason:?})"),
            WebRtcLeakStatus::Safe { srflx_ips } => {
                format!("safe(srflx_count={})", srflx_ips.len())
            }
            WebRtcLeakStatus::WebRtcUdpLeak {
                exposed_country,
                proxy_country,
                ..
            } => format!(
                "leak(exposed_country={exposed_country}, proxy_country={})",
                proxy_country.as_deref().unwrap_or("none")
            ),
            WebRtcLeakStatus::Offline => "offline".to_string(),
            WebRtcLeakStatus::Unchecked => "unchecked".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LeakReport {
    pub ipv6: Ipv6LeakStatus,
    pub dns: DnsLeakStatus,
    pub webrtc: WebRtcLeakStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRouteKind {
    AgentProxy,
    EnvProxy,
    TunTakeover,
    CustomRelay,
    LocalModel,
    Direct,
    DirectLeak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentEgressVerdict {
    Allowed,
    GeoBlocked403,
    WafBlocked,
    CustomReachable,
    LocalReachable,
    TimeoutOrFailed,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEgressResult {
    pub tool_id: String,
    pub display_name: String,
    pub route_kind: AgentRouteKind,
    pub effective_proxy: Option<String>,
    pub target_url: String,
    pub target_host: String,
    #[serde(default)]
    pub policy_group: Option<String>,
    #[serde(default)]
    pub proxy_node: Option<String>,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub verdict: AgentEgressVerdict,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkHealthReport {
    /// 直连出口 IP（用于与代理出口对比，确认是否真的走上代理）
    pub direct_ip: Option<ExitIpInfo>,
    /// 走当前代理后的出口 IP 质量
    pub proxy_ip: Option<ExitIpInfo>,
    /// 常用开发与 AI 端点连通性
    pub endpoints: Vec<EndpointProbeResult>,
    /// 3 项本地代理防呆
    pub local_check: LocalProxyCheck,
    /// 三重泄露检测（IPv6 / DNS / WebRTC）
    #[serde(default)]
    pub leak_report: LeakReport,
    /// 本地已发现 Agent 真实路由与出口实测
    #[serde(default)]
    pub agent_egress: Vec<AgentEgressResult>,
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomIpProvider {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalLookupLink {
    pub id: String,
    pub name: String,
    pub url: String,
}

// ============================================================================
// 工具实例、进程归户与空间占用模型
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolRunState {
    Running,
    Installed,
    OrphanResidue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheRiskLevel {
    /// 绿色：确定可再生缓存，允许勾选移入回收站
    SafeCache,
    /// 黄色：已卸载工具的孤儿残留，默认不勾选
    OrphanResidue,
    /// 灰色：模型权重、对话记录、记忆与配置本体，强制锁定
    ProtectedAsset,
    /// 红色：被占用、无权限或身份不明，禁止自动处理
    Restricted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessUsage {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub memory_bytes: u64,
    pub is_mcp_child: bool,
    #[serde(default)]
    pub cmd: String,
    #[serde(default)]
    pub start_time: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskUsageBreakdown {
    /// 本体与运行时体积（硬链接去重后）
    pub core_bytes: u64,
    /// 可再生缓存体积（绿色）
    pub safe_cache_bytes: u64,
    /// 用户数据、对话与模型本体（灰色锁定）
    pub protected_data_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInstance {
    pub tool_id: String,
    pub display_name: String,
    #[serde(default)]
    pub category: String,
    pub support_level: SupportLevel,
    pub run_state: ToolRunState,
    pub version: Option<String>,
    pub install_source: Option<String>,
    pub executable_path: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
    #[serde(default)]
    pub mcp_capable: bool,
    #[serde(default)]
    pub skills_capable: bool,
    pub disk_usage: DiskUsageBreakdown,
    pub processes: Vec<ProcessUsage>,
}

// ============================================================================
// PATH、MCP/Skill 与缓存拓展报告模型
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandHit {
    pub path: PathBuf,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandShadow {
    pub command: String,
    pub hits: Vec<CommandHit>,
    pub has_shadowing: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PathHealthReport {
    pub static_entries: Vec<PathEntry>,
    pub shell_entries: Vec<String>,
    pub dynamic_entries: Vec<String>,
    pub missing_count: usize,
    pub duplicate_count: usize,
    pub user_path_is_expand_sz: Option<bool>,
    pub command_shadows: Vec<CommandShadow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum McpHealthStatus {
    Healthy,
    BrokenCommand,
    MissingEnv,
    LocalProxyRisk,
    ParseError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerHealth {
    pub agent_id: String,
    pub agent_name: String,
    pub server_name: String,
    pub command_or_url: String,
    pub enabled: bool,
    pub status: McpHealthStatus,
    pub detail: String,
    pub config_path: PathBuf,
    #[serde(default)]
    pub spec: Option<CanonicalMcpSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillHealth {
    pub agent_id: String,
    pub agent_name: String,
    pub skill_name: String,
    pub path: PathBuf,
    pub is_link: bool,
    pub broken_link: bool,
    pub frontmatter_valid: bool,
    pub content_sha256: Option<String>,
    pub version_drifted: bool,
    pub detail: String,
    #[serde(default)]
    pub target_path: Option<PathBuf>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub read_only_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSkillEntry {
    pub name: String,
    pub path: PathBuf,
    pub frontmatter_valid: bool,
    pub content_sha256: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CanonicalMcpTransport {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: std::collections::BTreeMap<String, String>,
    },
    Http {
        url: String,
        #[serde(default)]
        headers: std::collections::BTreeMap<String, String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalMcpSpec {
    pub name: String,
    pub transport: CanonicalMcpTransport,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginHost {
    Dsh,
    Pi,
    OpenCode,
    ClaudeCode,
}

impl PluginHost {
    pub fn display_name(&self) -> &'static str {
        match self {
            PluginHost::Dsh => "DeepSeek Harness",
            PluginHost::Pi => "Pi",
            PluginHost::OpenCode => "OpenCode",
            PluginHost::ClaudeCode => "Claude Code",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginSourceKind {
    Bundle,
    UserPatch,
    LocalDir,
    PackageRef,
    Marketplace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginHealth {
    Healthy,
    MissingEntry,
    ConfigMismatch,
    Orphan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginAsset {
    pub id: String,
    pub name: String,
    pub host_agent: PluginHost,
    pub scope: String,
    pub source_kind: PluginSourceKind,
    pub enabled: bool,
    pub path: PathBuf,
    pub config_path: Option<PathBuf>,
    pub disk_bytes: u64,
    pub health: PluginHealth,
    #[serde(default)]
    pub diagnostics: Vec<String>,
    #[serde(default)]
    pub can_toggle: bool,
    #[serde(default)]
    pub can_trash: bool,
    #[serde(default)]
    pub toggle_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginReport {
    #[serde(default)]
    pub plugins: Vec<PluginAsset>,
    #[serde(default)]
    pub dsh_profiles: Vec<String>,
    #[serde(default)]
    pub dsh_cli_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpConfigError {
    pub agent_id: String,
    pub agent_name: String,
    pub config_path: PathBuf,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpSkillReport {
    pub mcp_servers: Vec<McpServerHealth>,
    pub skills: Vec<SkillHealth>,
    #[serde(default)]
    pub config_errors: Vec<McpConfigError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheItemReport {
    pub id: String,
    pub display_name: String,
    pub owner_tool: String,
    pub risk_level: CacheRiskLevel,
    pub paths: Vec<PathBuf>,
    pub size_bytes: u64,
    pub file_count: u64,
    pub hardlink_deduped: bool,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheHealthReport {
    pub items: Vec<CacheItemReport>,
    pub total_safe_cache_bytes: u64,
    pub total_protected_bytes: u64,
    pub total_orphan_bytes: u64,
}

// ============================================================================
// 修复计划、指纹与环境总快照
// ============================================================================

/// 写前目标指纹，用于 TOCTOU 并发防覆盖校验
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetFingerprint {
    /// 统一资源标识，例如 "file://C:/Users/..." 或 "reg://HKCU/Environment/Path"
    pub target_uri: String,
    /// 文件内容或注册表值的 SHA-256 哈希
    pub content_sha256: String,
    pub modified_epoch_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDiff {
    pub target_uri: String,
    /// 注册表写入时注明原始类型（如 "REG_EXPAND_SZ"）
    pub value_kind_hint: Option<String>,
    pub before: String,
    pub after: String,
    /// 目标文件/路径写前是否已存在（Some(false) 表示新建文件，回滚时需删除）
    #[serde(default)]
    pub existed: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FixPlan {
    pub plan_id: String,
    pub finding_id: String,
    pub summary: String,
    #[serde(default)]
    pub impact: Option<String>,
    pub diffs: Vec<FileDiff>,
    pub requires_elevation: bool,
    pub can_rollback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VerifyStatus {
    Passed { message: String },
    FailedAndRolledBack { reason: String },
    RollbackFailed { reason: String, snapshot_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentSnapshot {
    pub snapshot_version: String,
    pub scan_id: String,
    pub platform: String,
    #[serde(default)]
    pub host_fingerprint: Option<String>,
    #[serde(default)]
    pub network_refresh_id: Option<String>,
    pub scanned_at_epoch_ms: u64,
    pub duration_ms: u64,
    pub tools: Vec<ToolInstance>,
    pub network: NetworkHealthReport,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeStatusKind {
    Ready,
    VersionTooLow,
    Missing,
    OptionalMissing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeCheckItem {
    pub id: String,
    pub display_name: String,
    pub status: RuntimeStatusKind,
    pub version: Option<String>,
    pub executable_path: Option<String>,
    pub min_version_hint: Option<String>,
    #[serde(default)]
    pub dependent_agents: Vec<String>,
    pub dependent_mcp_count: usize,
    pub issue_tier: IssueTier,
    pub install_hint: Option<String>,
    pub rule_code: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemGuardStatus {
    Ok,
    ActionRequired,
    Optional,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemGuardItem {
    pub id: String,
    pub display_name: String,
    pub status: SystemGuardStatus,
    pub issue_tier: IssueTier,
    pub current_value: String,
    pub summary: String,
    #[serde(default)]
    pub affected_tools: Vec<String>,
    pub can_auto_fix: bool,
    pub fix_kind: Option<String>,
    pub copy_command: Option<String>,
    #[serde(default)]
    pub missing_bin_dirs: Vec<String>,
    pub rule_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpCommandCheckItem {
    pub agent_id: String,
    pub agent_name: String,
    pub server_name: String,
    pub command: String,
    pub resolved_path: Option<String>,
    pub executable: bool,
    pub detail: String,
    pub install_hint: Option<String>,
    pub rule_code: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentReadinessKind {
    Ready,
    ServiceStopped,
    Blocked,
    MissingCredentials,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentReadinessSummary {
    pub tool_id: String,
    pub display_name: String,
    pub status: AgentReadinessKind,
    #[serde(default)]
    pub reasons: Vec<String>,
    pub has_credentials: bool,
    pub credential_note: String,
    pub network_ok: bool,
    pub deps_ok: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReadinessReport {
    #[serde(default)]
    pub runtimes: Vec<RuntimeCheckItem>,
    #[serde(default)]
    pub system_guards: Vec<SystemGuardItem>,
    #[serde(default)]
    pub mcp_commands: Vec<McpCommandCheckItem>,
    #[serde(default)]
    pub agent_summaries: Vec<AgentReadinessSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullScanReport {
    pub snapshot: EnvironmentSnapshot,
    pub path_report: PathHealthReport,
    pub mcp_skill_report: McpSkillReport,
    pub cache_report: CacheHealthReport,
    #[serde(default)]
    pub plugin_report: PluginReport,
    #[serde(default)]
    pub shared_skills: Vec<SharedSkillEntry>,
    #[serde(default)]
    pub readiness_report: ReadinessReport,
    pub egress_lookup_links: Vec<ExternalLookupLink>,
    pub offline_mode: bool,
    pub rules_source: String,
}
