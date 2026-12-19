export type SupportLevel = "Full" | "Basic" | "Discovery";
export type Severity = "Blocker" | "Warning" | "Info";
export type IssueTier = "action_required" | "optional";
export type Confidence = "Confirmed" | "NeedsReview";
export type IpType = "Residential" | "Datacenter" | "ProxyOrVpn" | "Unknown";
export type ToolRunState = "Running" | "Installed" | "OrphanResidue";
export type CacheRiskLevel =
  | "SafeCache"
  | "OrphanResidue"
  | "ProtectedAsset"
  | "Restricted";
export type PathScope = "User" | "System" | "ShellDynamic";
export type McpHealthStatus =
  | "Healthy"
  | "BrokenCommand"
  | "MissingEnv"
  | "LocalProxyRisk"
  | "ParseError";

export interface Evidence {
  source: string;
  summary: string;
  raw_detail: string;
}

export interface Finding {
  id: string;
  rule_code: string;
  severity: Severity;
  issue_tier?: IssueTier;
  confidence: Confidence;
  title: string;
  explanation: string;
  impact?: string;
  affected_tools: string[];
  evidences: Evidence[];
  fix_plan_id: string | null;
}

export interface ExitIpInfo {
  ip: string;
  country_code: string;
  region: string | null;
  isp: string | null;
  asn: string | null;
  ip_type: IpType;
  is_restricted_region: boolean;
  provider: string;
}

export type EndpointStatus =
  | { kind: "direct_ok"; latency_ms: number }
  | { kind: "proxy_ok"; latency_ms: number }
  | { kind: "blocked_or_forbidden"; status_code: number }
  | { kind: "timeout_or_failed"; reason: string };

export interface EndpointProbeResult {
  name: string;
  url: string;
  status: EndpointStatus;
}

export interface LocalProxyCheck {
  system_proxy_enabled: boolean;
  system_proxy_server: string | null;
  active_local_ports: number[];
  tun_detected: boolean;
  env_aligned: boolean;
  no_proxy_has_loopback: boolean;
  tool_proxy_conflicts: string[];
}

export type Ipv6LeakStatus =
  | { kind: "ipv6_disabled" }
  | {
      kind: "safe";
      direct_ipv6: string | null;
      proxy_ipv6: string | null;
      country_code: string | null;
    }
  | {
      kind: "ipv6_leak";
      direct_ipv6: string;
      direct_country: string;
      proxy_country: string | null;
    }
  | { kind: "check_failed"; reason: string }
  | { kind: "offline" };

export type DnsLeakStatus =
  | { kind: "fake_ip_taken_over"; resolved_ip: string }
  | {
      kind: "safe";
      dns_exit_ip: string | null;
      country_code: string | null;
    }
  | {
      kind: "dns_leak";
      dns_exit_ip: string;
      dns_country: string;
      proxy_country: string | null;
    }
  | { kind: "check_failed"; reason: string }
  | { kind: "offline" };

export interface WebRtcCandidate {
  candidate_type: string;
  ip: string;
  protocol: string;
}

export type WebRtcGatherOutcome = "complete" | "timeout" | "stun_error" | "unavailable" | "setup_failed";

export type WebRtcLeakStatus =
  | { kind: "check_failed"; reason: WebRtcGatherOutcome }
  | { kind: "safe"; srflx_ips: string[] }
  | {
      kind: "web_rtc_udp_leak";
      exposed_ip: string;
      exposed_country: string;
      proxy_country: string | null;
    }
  | { kind: "offline" }
  | { kind: "unchecked" };

export interface LeakReport {
  ipv6: Ipv6LeakStatus;
  dns: DnsLeakStatus;
  webrtc: WebRtcLeakStatus;
}

export type AgentRouteKind =
  | "agent_proxy"
  | "env_proxy"
  | "tun_takeover"
  | "custom_relay"
  | "local_model"
  | "direct"
  | "direct_leak";

export type AgentEgressVerdict =
  | "allowed"
  | "geo_blocked403"
  | "waf_blocked"
  | "custom_reachable"
  | "local_reachable"
  | "timeout_or_failed"
  | "offline";

export interface AgentEgressResult {
  tool_id: string;
  display_name: string;
  route_kind: AgentRouteKind;
  effective_proxy: string | null;
  target_url: string;
  target_host: string;
  policy_group?: string | null;
  proxy_node?: string | null;
  exit_ip: string | null;
  exit_country: string | null;
  verdict: AgentEgressVerdict;
  status_code: number | null;
  latency_ms: number | null;
  detail: string;
}

export interface NetworkHealthReport {
  direct_ip: ExitIpInfo | null;
  proxy_ip: ExitIpInfo | null;
  endpoints: EndpointProbeResult[];
  local_check: LocalProxyCheck;
  leak_report?: LeakReport;
  agent_egress?: AgentEgressResult[];
}

export interface ExternalLookupLink {
  id: string;
  name: string;
  url: string;
}

export interface NetworkRefreshPayload {
  network: NetworkHealthReport;
  egress_lookup_links: ExternalLookupLink[];
  findings: Finding[];
  readiness_report?: ReadinessReport | null;
  readiness_findings?: Finding[] | null;
  scan_id?: string | null;
  network_refresh_id?: string | null;
  persisted?: boolean;
}

export interface ProcessUsage {
  pid: number;
  ppid: number | null;
  start_time?: number | null;
  name: string;
  memory_bytes: number;
  is_mcp_child: boolean;
  cmd?: string;
}

export interface DiskUsageBreakdown {
  core_bytes: number;
  safe_cache_bytes: number;
  protected_data_bytes: number;
}

export interface ToolInstance {
  tool_id: string;
  display_name: string;
  category: string;
  support_level: SupportLevel;
  run_state: ToolRunState;
  version: string | null;
  install_source: string | null;
  executable_path: string | null;
  config_dir: string | null;
  mcp_capable?: boolean;
  skills_capable?: boolean;
  disk_usage: DiskUsageBreakdown;
  processes: ProcessUsage[];
}

export interface PathEntry {
  raw: string;
  expanded: string;
  exists: boolean;
  is_duplicate: boolean;
  scope: PathScope;
}

export interface CommandHit {
  path: string;
  active: boolean;
}

export interface CommandShadow {
  command: string;
  hits: CommandHit[];
  has_shadowing: boolean;
}

export interface PathHealthReport {
  static_entries: PathEntry[];
  shell_entries: string[];
  dynamic_entries: string[];
  missing_count: number;
  duplicate_count: number;
  user_path_is_expand_sz: boolean | null;
  command_shadows: CommandShadow[];
}

export interface McpServerHealth {
  agent_id: string;
  agent_name: string;
  server_name: string;
  command_or_url: string;
  enabled: boolean;
  status: McpHealthStatus;
  detail: string;
  config_path: string;
  spec?: CanonicalMcpSpec | null;
}

export interface SkillHealth {
  agent_id: string;
  agent_name: string;
  skill_name: string;
  path: string;
  is_link: boolean;
  broken_link: boolean;
  frontmatter_valid: boolean;
  content_sha256: string | null;
  version_drifted: boolean;
  detail: string;
  target_path?: string | null;
  read_only?: boolean;
  read_only_reason?: string | null;
}

export interface SharedSkillEntry {
  name: string;
  path: string;
  frontmatter_valid: boolean;
  content_sha256: string | null;
  detail: string;
}

export type CanonicalMcpTransport =
  | {
      type: "stdio";
      command: string;
      args: string[];
      env: Record<string, string>;
    }
  | {
      type: "http";
      url: string;
      headers: Record<string, string>;
    };

export interface CanonicalMcpSpec {
  name: string;
  transport: CanonicalMcpTransport;
  enabled: boolean;
}

export type McpSyncOp =
  | { op: "enable"; spec: CanonicalMcpSpec }
  | { op: "disable"; mcp_name: string }
  | {
      op: "patch_env";
      mcp_name: string;
      env_updates: Record<string, string>;
    };

export type PluginHost = "dsh" | "pi" | "open_code" | "claude_code";
export type PluginSourceKind =
  | "bundle"
  | "user_patch"
  | "local_dir"
  | "package_ref"
  | "marketplace";
export type PluginHealth =
  | "healthy"
  | "missing_entry"
  | "config_mismatch"
  | "orphan";

export interface PluginAsset {
  id: string;
  name: string;
  host_agent: PluginHost;
  scope: string;
  source_kind: PluginSourceKind;
  enabled: boolean;
  path: string;
  config_path: string | null;
  disk_bytes: number;
  health: PluginHealth;
  diagnostics: string[];
  can_toggle: boolean;
  can_trash: boolean;
  toggle_key?: string | null;
}

export interface PluginReport {
  plugins: PluginAsset[];
  dsh_profiles: string[];
  dsh_cli_available: boolean;
}

export interface DshCliResult {
  snapshot_id: string;
  exit_code: number;
  stdout: string;
  stderr: string;
}

export interface McpConfigError {
  agent_id: string;
  agent_name: string;
  config_path: string;
  detail: string;
}

export interface McpSkillReport {
  mcp_servers: McpServerHealth[];
  skills: SkillHealth[];
  config_errors?: McpConfigError[];
}

export interface CacheItemReport {
  id: string;
  display_name: string;
  owner_tool: string;
  risk_level: CacheRiskLevel;
  paths: string[];
  size_bytes: number;
  file_count: number;
  hardlink_deduped: boolean;
  description: string;
}

export interface CacheHealthReport {
  items: CacheItemReport[];
  total_safe_cache_bytes: number;
  total_protected_bytes: number;
  total_orphan_bytes: number;
}

export interface EnvironmentSnapshot {
  snapshot_version: string;
  scan_id: string;
  platform: string;
  network_refresh_id?: string | null;
  scanned_at_epoch_ms: number;
  duration_ms: number;
  tools: ToolInstance[];
  network: NetworkHealthReport;
  findings: Finding[];
}

export type RuntimeStatusKind =
  | "ready"
  | "version_too_low"
  | "missing"
  | "optional_missing";

export interface RuntimeCheckItem {
  id: string;
  display_name: string;
  status: RuntimeStatusKind;
  version: string | null;
  executable_path: string | null;
  min_version_hint: string | null;
  dependent_agents: string[];
  dependent_mcp_count: number;
  issue_tier: IssueTier;
  install_hint: string | null;
  rule_code: string;
}

export type SystemGuardStatus =
  | "ok"
  | "action_required"
  | "optional"
  | "not_applicable";

export interface SystemGuardItem {
  id: string;
  display_name: string;
  status: SystemGuardStatus;
  issue_tier: IssueTier;
  current_value: string;
  summary: string;
  affected_tools: string[];
  can_auto_fix: boolean;
  fix_kind: string | null;
  copy_command: string | null;
  missing_bin_dirs: string[];
  rule_code: string;
}

export interface McpCommandCheckItem {
  agent_id: string;
  agent_name: string;
  server_name: string;
  command: string;
  resolved_path: string | null;
  executable: boolean;
  detail: string;
  install_hint: string | null;
  rule_code: string;
}

export type AgentReadinessKind =
  | "ready"
  | "service_stopped"
  | "blocked"
  | "missing_credentials";

export interface AgentReadinessSummary {
  tool_id: string;
  display_name: string;
  status: AgentReadinessKind;
  reasons: string[];
  has_credentials: boolean;
  credential_note: string;
  network_ok: boolean;
  deps_ok: boolean;
}

export interface ReadinessReport {
  runtimes: RuntimeCheckItem[];
  system_guards: SystemGuardItem[];
  mcp_commands: McpCommandCheckItem[];
  agent_summaries: AgentReadinessSummary[];
}

export interface FullScanReport {
  snapshot: EnvironmentSnapshot;
  path_report: PathHealthReport;
  mcp_skill_report: McpSkillReport;
  cache_report: CacheHealthReport;
  plugin_report?: PluginReport;
  shared_skills?: SharedSkillEntry[];
  readiness_report?: ReadinessReport;
  egress_lookup_links: ExternalLookupLink[];
  offline_mode: boolean;
  rules_source: string;
}

export interface SnapshotFileBackup {
  original_path: string;
  backup_filename: string;
}

export interface TargetFingerprint {
  target_uri: string;
  content_sha256: string;
  modified_epoch_ms: number | null;
}

export interface FileDiff {
  target_uri: string;
  value_kind_hint: string | null;
  before: string;
  after: string;
  existed?: boolean | null;
}

export interface FixPlan {
  plan_id: string;
  finding_id: string;
  summary: string;
  impact?: string | null;
  diffs: FileDiff[];
  requires_elevation: boolean;
  can_rollback: boolean;
}

export type VerifyStatus =
  | { status: "passed"; message: string }
  | { status: "failed_and_rolled_back"; reason: string }
  | { status: "rollback_failed"; reason: string; snapshot_id: string };

export interface SnapshotMeta {
  snapshot_id: string;
  created_at: string;
  description: string;
  kind?: string;
  fingerprints?: TargetFingerprint[];
  file_backups?: SnapshotFileBackup[];
  created_files?: string[];
  dir_backups?: Array<{ original_path: string; backup_dirname: string }>;
  created_links?: string[];
  diffs?: FileDiff[];
  rolled_back_at?: string | null;
}

export interface RollbackReport {
  meta: SnapshotMeta;
  verified: boolean;
  needs_confirmation?: boolean;
  conflict_diff?: SnapshotDiffDetail | null;
  message: string;
}

export interface SnapshotDiffItem {
  original_path: string;
  added_lines: number;
  removed_lines: number;
  unified_diff: string;
}

export interface SnapshotDiffDetail {
  snapshot_id: string;
  diffs: SnapshotDiffItem[];
}

export interface CleanFailureItem {
  path: string;
  reason: string;
}

export interface CachePreviewPathEntry {
  path: string;
  size_bytes: number;
  file_count: number;
  blocked_reason: string | null;
}

export interface CachePreviewItem {
  id: string;
  display_name: string;
  risk_level: CacheRiskLevel;
  hardlink_deduped: boolean;
  total_bytes: number;
  total_files: number;
  paths: CachePreviewPathEntry[];
}

export interface CacheCleanPreviewReport {
  items: CachePreviewItem[];
  skipped_items: CleanFailureItem[];
  estimated_free_bytes: number;
  total_files: number;
  total_paths: number;
}

export interface CleanCacheReport {
  snapshot_id: string;
  cleaned_ids: string[];
  freed_bytes: number;
  failed_items: CleanFailureItem[];
}

export interface TerminateProcessReport {
  terminated_pids: number[];
  message: string;
}

export interface ByokTestResult {
  ok: boolean;
  message: string;
  latency_ms: number;
}

export interface AppRuntimeInfo {
  version: string;
  portable_mode: boolean;
  data_dir: string;
  logs_dir: string;
  os_info: string;
  webview_version: string;
  rules_source: string;
}

export type ThemePreference = "dark" | "light" | "system";

export interface CustomIpProvider {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
}

export type ByokProtocol =
  | "openai_chat"
  | "openai_responses"
  | "anthropic"
  | "gemini";

export interface AppSettings {
  theme: ThemePreference;
  privacyMask: boolean;
  autoScanOnLaunch: boolean;
  offline: boolean;
  preferredIpProvider: string;
  customIpProviders: CustomIpProvider[];
  customProxyPort: string;
  probeTimeoutMs: number;
  byokProtocol?: ByokProtocol;
  byokBaseUrl: string;
  byokModel: string;
  ignoredRuleCodes: string[];
  snapshotRetention: number;
  sharedSkillsDir?: string;
}
