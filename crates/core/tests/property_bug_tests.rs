#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Property-based regression suite turning every bug ever fixed in EnvPulse into shrinking invariants:
//! 1. Privacy Redaction (public/compressed/IPv4-mapped IPv6, multi-OS home paths, proxy auth, key prefixes, KV secrets, relay hosts) & Markdown fence balancing
//! 2. BYOK URL loopback spoofing guard & zero-latency key/URL validation
//! 3. TOCTOU fingerprint equality, safe IDs, single-use action-bound plans, clock-window validation & file/dir snapshot rollback + tamper confirmation
//! 4. Lossless MCP codecs across all 4 dialects (CST escaping, BOM, comments, headers, legacy OpenCode `mcpServers`, non-object rejection, absent sentinel & idempotent Disable)
//! 5. Plugin security redlines (`cordis.yml`/credentials/ADS/`..`), host filename allowlists & lossless JSON/JSONC/YAML toggles
//! 6. Skill name validation, deterministic order-independent directory hashing & same-path Promote rejection
//! 7. Path normalization (`..` collapsing), nested dir pruning / no double-counting, PATH cleanup (`%VAR%` preservation + `REG_EXPAND_SZ`), & PATH append quote stripping/idempotence
//! 8. Shared-directory orphan protection (`~/.gemini` vs Antigravity) & PID/system/self process-kill protection
//! 9. Network leak classifiers (Fake-IP `198.18.0.0/15`, IPv6, DNS, WebRTC), Agent egress routing (Electron GUI system proxy vs DeepSeek direct), API response precedence & Clash rule isolation
//! 10. Runtime readiness gating (Node semver, PS execution policy GPO precedence, runtime tier) & portable layout / issue-tier parity

use envpulse_core::doctor::byok::{
    is_local_base_url, test_byok_connection, test_byok_connection_with_protocol,
};
use envpulse_core::doctor::redact::{
    redact_public_ip, redact_relay_host, redact_text, redact_text_with_public_ips,
};
use envpulse_core::doctor::report::generate_markdown_report;
use envpulse_core::model::{
    classify_issue_tier, default_impact_for_rule, AgentEgressVerdict, AgentRouteKind,
    CacheHealthReport, CacheRiskLevel, CanonicalMcpSpec, CanonicalMcpTransport, Confidence,
    DnsLeakStatus, EnvironmentSnapshot, Evidence, Finding, FixPlan, FullScanReport, Ipv6LeakStatus,
    IssueTier, LeakReport, LocalProxyCheck, McpSkillReport, NetworkHealthReport, PathHealthReport,
    PluginHost, PluginReport, ReadinessReport, RuntimeStatusKind, Severity, SupportLevel,
    TargetFingerprint, VerifyStatus, WebRtcCandidate, WebRtcLeakStatus,
};
use envpulse_core::platform::{
    current_platform, PathEntry, PathScope, PlatformAdapter, PlatformKind, SystemProxyInfo,
};
use envpulse_core::probe::agent_egress::{
    classify_api_response, resolve_agent_route, AgentContextInput, OfficialProvider,
};
use envpulse_core::probe::clash_rules::{ClashRuleEngine, ClashRuleEntry, ClashRuleKind};
use envpulse_core::probe::leak::{
    classify_dns_leak, classify_ipv6_leak, classify_webrtc_leak, is_fake_ip_v4,
    is_private_or_local_ip,
};
use envpulse_core::probe::readiness::{
    classify_runtime_status, parse_node_major, parse_powershell_execution_policy,
};
use envpulse_core::repair::executor::{
    clean_cache_items, clean_cache_items_in, preview_cache_clean, terminate_process_checked,
};
use envpulse_core::repair::guard::{
    assert_fingerprints_unchanged, compute_text_fingerprint, SafeFixer,
};
use envpulse_core::repair::mcp_codec::{
    patch_mcp_env, read_mcp_spec, redact_sensitive_diff, remove_mcp, upsert_mcp, McpDialect,
};
use envpulse_core::repair::mcp_fixer::{McpSyncFixer, McpSyncOp};
use envpulse_core::repair::path_fixer::PathCleanupFixer;
use envpulse_core::repair::plugin_fixer::{
    assert_safe_plugin_target_path, toggle_claude_plugin_json, toggle_dsh_patch_yaml,
    toggle_opencode_plugin_jsonc, toggle_pi_extension_json, trash_local_plugin_path_in,
    PluginToggleFixer,
};
use envpulse_core::repair::readiness_fixer::PathAppendFixer;
use envpulse_core::repair::skill_fixer::{
    compute_dir_content_sha256, validate_skill_name, SkillSyncFixer, SkillSyncOp,
};
use envpulse_core::repair::snapshot::{
    compute_action_hash, create_snapshot_full_in, create_snapshot_in,
    create_snapshot_with_diffs_in, load_snapshot_retention_in,
    merge_network_refresh_into_latest_in, patch_latest_scan_webrtc_bound_in,
    patch_latest_scan_webrtc_in, rollback_snapshot_with_platform_force_in,
    rollback_snapshot_with_platform_in, save_plan_with_action_in, save_snapshot_retention_in,
    validate_safe_id, verify_and_consume_plan_in, NetworkRefreshMerge, SnapshotMeta,
    WebRtcPatchBinding,
};
use envpulse_core::rules::{
    expand_path_vars, is_portable_mode_in, resolve_app_data_dir_for_exe, AgentPathSpec, AgentRule,
    AgentsRuleSet, CacheDirsSpec, CacheTargetRule, CachesRuleSet, PlatformAgentPaths,
    PlatformCachePaths,
};
use envpulse_core::scanner::cache::{
    is_unsafe_orphan_dir, measure_dirs_bytes, norm_path_str, path_is_same_or_under_norm,
    prune_nested_dirs,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use tempfile::TempDir;

// ============================================================================
// Shared Generators & Mock Platforms
// ============================================================================

fn shared_rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Runtime::new().unwrap())
}

fn is_public_ipv4_octets(a: u8, b: u8) -> bool {
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 224)
}

fn public_ipv4_strategy() -> impl Strategy<Value = Ipv4Addr> {
    (any::<u8>(), any::<u8>(), any::<u8>(), any::<u8>())
        .prop_filter("must be public routable IPv4", |(a, b, _, _)| {
            is_public_ipv4_octets(*a, *b)
        })
        .prop_map(|(a, b, c, d)| Ipv4Addr::new(a, b, c, d))
}

fn global_unicast_ipv6_strategy() -> impl Strategy<Value = Ipv6Addr> {
    (
        0x2000u16..=0x3fffu16,
        1u16..=0xfffeu16,
        0u16..=0xffu16,
        0u16..=0xffffu16,
        0u16..=0xffffu16,
    )
        .prop_map(|(s0, s1, s2, s6, s7)| {
            if s2 == 0 {
                Ipv6Addr::new(s0, s1, 0, 0, 0, 0, 0, s7.max(1))
            } else {
                Ipv6Addr::new(s0, s1, s2, 0x10, 0x20, 0, s6, s7.max(1))
            }
        })
}

fn safe_ident_strategy() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_-]{2,18}"
}

fn cst_text_strategy() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_./:\\\\\" \\t\\n=-]{1,28}"
}

fn portable_filename_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z]{3,10}\\.txt",
        "[a-z]{2,8} [a-z]{2,8}\\.json",
        "配置_[0-9]{2,4}\\.toml",
    ]
}

struct NoopWritePlatform {
    kind: PlatformKind,
}

impl Default for NoopWritePlatform {
    fn default() -> Self {
        Self {
            kind: if cfg!(windows) {
                PlatformKind::Windows
            } else {
                PlatformKind::Linux
            },
        }
    }
}

impl PlatformAdapter for NoopWritePlatform {
    fn platform_kind(&self) -> PlatformKind {
        self.kind
    }
    fn read_system_proxy(&self) -> anyhow::Result<SystemProxyInfo> {
        Ok(SystemProxyInfo::default())
    }
    fn detect_tun_interface(&self) -> anyhow::Result<bool> {
        Ok(false)
    }
    fn read_static_path(&self) -> anyhow::Result<Vec<PathEntry>> {
        Ok(Vec::new())
    }
    fn read_shell_path(&self) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn write_user_path(&self, _entries: &[String]) -> anyhow::Result<()> {
        Ok(())
    }
    fn file_unique_id(&self, _path: &Path) -> anyhow::Result<(u64, u64)> {
        Ok((1, 1))
    }
    fn create_skill_link(&self, _target_dir: &Path, _link_path: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    fn delete_skill_link(&self, _link_path: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    fn read_skill_link_target(&self, _link_path: &Path) -> Option<PathBuf> {
        None
    }
    fn move_to_safe_trash(&self, path: &Path) -> anyhow::Result<Option<PathBuf>> {
        let _ = fs::remove_dir_all(path);
        Ok(None)
    }
}

struct MockPathPlatform {
    kind: PlatformKind,
    system_entries: Vec<PathEntry>,
    user_entries: Mutex<Vec<String>>,
    expand_sz: Mutex<Option<bool>>,
}

impl MockPathPlatform {
    fn new(
        kind: PlatformKind,
        system_raws: Vec<(String, bool)>,
        user_entries: Vec<String>,
        expand_sz: Option<bool>,
    ) -> Self {
        let system_entries = system_raws
            .into_iter()
            .map(|(raw, exists)| PathEntry {
                raw: raw.clone(),
                expanded: expand_path_vars(&raw),
                exists,
                is_duplicate: false,
                scope: PathScope::System,
            })
            .collect();
        Self {
            kind,
            system_entries,
            user_entries: Mutex::new(user_entries),
            expand_sz: Mutex::new(expand_sz),
        }
    }

    fn current_user_entries(&self) -> Vec<String> {
        self.user_entries.lock().unwrap().clone()
    }
}

impl PlatformAdapter for MockPathPlatform {
    fn platform_kind(&self) -> PlatformKind {
        self.kind
    }
    fn read_system_proxy(&self) -> anyhow::Result<SystemProxyInfo> {
        Ok(SystemProxyInfo::default())
    }
    fn detect_tun_interface(&self) -> anyhow::Result<bool> {
        Ok(false)
    }
    fn read_static_path(&self) -> anyhow::Result<Vec<PathEntry>> {
        let mut all = self.system_entries.clone();
        for raw in self.user_entries.lock().unwrap().iter() {
            let expanded = expand_path_vars(raw);
            let exp_str = expanded.to_string_lossy();
            let has_unexpanded = exp_str.contains('%') || exp_str.contains('$');
            let exists = has_unexpanded || expanded.exists();
            all.push(PathEntry {
                raw: raw.clone(),
                expanded,
                exists,
                is_duplicate: false,
                scope: PathScope::User,
            });
        }
        Ok(all)
    }
    fn read_managed_user_path(&self) -> anyhow::Result<Option<Vec<String>>> {
        if self.kind == PlatformKind::Linux {
            Ok(Some(self.user_entries.lock().unwrap().clone()))
        } else {
            Ok(None)
        }
    }
    fn user_path_is_expand_sz(&self) -> Option<bool> {
        if self.kind == PlatformKind::Windows {
            *self.expand_sz.lock().unwrap()
        } else {
            None
        }
    }
    fn read_shell_path(&self) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn write_user_path(&self, entries: &[String]) -> anyhow::Result<()> {
        *self.user_entries.lock().unwrap() = entries.to_vec();
        if self.kind == PlatformKind::Windows {
            *self.expand_sz.lock().unwrap() = Some(true);
        }
        Ok(())
    }
    fn file_unique_id(&self, _path: &Path) -> anyhow::Result<(u64, u64)> {
        Ok((1, 1))
    }
    fn create_skill_link(&self, _target_dir: &Path, _link_path: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    fn delete_skill_link(&self, _link_path: &Path) -> anyhow::Result<()> {
        Ok(())
    }
    fn read_skill_link_target(&self, _link_path: &Path) -> Option<PathBuf> {
        None
    }
    fn move_to_safe_trash(&self, _path: &Path) -> anyhow::Result<Option<PathBuf>> {
        Ok(None)
    }
}

fn minimal_report(findings: Vec<Finding>) -> FullScanReport {
    FullScanReport {
        snapshot: EnvironmentSnapshot {
            snapshot_version: "0.1.0".to_string(),
            scan_id: "prop-scan".to_string(),
            platform: "windows".to_string(),
            host_fingerprint: None,
            network_refresh_id: None,
            scanned_at_epoch_ms: 0,
            duration_ms: 100,
            tools: Vec::new(),
            network: NetworkHealthReport {
                direct_ip: None,
                proxy_ip: None,
                endpoints: Vec::new(),
                local_check: LocalProxyCheck::default(),
                leak_report: LeakReport::default(),
                agent_egress: Vec::new(),
            },
            findings,
        },
        path_report: PathHealthReport::default(),
        mcp_skill_report: McpSkillReport::default(),
        cache_report: CacheHealthReport::default(),
        plugin_report: PluginReport::default(),
        shared_skills: Vec::new(),
        readiness_report: ReadinessReport::default(),
        egress_lookup_links: Vec::new(),
        offline_mode: true,
        rules_source: "embedded".to_string(),
    }
}

fn find_unwrapped_fence_runs(markdown: &str) -> Vec<usize> {
    markdown
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if !trimmed.is_empty() && trimmed.chars().all(|c| c == '`') {
                Some(trimmed.len())
            } else {
                None
            }
        })
        .collect()
}

fn make_agent_rule_with_dirs(id: &str, cfg_dir: &Path, data_dirs: Vec<PathBuf>) -> AgentRule {
    let spec = AgentPathSpec {
        config_dir: Some(cfg_dir.to_string_lossy().to_string()),
        data_dirs: data_dirs
            .into_iter()
            .map(|d| d.to_string_lossy().to_string())
            .collect(),
        ..Default::default()
    };
    AgentRule {
        id: id.to_string(),
        display_name: id.to_string(),
        category: "ai_coding".to_string(),
        support_level: SupportLevel::Full,
        paths: Some(PlatformAgentPaths {
            windows: Some(spec.clone()),
            linux: Some(spec),
        }),
        ..Default::default()
    }
}

// ============================================================================
// 1. Privacy Redaction & Markdown Report Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: public IPv4 leaks & accidental masking of 127.0.0.0/8 loopback in redaction outputs
    #[test]
    fn prop_redact_public_ipv4_and_loopback(
        pub_ip in public_ipv4_strategy(),
        loop_b in any::<u8>(),
        loop_c in any::<u8>(),
        loop_d in any::<u8>(),
    ) {
        let pub_str = pub_ip.to_string();
        let o = pub_ip.octets();
        let expected_prefix = format!("{}.{}.{}.***", o[0], o[1], o[2]);
        prop_assert_eq!(redact_public_ip(&pub_str), expected_prefix.clone());

        let loop_ip = format!("127.{loop_b}.{loop_c}.{loop_d}");
        let text = format!("egress={pub_str} local={loop_ip}");
        let redacted = redact_text_with_public_ips(&text);
        prop_assert!(!redacted.contains(&pub_str));
        prop_assert!(redacted.contains(&expected_prefix));
        prop_assert!(redacted.contains(&loop_ip));
    }

    // Bug: compressed IPv6 & ::ffff:a.b.c.d IPv4-mapped IPv6 bypass public-IP redaction (invariant #1)
    #[test]
    fn prop_redact_public_compressed_and_ipv4_mapped_ipv6(
        v6 in global_unicast_ipv6_strategy(),
        mapped_pub in public_ipv4_strategy(),
        loop_d in any::<u8>(),
        ula_b in 0u16..=0xffffu16,
    ) {
        let v6_str = v6.to_string();
        let mapped_pub_str = format!("::ffff:{mapped_pub}");
        let mapped_loop_str = format!("::ffff:127.0.0.{loop_d}");
        let ula_str = format!("fd{:02x}::1", ula_b & 0xff);

        let line = format!("v6={v6_str} m={mapped_pub_str} l={mapped_loop_str} lb=::1 u={ula_str}");
        let masked = redact_text_with_public_ips(&line);

        let mo = mapped_pub.octets();
        let expected_mapped = format!("::ffff:{}.{}.{}.***", mo[0], mo[1], mo[2]);
        let mapped_pub_plain = mapped_pub.to_string();
        prop_assert!(!masked.contains(&v6_str), "leaked global IPv6: {:?}", masked);
        prop_assert!(!masked.contains(&mapped_pub_plain), "leaked mapped IPv4: {:?}", masked);
        prop_assert!(masked.contains(&expected_mapped), "expected mapped mask in {:?}", masked);
        prop_assert!(masked.contains(&mapped_loop_str), "loopback mapped should stay intact: {:?}", masked);
        prop_assert!(masked.contains("::1"));
        prop_assert!(masked.contains(&ula_str));
    }

    // Bug: incomplete user-path redaction (forward slashes, macOS /Users, WSL /mnt/*/Users) & socks4 proxy auth leakage
    #[test]
    fn prop_redact_all_os_user_paths_and_proxy_auth(
        uname in "usr[a-z0-9]{8,14}",
        puser in "puser[a-z0-9]{4,10}",
        ppass in "ppass[a-z0-9]{6,12}",
        scheme in prop_oneof![
            Just("http"),
            Just("https"),
            Just("socks4"),
            Just("socks4a"),
            Just("socks5"),
            Just("socks5h"),
        ],
    ) {
        let sample = format!(
            "w1=C:\\Users\\{uname}\\.claude w2=C:/Users/{uname}/.codex \
             w3=file:///C:/Users/{uname}/cfg.json mac=/Users/{uname}/work \
             lin=/home/{uname}/bin wsl=/mnt/c/Users/{uname}/proj \
             p={scheme}://{puser}:{ppass}@127.0.0.1:7897"
        );
        let masked = redact_text(&sample);
        let expected_proxy = format!("{scheme}://***:***@127.0.0.1:7897");
        prop_assert!(!masked.contains(&uname), "username leaked in: {:?}", masked);
        prop_assert!(!masked.contains(&puser), "proxy user leaked in: {:?}", masked);
        prop_assert!(!masked.contains(&ppass), "proxy pass leaked in: {:?}", masked);
        prop_assert!(masked.contains(&expected_proxy));
    }

    // Bug: missing AI key prefixes (hf_, gsk_, xai-, github_pat_, AIza), KV secret leakage in previews, and redaction non-idempotence
    #[test]
    fn prop_redact_key_prefixes_kv_secrets_diff_and_idempotence(
        tail in "[A-Za-z0-9]{16,24}",
        prefix in prop_oneof![
            Just("sk-"),
            Just("ghp_"),
            Just("gho_"),
            Just("github_pat_"),
            Just("hf_"),
            Just("gsk_"),
            Just("xai-"),
            Just("AIza"),
            Just("xoxb-"),
            Just("AKIA"),
        ],
        key_name in prop_oneof![
            Just("OPENAI_API_KEY"),
            Just("AUTH_TOKEN"),
            Just("DB_PASSWORD"),
            Just("CLIENT_SECRET"),
        ],
        raw_val in "secval_[a-zA-Z0-9]{10,16}",
    ) {
        let token = if prefix == "AKIA" {
            format!("AKIA{}", tail[..16].to_ascii_uppercase())
        } else {
            format!("{prefix}{tail}")
        };
        let sample = format!(
            "{{\"k\":\"{token}\", \"{key_name}\": \"{raw_val}\"}}\n{key_name} = '{raw_val}'"
        );
        let masked_once = redact_text(&sample);
        let masked_twice = redact_text(&masked_once);
        prop_assert!(!masked_once.contains(&token), "token leaked: {:?}", masked_once);
        prop_assert!(!masked_once.contains(&raw_val), "kv leaked: {:?}", masked_once);
        prop_assert_eq!(masked_once, masked_twice, "redact_text must be idempotent");

        let diff_masked = redact_sensitive_diff(&sample);
        prop_assert!(!diff_masked.contains(&token));
        prop_assert!(!diff_masked.contains(&raw_val));
    }

    // Bug: custom relay domains exposed & proxy auth/scheme/path mishandled in redact_relay_host
    #[test]
    fn prop_redact_relay_host_official_custom_and_auth(
        official in prop_oneof![
            Just("api.openai.com"),
            Just("api.anthropic.com"),
            Just("generativelanguage.googleapis.com"),
            Just("api.github.com"),
            Just("huggingface.co"),
            Just("api.deepseek.com"),
            Just("openrouter.ai"),
            Just("api.x.ai"),
        ],
        sub in "[a-z]{4,8}",
        mid in "[a-z]{5,9}",
        tld in prop_oneof![Just("com"), Just("net"), Just("io")],
        u in "usr[0-9]{4}",
        p in "pwd[0-9]{5}",
        port in 1025u16..=65000u16,
    ) {
        prop_assert_eq!(redact_relay_host(official), official);
        let official_url = format!("https://{u}:{p}@{official}:{port}/v1");
        let official_masked = redact_relay_host(&official_url);
        prop_assert!(!official_masked.contains(&u));
        prop_assert!(!official_masked.contains(&p));
        prop_assert!(official_masked.contains(official));

        let custom_url = format!("https://{u}:{p}@{sub}.{mid}.{tld}:{port}/v1/chat");
        let custom_masked = redact_relay_host(&custom_url);
        let expected_port = format!(":{port}");
        prop_assert!(!custom_masked.contains(&u));
        prop_assert!(!custom_masked.contains(&p));
        prop_assert!(!custom_masked.contains(&mid), "custom middle label leaked: {:?}", custom_masked);
        prop_assert!(custom_masked.contains(&expected_port));
    }

    // Bug: Findings & error logs leaked secrets in exported Markdown, and backtick runs broke fenced code blocks
    #[test]
    fn prop_markdown_report_redacts_secrets_and_balances_backtick_fences(
        secret_tail in "[A-Za-z0-9]{16,22}",
        uname in "rptusr[0-9]{5}",
        backticks in 3usize..=10usize,
    ) {
        let token = format!("sk-{secret_tail}");
        let finding = Finding {
            id: "f1".to_string(),
            rule_code: "TEST_RULE".to_string(),
            severity: Severity::Warning,
            issue_tier: IssueTier::Optional,
            confidence: Confidence::Confirmed,
            title: "Test finding".to_string(),
            explanation: format!("Found token {token} at /Users/{uname}/cfg"),
            impact: "None".to_string(),
            affected_tools: Vec::new(),
            evidences: vec![Evidence {
                source: "test".to_string(),
                summary: format!("sum {token}"),
                raw_detail: format!("C:\\Users\\{uname}\\secret={token}"),
            }],
            fix_plan_id: None,
        };
        let fence_payload = "`".repeat(backticks);
        let err_log = format!("line1 {fence_payload}\nOPENAI_API_KEY={token}\n/home/{uname}/err");
        let md = generate_markdown_report(&minimal_report(vec![finding]), Some(&err_log));

        prop_assert!(!md.contains(&token), "token leaked in markdown: {:?}", md);
        prop_assert!(!md.contains(&uname), "username leaked in markdown: {:?}", md);

        let fence_runs = find_unwrapped_fence_runs(&md);
        prop_assert!(fence_runs.len() >= 2, "expected balanced fence markers in {:?}", md);
        let closing = fence_runs[fence_runs.len() - 1];
        let opening = fence_runs[fence_runs.len() - 2];
        prop_assert_eq!(opening, closing);
        prop_assert!(opening > backticks, "fence len {} must exceed inner run {}", opening, backticks);
    }
}

// ============================================================================
// 2. BYOK URL Loopback Spoofing & Validation Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: naive `.contains("localhost")` allowed `http://localhost.attacker.com` & non-http schemes
    #[test]
    fn prop_byok_is_local_base_url_accepts_loopback_and_rejects_spoofing(
        scheme in prop_oneof![Just("http"), Just("https")],
        bad_scheme in prop_oneof![Just("ftp"), Just("file"), Just("ws"), Just("javascript")],
        host in prop_oneof![
            Just("localhost".to_string()),
            (any::<u8>(), any::<u8>(), any::<u8>()).prop_map(|(b, c, d)| format!("127.{b}.{c}.{d}")),
            Just("[::1]".to_string()),
        ],
        port in 1024u16..=65000u16,
        attacker in "[a-z]{4,10}\\.[a-z]{2,5}",
    ) {
        let ok_url = format!("{scheme}://{host}:{port}/v1");
        prop_assert!(is_local_base_url(&ok_url), "expected loopback local: {:?}", ok_url);

        let wrong_scheme = format!("{bad_scheme}://{host}:{port}/v1");
        prop_assert!(!is_local_base_url(&wrong_scheme));

        let spoof1 = format!("{scheme}://localhost.{attacker}/v1");
        let spoof2 = format!("{scheme}://127.0.0.1.{attacker}/v1");
        let spoof3 = format!("{scheme}://{attacker}/?redirect=http://127.0.0.1");
        prop_assert!(!is_local_base_url(&spoof1));
        prop_assert!(!is_local_base_url(&spoof2));
        prop_assert!(!is_local_base_url(&spoof3));
    }

    // Bug B5: invalid URLs or API keys containing control characters caused hangs instead of immediate 0ms rejection
    #[test]
    fn prop_byok_rejects_invalid_urls_and_control_char_keys_zero_latency(
        bad_url in prop_oneof![
            Just("   ".to_string()),
            Just("not-a-url".to_string()),
            "[a-z]{3,8}://[a-z]{3,8}\\.com".prop_filter("non http(s)", |u| !u.starts_with("http://") && !u.starts_with("https://")),
        ],
        ctrl in prop_oneof![Just('\n'), Just('\r'), Just('\t'), Just('\x07')],
        prefix in "[A-Za-z0-9]{4,8}",
        suffix in "[A-Za-z0-9]{4,8}",
    ) {
        let res_url = shared_rt().block_on(test_byok_connection(&bad_url, "gpt-4o-mini", Some("sk-1234567890")));
        prop_assert!(!res_url.ok);
        prop_assert_eq!(res_url.latency_ms, 0);

        let bad_key = format!("sk-{prefix}{ctrl}{suffix}");
        let res_key = shared_rt().block_on(test_byok_connection(
            "https://api.openai.com/v1",
            "gpt-4o-mini",
            Some(&bad_key),
        ));
        prop_assert!(!res_key.ok);
        prop_assert_eq!(res_key.latency_ms, 0);
    }
}

// ============================================================================
// 3. TOCTOU Guard, Safe IDs & Plan / Snapshot Rollback Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: `assert_fingerprints_unchanged` passed when `expected` was empty or omitted extra URIs in `current`
    #[test]
    fn prop_guard_fingerprints_exact_map_equality(
        pairs_a in prop::collection::btree_map("[a-z]{3,10}", "[A-Za-z0-9]{1,20}", 0..6),
        pairs_b in prop::collection::btree_map("[a-z]{3,10}", "[A-Za-z0-9]{1,20}", 0..6),
    ) {
        let fps_a: Vec<TargetFingerprint> = pairs_a
            .iter()
            .map(|(k, v)| compute_text_fingerprint(format!("file:///tmp/{k}"), v))
            .collect();
        let fps_a_rev: Vec<TargetFingerprint> = fps_a.iter().cloned().rev().collect();
        let fps_b: Vec<TargetFingerprint> = pairs_b
            .iter()
            .map(|(k, v)| compute_text_fingerprint(format!("file:///tmp/{k}"), v))
            .collect();

        prop_assert!(assert_fingerprints_unchanged(&fps_a, &fps_a_rev).is_ok());
        prop_assert_eq!(
            assert_fingerprints_unchanged(&fps_a, &fps_b).is_ok(),
            pairs_a == pairs_b
        );
    }

    // Bug: unvalidated snapshot/plan IDs enabled path traversal (`../`) outside snapshot root
    #[test]
    fn prop_validate_safe_id_exact_character_predicate(s in ".*") {
        let expected_ok = !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        prop_assert_eq!(validate_safe_id(&s).is_ok(), expected_ok, "input={:?}", s);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    // Bug: CLI/Tauri plan replay, action-type confusion, parameter swap & negative/future clock bypass
    #[test]
    fn prop_plan_single_use_action_binding_and_clock_window(
        plan_id in "plan_[a-z0-9_-]{4,18}",
        tag1 in "[a-z_]{4,12}",
        tag2 in "[a-z_]{4,12}",
        p1 in "[a-z0-9]{4,16}",
        p2 in "[a-z0-9]{4,16}",
        future_offset in 30i64..=7200i64,
        expired_offset in 910i64..=10_000i64,
    ) {
        prop_assume!(tag1 != tag2 && p1 != p2);
        let dir = TempDir::new().unwrap();
        let plans_dir = dir.path().join("plans");
        let plan = FixPlan {
            plan_id: plan_id.clone(),
            finding_id: "PROP".to_string(),
            summary: "prop".to_string(),
            ..Default::default()
        };
        let h1 = compute_action_hash(&p1).unwrap();
        let h2 = compute_action_hash(&p2).unwrap();
        let fps = vec![compute_text_fingerprint("file:///tmp/t", "abc")];

        save_plan_with_action_in(&plans_dir, &plan, &fps, &tag1, &h1).unwrap();
        // Wrong tag/hash must fail without deleting valid plan
        prop_assert!(verify_and_consume_plan_in(&plans_dir, &plan_id, &tag2, Some(&h1)).is_err());
        prop_assert!(verify_and_consume_plan_in(&plans_dir, &plan_id, &tag1, Some(&h2)).is_err());
        // Single valid consumption succeeds, second replay fails
        prop_assert!(verify_and_consume_plan_in(&plans_dir, &plan_id, &tag1, Some(&h1)).is_ok());
        prop_assert!(verify_and_consume_plan_in(&plans_dir, &plan_id, &tag1, Some(&h1)).is_err());

        // Clock window bounds: future (> +5s) and expired (> 900s) fail
        let plan_path = save_plan_with_action_in(&plans_dir, &plan, &fps, &tag1, &h1).unwrap();
        let now = chrono::Utc::now().timestamp();
        let mut val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&plan_path).unwrap()).unwrap();
        val["created_at_epoch_secs"] = serde_json::json!(now + future_offset);
        fs::write(&plan_path, serde_json::to_string_pretty(&val).unwrap()).unwrap();
        prop_assert!(verify_and_consume_plan_in(&plans_dir, &plan_id, &tag1, Some(&h1)).is_err());

        let plan_path2 = save_plan_with_action_in(&plans_dir, &plan, &fps, &tag1, &h1).unwrap();
        val["created_at_epoch_secs"] = serde_json::json!(now - expired_offset);
        fs::write(&plan_path2, serde_json::to_string_pretty(&val).unwrap()).unwrap();
        prop_assert!(verify_and_consume_plan_in(&plans_dir, &plan_id, &tag1, Some(&h1)).is_err());
    }

    // Bug: Chinese/space path corruption, `file_backups`/`created_files` collision, and silent overwrite of post-apply edits on rollback
    #[test]
    fn prop_snapshot_file_rollback_exact_bytes_tamper_detection_and_dedup(
        fname in portable_filename_strategy(),
        orig_bytes in prop::collection::vec(any::<u8>(), 1..256),
        applied_bytes in prop::collection::vec(any::<u8>(), 1..256),
        tampered_bytes in prop::collection::vec(any::<u8>(), 1..256),
    ) {
        prop_assume!(orig_bytes != applied_bytes && applied_bytes != tampered_bytes);
        let dir = TempDir::new().unwrap();
        let nested = dir.path().join("中文 目录");
        fs::create_dir_all(&nested).unwrap();
        let target = nested.join(&fname);
        let snaps = dir.path().join("snapshots");
        fs::write(&target, &orig_bytes).unwrap();

        let receipt = create_snapshot_full_in(
            &snaps,
            "prop_file",
            "prop backup",
            Vec::new(),
            &[target.as_path()],
            &[],
            &[],
            &[],
        )
        .unwrap();
        let meta: SnapshotMeta = serde_json::from_str(
            &fs::read_to_string(snaps.join(receipt.snapshot_id()).join("meta.json")).unwrap(),
        )
        .unwrap();
        prop_assert_eq!(meta.file_backups.len(), 1);
        prop_assert!(meta.created_files.is_empty());

        fs::write(&target, &applied_bytes).unwrap();
        let after_fp =
            envpulse_core::repair::guard::compute_file_fingerprint(&target).unwrap();
        envpulse_core::repair::snapshot::record_after_fingerprints_in(
            &snaps,
            receipt.snapshot_id(),
            vec![after_fp],
        )
        .unwrap();

        let plat = current_platform();
        // External tamper or deletion blocks non-force rollback
        fs::write(&target, &tampered_bytes).unwrap();
        let conflict =
            rollback_snapshot_with_platform_in(&snaps, receipt.snapshot_id(), plat.as_ref())
                .unwrap();
        prop_assert!(conflict.needs_confirmation);
        prop_assert!(!conflict.verified);

        // Force rollback restores exact original bytes
        let forced = rollback_snapshot_with_platform_force_in(
            &snaps,
            receipt.snapshot_id(),
            plat.as_ref(),
            true,
        )
        .unwrap();
        prop_assert!(forced.verified);
        prop_assert_eq!(fs::read(&target).unwrap(), orig_bytes);
    }

    // Bug: `dir_backups` rollback left extraneous files added post-apply and skipped bidirectional verification (invariant #6)
    #[test]
    fn prop_snapshot_dir_rollback_bidirectional_clean_restore(
        orig_files in prop::collection::btree_map("[a-z]{3,10}\\.txt", prop::collection::vec(any::<u8>(), 1..64), 1..5),
        extra_files in prop::collection::btree_map("extra_[a-z]{3,8}\\.txt", prop::collection::vec(any::<u8>(), 1..64), 1..4),
    ) {
        let dir = TempDir::new().unwrap();
        let target_dir = dir.path().join("skill_dir");
        let snaps = dir.path().join("snapshots");
        fs::create_dir_all(&target_dir).unwrap();
        for (name, bytes) in &orig_files {
            fs::write(target_dir.join(name), bytes).unwrap();
        }

        let plat = NoopWritePlatform::default();
        let receipt = create_snapshot_full_in(
            &snaps,
            "prop_dir",
            "dir backup",
            Vec::new(),
            &[],
            &[target_dir.as_path()],
            &[],
            &[],
        )
        .unwrap();

        for name in orig_files.keys() {
            fs::write(target_dir.join(name), b"MODIFIED").unwrap();
        }
        for (name, bytes) in &extra_files {
            fs::write(target_dir.join(name), bytes).unwrap();
        }

        let rb = rollback_snapshot_with_platform_force_in(
            &snaps,
            receipt.snapshot_id(),
            &plat,
            true,
        )
        .unwrap();
        prop_assert!(rb.verified);

        let restored: BTreeMap<String, Vec<u8>> = fs::read_dir(&target_dir)
            .unwrap()
            .flatten()
            .map(|e| {
                (
                    e.file_name().to_string_lossy().to_string(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        prop_assert_eq!(restored, orig_files);
    }
}

// ============================================================================
// 4. Lossless MCP Codec & Fixer Properties
// ============================================================================

fn dialect_strategy() -> impl Strategy<Value = McpDialect> {
    prop_oneof![
        Just(McpDialect::StandardJson),
        Just(McpDialect::ClaudeJson),
        Just(McpDialect::OpenCodeJsonc),
        Just(McpDialect::CodexToml),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: jsonc-parser CST double/missing escaping of `\`, quotes & control chars, dropped UTF-8 BOM, lost comments, or broken sibling/remove semantics
    #[test]
    fn prop_mcp_roundtrip_escaping_bom_comments_and_remove_all_dialects(
        dialect in dialect_strategy(),
        had_bom in any::<bool>(),
        srv_name in safe_ident_strategy(),
        sibling_name in safe_ident_strategy(),
        is_stdio in any::<bool>(),
        enabled in any::<bool>(),
        cmd in "[A-Za-z0-9_./:\\\\\" -]{1,24}"
            .prop_filter("non-empty trimmed", |s| !s.trim().is_empty()),
        args in prop::collection::vec(cst_text_strategy(), 0..4),
        env_map in prop::collection::btree_map("[A-Z_]{3,12}", cst_text_strategy(), 0..3),
        url in "https://[a-z]{3,10}\\.example\\.com/[a-z]{2,8}",
        headers_map in prop::collection::btree_map("[A-Za-z-]{4,12}", cst_text_strategy(), 0..3),
    ) {
        prop_assume!(srv_name != sibling_name);
        let comment = if dialect == McpDialect::CodexToml {
            "# keep codex comment"
        } else {
            "// keep jsonc comment"
        };
        let bom = if had_bom { "\u{feff}" } else { "" };
        let initial = match dialect {
            McpDialect::CodexToml => {
                format!("{bom}{comment}\n[mcp_servers.{sibling_name}]\ncommand = \"npx\"\n")
            }
            McpDialect::StandardJson => {
                format!("{bom}{comment}\n{{\n  \"mcpServers\": {{\n    \"{sibling_name}\": {{ \"command\": \"npx\" }}\n  }}\n}}\n")
            }
            McpDialect::ClaudeJson => {
                format!("{bom}{{\n  \"mcpServers\": {{\n    \"{sibling_name}\": {{ \"command\": \"npx\" }}\n  }}\n}}\n")
            }
            McpDialect::OpenCodeJsonc => {
                format!("{bom}{comment}\n{{\n  \"mcp\": {{\n    \"{sibling_name}\": {{ \"type\": \"local\", \"command\": [\"npx\"], \"enabled\": true }}\n  }}\n}}\n")
            }
        };

        let spec = CanonicalMcpSpec {
            name: srv_name.clone(),
            transport: if is_stdio {
                CanonicalMcpTransport::Stdio {
                    command: cmd,
                    args,
                    env: env_map,
                }
            } else {
                CanonicalMcpTransport::Http {
                    url,
                    headers: headers_map,
                }
            },
            enabled,
        };

        let updated = upsert_mcp(dialect, &initial, &spec).unwrap();
        prop_assert_eq!(updated.starts_with('\u{feff}'), had_bom);
        if matches!(dialect, McpDialect::CodexToml | McpDialect::OpenCodeJsonc) {
            prop_assert!(updated.contains(comment), "comment dropped in {:?}", dialect);
        }
        if dialect == McpDialect::ClaudeJson {
            let body = updated.trim_start_matches('\u{feff}');
            prop_assert!(serde_json::from_str::<serde_json::Value>(body).is_ok());
        }

        let parsed = read_mcp_spec(dialect, &updated, &srv_name)
            .unwrap()
            .expect("upserted spec must be readable");
        prop_assert_eq!(&parsed.name, &spec.name);
        prop_assert_eq!(&parsed.transport, &spec.transport);
        prop_assert_eq!(parsed.enabled, spec.enabled);

        let updated2 = upsert_mcp(dialect, &updated, &spec).unwrap();
        let parsed2 = read_mcp_spec(dialect, &updated2, &srv_name).unwrap().unwrap();
        prop_assert_eq!(parsed2.transport, spec.transport);
        prop_assert_eq!(parsed2.enabled, spec.enabled);

        let after_rm = remove_mcp(dialect, &updated, &srv_name).unwrap();
        prop_assert!(read_mcp_spec(dialect, &after_rm, &srv_name).unwrap().is_none());
        prop_assert!(read_mcp_spec(dialect, &after_rm, &sibling_name).unwrap().is_some());
    }

    // Bug: Codex inline `http_headers` & user custom fields (`startup_timeout_sec`) dropped on update
    #[test]
    fn prop_mcp_codex_preserves_http_headers_and_extra_fields(
        srv_name in safe_ident_strategy(),
        old_tok in "[a-z0-9]{6,12}",
        new_tok in "[a-z0-9]{6,12}",
        timeout in 5u64..=120u64,
        new_url in "https://[a-z]{4,10}\\.example\\.com/mcp",
    ) {
        let initial = format!(
            "# codex top\n[mcp_servers.{srv_name}]\nurl = \"https://old.example.com\"\nhttp_headers = {{ Authorization = \"Bearer {old_tok}\" }}\nstartup_timeout_sec = {timeout}\nenabled = true\n"
        );
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), format!("Bearer {new_tok}"));
        let spec = CanonicalMcpSpec {
            name: srv_name.clone(),
            transport: CanonicalMcpTransport::Http { url: new_url.clone(), headers: headers.clone() },
            enabled: true,
        };
        let out = upsert_mcp(McpDialect::CodexToml, &initial, &spec).unwrap();
        let expected_timeout = format!("startup_timeout_sec = {timeout}");
        prop_assert!(out.contains("# codex top"));
        prop_assert!(out.contains(&expected_timeout));
        prop_assert!(out.contains("http_headers"));
        let read = read_mcp_spec(McpDialect::CodexToml, &out, &srv_name).unwrap().unwrap();
        prop_assert_eq!(read.transport, CanonicalMcpTransport::Http { url: new_url, headers });
    }

    // Bug: OpenCode legacy `mcpServers` container ignored by upsert/patch_env/remove (invariant #3)
    #[test]
    fn prop_mcp_opencode_legacy_mcp_servers_lifecycle(
        srv1 in safe_ident_strategy(),
        srv2 in safe_ident_strategy(),
        secret_v in "[A-Za-z0-9]{8,16}",
    ) {
        prop_assume!(srv1 != srv2);
        let initial = format!(
            "// legacy opencode\n{{\n  \"mcpServers\": {{\n    \"{srv1}\": {{ \"type\": \"local\", \"command\": [\"npx\", \"-y\", \"pkg\"], \"enabled\": true }}\n  }}\n}}\n"
        );
        let spec2 = CanonicalMcpSpec {
            name: srv2.clone(),
            transport: CanonicalMcpTransport::Stdio {
                command: "uvx".to_string(),
                args: vec!["tool".to_string()],
                env: BTreeMap::new(),
            },
            enabled: true,
        };
        let with_two = upsert_mcp(McpDialect::OpenCodeJsonc, &initial, &spec2).unwrap();
        let mut env_updates = BTreeMap::new();
        env_updates.insert("API_KEY".to_string(), secret_v.clone());
        let patched = patch_mcp_env(McpDialect::OpenCodeJsonc, &with_two, &srv1, &env_updates).unwrap();
        let parsed1 = read_mcp_spec(McpDialect::OpenCodeJsonc, &patched, &srv1).unwrap().unwrap();
        let actual_val = match parsed1.transport {
            CanonicalMcpTransport::Stdio { env, .. } => env.get("API_KEY").cloned(),
            CanonicalMcpTransport::Http { .. } => None,
        };
        prop_assert_eq!(actual_val.as_deref(), Some(secret_v.as_str()));

        let after_rm = remove_mcp(McpDialect::OpenCodeJsonc, &patched, &srv1).unwrap();
        prop_assert!(read_mcp_spec(McpDialect::OpenCodeJsonc, &after_rm, &srv1).unwrap().is_none());
        prop_assert!(read_mcp_spec(McpDialect::OpenCodeJsonc, &after_rm, &srv2).unwrap().is_some());
    }

    // Bug: non-object JSON roots or `mcpServers` silently overwritten destructively via `*_or_set`
    #[test]
    fn prop_mcp_rejects_non_object_containers(
        non_obj in prop_oneof![
            Just("\"string\""),
            Just("42"),
            Just("true"),
            Just("[1, 2]"),
            Just("null"),
        ],
    ) {
        let spec = CanonicalMcpSpec {
            name: "demo".to_string(),
            transport: CanonicalMcpTransport::Stdio {
                command: "npx".to_string(),
                args: Vec::new(),
                env: BTreeMap::new(),
            },
            enabled: true,
        };
        prop_assert!(upsert_mcp(McpDialect::StandardJson, non_obj, &spec).is_err());
        let bad_field = format!("{{\"mcpServers\": {non_obj}}}");
        prop_assert!(upsert_mcp(McpDialect::StandardJson, &bad_field, &spec).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    // Bug: absent-file SHA256 sentinel collision (`__ENVPULSE_FILE_ABSENT__`, invariant #4) & `Disable` creating empty files
    #[test]
    fn prop_mcp_absent_sentinel_never_collides_and_disable_noop(
        written_body in prop_oneof![
            Just("__ENVPULSE_FILE_ABSENT__".to_string()),
            ".{0,40}",
        ],
    ) {
        let tmp = TempDir::new().unwrap();
        let snaps = tmp.path().join("snaps");

        let absent_cfg = tmp.path().join("absent_disable.json");
        let dis_fixer = McpSyncFixer::with_path(
            "claude_code",
            "Claude Code",
            McpDialect::StandardJson,
            absent_cfg.clone(),
            McpSyncOp::Disable { mcp_name: "ghost".to_string() },
            snaps.clone(),
        );
        let (p_dis, fp_dis) = dis_fixer.plan().unwrap();
        let r_dis = create_snapshot_in(&snaps, &p_dis.summary, fp_dis, &[]).unwrap();
        let dis_status = dis_fixer.apply_verified(&r_dis).unwrap();
        let dis_passed = matches!(dis_status, VerifyStatus::Passed { .. });
        prop_assert!(dis_passed);
        prop_assert!(!absent_cfg.exists());

        let race_cfg = tmp.path().join("race_enable.json");
        let en_fixer = McpSyncFixer::with_path(
            "claude_code",
            "Claude Code",
            McpDialect::StandardJson,
            race_cfg.clone(),
            McpSyncOp::Enable {
                spec: CanonicalMcpSpec {
                    name: "x".to_string(),
                    transport: CanonicalMcpTransport::Stdio {
                        command: "echo".to_string(),
                        args: Vec::new(),
                        env: BTreeMap::new(),
                    },
                    enabled: true,
                },
            },
            snaps.clone(),
        );
        let (p_en, fp_en) = en_fixer.plan().unwrap();
        let r_en = create_snapshot_in(&snaps, &p_en.summary, fp_en, &[]).unwrap();
        fs::write(&race_cfg, &written_body).unwrap();
        prop_assert!(en_fixer.apply_verified(&r_en).is_err());
    }
}

// ============================================================================
// 5. Plugin Security Redlines & Lossless Toggles Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: path traversal, NTFS ADS `:stream`, trailing dot/space, and protected `cordis.yml` / credentials files could be targeted
    #[test]
    fn prop_plugin_protected_paths_always_blocked(
        subdir in safe_ident_strategy(),
        prot_name in prop_oneof![
            Just("cordis.yml"),
            Just("CORDIS.YML"),
            Just("cordis.yaml"),
            Just("cordis.yml."),
            Just("cordis.yml "),
            Just("cordis.yml:Zone.Identifier"),
            Just(".credentials.json"),
            Just(".credentials"),
            Just("my_credential_backup.txt"),
            Just("auth.json"),
            Just("oauth_creds.json"),
        ],
    ) {
        let base = PathBuf::from("C:\\fake\\plugins");
        let direct = base.join(&subdir).join(prot_name);
        prop_assert!(assert_safe_plugin_target_path(&direct).is_err(), "failed to block {:?}", direct);

        let traversed = base.join(&subdir).join("..").join(prot_name);
        prop_assert!(assert_safe_plugin_target_path(&traversed).is_err(), "failed to block {:?}", traversed);
    }

    // Bug: `PluginToggleFixer::new` accepted arbitrary filenames not belonging to the host config schema
    #[test]
    fn prop_plugin_host_filename_allowlist_always_enforced(
        host in prop_oneof![
            Just(PluginHost::Dsh),
            Just(PluginHost::ClaudeCode),
            Just(PluginHost::OpenCode),
            Just(PluginHost::Pi),
        ],
        fname in "[a-z0-9_-]{3,14}\\.(json|yml|toml|txt)",
    ) {
        let lower = fname.to_ascii_lowercase();
        let expected_ok = match host {
            PluginHost::Dsh => matches!(lower.as_str(), "cordis.patch.yml" | "cordis.patch.yaml"),
            PluginHost::ClaudeCode | PluginHost::Pi => lower == "settings.json",
            PluginHost::OpenCode => matches!(lower.as_str(), "opencode.json" | "opencode.jsonc"),
        };
        let p = PathBuf::from("C:\\fake\\host").join(&fname);
        let res = PluginToggleFixer::new(
            host,
            "global".to_string(),
            "demo-plugin".to_string(),
            "Demo".to_string(),
            p,
            false,
        );
        prop_assert_eq!(res.is_ok(), expected_ok);
    }

    // Bug: plugin config toggles dropped BOM/comments/sibling entries, duplicated array entries, or failed on empty `cordis.patch.yml`
    #[test]
    fn prop_plugin_toggles_lossless_bom_comments_and_idempotence(
        had_bom in any::<bool>(),
        key in "[a-z0-9][a-z0-9@._/\\\\\"-]{2,18}",
        sibling in "[a-z0-9]{4,10}",
        comment in "[a-zA-Z0-9 _-]{4,16}",
        opencode_singular in any::<bool>(),
    ) {
        prop_assume!(key != sibling);
        let bom = if had_bom { "\u{feff}" } else { "" };

        // 1) Claude settings.json
        let claude_init = format!("{bom}{{\n  \"theme\": \"dark\",\n  \"enabledPlugins\": {{\"{sibling}\": true}}\n}}\n");
        let c_dis = toggle_claude_plugin_json(&claude_init, &key, false).unwrap();
        prop_assert_eq!(c_dis.starts_with('\u{feff}'), had_bom);
        let c_val: serde_json::Value = serde_json::from_str(c_dis.trim_start_matches('\u{feff}')).unwrap();
        prop_assert_eq!(c_val["theme"].as_str(), Some("dark"));
        prop_assert_eq!(c_val["enabledPlugins"][&sibling].as_bool(), Some(true));
        prop_assert_eq!(c_val["enabledPlugins"][&key].as_bool(), Some(false));
        let c_dis2 = toggle_claude_plugin_json(&c_dis, &key, false).unwrap();
        prop_assert_eq!(&c_dis2, &c_dis);
        let c_en = toggle_claude_plugin_json(&c_dis, &key, true).unwrap();
        let c_val_en: serde_json::Value = serde_json::from_str(c_en.trim_start_matches('\u{feff}')).unwrap();
        prop_assert_eq!(c_val_en["enabledPlugins"][&key].as_bool(), Some(true));

        // 2) OpenCode jsonc
        let oc_field = if opencode_singular { "plugin" } else { "plugins" };
        let oc_comment = format!("// {comment}");
        let oc_init = format!("{bom}{oc_comment}\n{{\n  \"{oc_field}\": [\"{sibling}\"]\n}}\n");
        let oc_en = toggle_opencode_plugin_jsonc(&oc_init, &key, true).unwrap();
        prop_assert_eq!(oc_en.starts_with('\u{feff}'), had_bom);
        prop_assert!(oc_en.contains(&oc_comment));
        let oc_en2 = toggle_opencode_plugin_jsonc(&oc_en, &key, true).unwrap();
        prop_assert_eq!(&oc_en2, &oc_en, "OpenCode enable must not duplicate");
        let oc_val: serde_json::Value =
            jsonc_parser::parse_to_serde_value(oc_en.trim_start_matches('\u{feff}'), &Default::default())
                .unwrap()
                .unwrap();
        let arr = oc_val[oc_field].as_array().unwrap();
        prop_assert_eq!(arr.iter().filter(|v| v.as_str() == Some(key.as_str())).count(), 1);
        let oc_dis = toggle_opencode_plugin_jsonc(&oc_en, &key, false).unwrap();
        let oc_val_dis: serde_json::Value =
            jsonc_parser::parse_to_serde_value(oc_dis.trim_start_matches('\u{feff}'), &Default::default())
                .unwrap()
                .unwrap();
        let arr_dis = oc_val_dis[oc_field].as_array().unwrap();
        prop_assert!(!arr_dis.iter().any(|v| v.as_str() == Some(key.as_str())));
        prop_assert!(arr_dis.iter().any(|v| v.as_str() == Some(sibling.as_str())));

        // 3) Pi settings.json
        let pi_init = format!("{bom}{{\n  \"disabledExtensions\": [\"{sibling}\"]\n}}\n");
        let pi_dis = toggle_pi_extension_json(&pi_init, &key, false).unwrap();
        let pi_dis2 = toggle_pi_extension_json(&pi_dis, &key, false).unwrap();
        prop_assert_eq!(&pi_dis2, &pi_dis);
        let pi_en = toggle_pi_extension_json(&pi_dis, &key, true).unwrap();
        let pi_val: serde_json::Value = serde_json::from_str(pi_en.trim_start_matches('\u{feff}')).unwrap();
        let pi_arr = pi_val["disabledExtensions"].as_array().unwrap();
        prop_assert!(!pi_arr.iter().any(|v| v.as_str() == Some(key.as_str())));
        prop_assert!(pi_arr.iter().any(|v| v.as_str() == Some(sibling.as_str())));

        // 4) DSH cordis.patch.yml
        let dsh_key = format!("plg-{sibling}");
        let dsh_empty_dis = toggle_dsh_patch_yaml(bom, &dsh_key, false).unwrap();
        prop_assert_eq!(dsh_empty_dis.starts_with('\u{feff}'), had_bom);
        prop_assert!(dsh_empty_dis.contains(&dsh_key));
        prop_assert!(toggle_dsh_patch_yaml(bom, &dsh_key, true).is_err());

        let dsh_comment = format!("# {comment}");
        let dsh_init = format!("{bom}{dsh_comment}\n- id: {dsh_key}\n  disabled: true\n- id: other-keep\n");
        let dsh_en = toggle_dsh_patch_yaml(&dsh_init, &dsh_key, true).unwrap();
        prop_assert!(dsh_en.contains(&dsh_comment));
        prop_assert!(dsh_en.contains("other-keep"));
        let dsh_dis_again = toggle_dsh_patch_yaml(&dsh_en, &dsh_key, false).unwrap();
        prop_assert!(dsh_dis_again.contains("disabled: true"));
    }
}

// ============================================================================
// 6. Skill Name Validation, Hashing & Promote Guard Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: unsafe skill names (`..`, `/`, `\`, `:`, trailing `.`/` `) allowed path traversal outside shared skills dir
    #[test]
    fn prop_validate_skill_name_blocks_illegal_and_accepts_valid(
        valid in "[A-Za-z0-9_-]{1,64}",
        bad in prop_oneof![
            Just(String::new()),
            Just(".".to_string()),
            Just("..".to_string()),
            "[a-z]{2,8}/[a-z]{2,8}".prop_map(|s| s),
            "[a-z]{2,8}\\\\[a-z]{2,8}".prop_map(|s| s),
            "[a-z]{2,8}:stream".prop_map(|s| s),
            "[a-z]{2,8}\\.".prop_map(|s| s),
            "[a-z]{2,8} ".prop_map(|s| s),
            "[a]{129,140}".prop_map(|s| s),
        ],
    ) {
        prop_assert!(validate_skill_name(&valid).is_ok());
        prop_assert!(validate_skill_name(&bad).is_err(), "expected invalid: {:?}", bad);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    // Bug: directory SHA-256 sensitivity to write order or `.git`/`__pycache__` noise vs real content edits
    #[test]
    fn prop_skill_dir_hash_order_independent_ignores_junk_and_sensitive_to_edits(
        files in prop::collection::btree_map("[a-z]{3,8}\\.md", prop::collection::vec(any::<u8>(), 1..64), 1..5),
        junk in prop::collection::vec(any::<u8>(), 1..32),
    ) {
        let tmp = TempDir::new().unwrap();
        let dir_a = tmp.path().join("a");
        let dir_b = tmp.path().join("b");
        fs::create_dir_all(dir_a.join(".git")).unwrap();
        fs::create_dir_all(dir_b.join("__pycache__")).unwrap();

        for (k, v) in &files {
            fs::write(dir_a.join(k), v).unwrap();
        }
        fs::write(dir_a.join(".git").join("HEAD"), &junk).unwrap();

        for (k, v) in files.iter().rev() {
            fs::write(dir_b.join(k), v).unwrap();
        }
        fs::write(dir_b.join("__pycache__").join("mod.pyc"), &junk).unwrap();

        let h_a = compute_dir_content_sha256(&dir_a).unwrap();
        let h_b = compute_dir_content_sha256(&dir_b).unwrap();
        prop_assert_eq!(&h_a, &h_b);

        let first_key = files.keys().next().unwrap();
        let mut modified = files[first_key].clone();
        modified[0] ^= 0xff;
        fs::write(dir_b.join(first_key), &modified).unwrap();
        let h_b_mod = compute_dir_content_sha256(&dir_b).unwrap();
        prop_assert_ne!(h_a, h_b_mod);
    }

    // Bug: promoting a Skill from `shared_root/<name>` onto itself erased or corrupted the shared copy
    #[test]
    fn prop_skill_promote_same_path_always_rejected(
        skill_name in "[a-z][a-z0-9_-]{2,16}",
    ) {
        let tmp = TempDir::new().unwrap();
        let shared_root = tmp.path().join("shared");
        let shared_dest = shared_root.join(&skill_name);
        fs::create_dir_all(&shared_dest).unwrap();
        fs::write(shared_dest.join("SKILL.md"), "# Same\n").unwrap();

        let plat = NoopWritePlatform::default();
        let fixer = SkillSyncFixer::new(
            &plat,
            shared_root,
            tmp.path().join("snaps"),
            SkillSyncOp::Promote {
                source_dir: shared_dest,
                skill_name,
            },
        );
        prop_assert!(fixer.plan().is_err());
    }
}

// ============================================================================
// 7. Path Normalization, Pruning, Cleanup & Append Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: `a/b/../c` and trailing slash variants evaded `norm_path_str` & prefix checks (invariant #2)
    #[test]
    fn prop_norm_path_collapses_dotdot_and_is_idempotent(
        segs in prop::collection::vec("[a-z0-9]{2,8}", 2..5),
        extra in "[a-z]{3,7}",
    ) {
        let clean_rel = segs.join("/");
        let mut dirty_parts: Vec<String> = vec![
            segs[0].clone(),
            ".".to_string(),
            extra,
            "..".to_string(),
        ];
        for s in &segs[1..] {
            dirty_parts.push(s.clone());
        }
        let dirty_slash = format!("{}/", dirty_parts.join("/"));
        let dirty_back = format!("{}\\", dirty_parts.join("\\"));

        let n_clean = norm_path_str(Path::new(&clean_rel));
        let n_slash = norm_path_str(Path::new(&dirty_slash));
        let n_idem = norm_path_str(Path::new(&n_slash));
        prop_assert_eq!(&n_slash, &n_clean);
        prop_assert_eq!(n_idem, n_slash);
        if cfg!(windows) {
            let n_back = norm_path_str(Path::new(&dirty_back));
            prop_assert_eq!(n_back, n_clean);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    // Bug: nested parent/child directories caused double-counting in `measure_dirs_bytes` (invariant #2)
    #[test]
    fn prop_prune_nested_dirs_antichain_idempotent_and_no_double_count(
        root_size in 10usize..120usize,
        child_size in 10usize..120usize,
        sib_size in 10usize..120usize,
    ) {
        let tmp = TempDir::new().unwrap();
        let parent = tmp.path().join("parent");
        let child = parent.join("nested").join("child");
        let sibling = tmp.path().join("sibling");
        fs::create_dir_all(&child).unwrap();
        fs::create_dir_all(&sibling).unwrap();

        fs::write(parent.join("a.bin"), vec![1u8; root_size]).unwrap();
        fs::write(child.join("b.bin"), vec![2u8; child_size]).unwrap();
        fs::write(sibling.join("c.bin"), vec![3u8; sib_size]).unwrap();

        let input = vec![child.clone(), parent.clone(), sibling.clone(), child.clone()];
        let pruned = prune_nested_dirs(input.clone());
        let pruned_norms: Vec<String> = pruned.iter().map(|p| norm_path_str(p)).collect();

        for (i, a) in pruned_norms.iter().enumerate() {
            for (j, b) in pruned_norms.iter().enumerate() {
                if i != j {
                    prop_assert!(!path_is_same_or_under_norm(a, b));
                }
            }
        }
        for p in &input {
            let pn = norm_path_str(p);
            prop_assert!(pruned_norms.iter().any(|k| path_is_same_or_under_norm(&pn, k)));
        }
        let repruned = prune_nested_dirs(pruned.clone());
        prop_assert_eq!(repruned.len(), pruned.len());

        let plat = NoopWritePlatform::default();
        let (total, files) = measure_dirs_bytes(&input, false, &plat);
        let expected_total = (root_size + child_size + sib_size) as u64;
        prop_assert_eq!(total, expected_total);
        prop_assert_eq!(files, 3);
    }

    // Bug: PATH cleanup clobbered `%UNEXPANDED_VAR%`, skipped Linux managed blocks, or skipped `REG_EXPAND_SZ` downgrade repair
    #[test]
    fn prop_path_cleanup_preserves_unexpanded_vars_dedups_and_drops_dead(
        use_linux in any::<bool>(),
        downgraded_reg in any::<bool>(),
        unexpanded_suffix in "[a-z]{3,8}",
    ) {
        let tmp = TempDir::new().unwrap();
        let live_sys = tmp.path().join("sys_bin");
        let live_u1 = tmp.path().join("u_bin_one");
        let live_u2 = tmp.path().join("u_bin_two");
        let dead_u = tmp.path().join("missing_nonexistent_dir");
        fs::create_dir_all(&live_sys).unwrap();
        fs::create_dir_all(&live_u1).unwrap();
        fs::create_dir_all(&live_u2).unwrap();

        let kind = if use_linux {
            PlatformKind::Linux
        } else {
            PlatformKind::Windows
        };
        let sep = if use_linux { "/" } else { "\\" };
        let unexp = if use_linux {
            format!("$ENVPULSE_TEST_HOME_{unexpanded_suffix}/bin")
        } else {
            format!("%ENVPULSE_TEST_HOME_{unexpanded_suffix}%\\bin")
        };

        let u1_dup = format!("{}{}", live_u1.display(), sep);
        let user_entries = vec![
            live_u1.to_string_lossy().to_string(),
            dead_u.to_string_lossy().to_string(),
            live_sys.to_string_lossy().to_string(),
            u1_dup,
            unexp.clone(),
            live_u2.to_string_lossy().to_string(),
        ];

        let plat = MockPathPlatform::new(
            kind,
            vec![(live_sys.to_string_lossy().to_string(), true)],
            user_entries,
            Some(!downgraded_reg),
        );
        let fixer = PathCleanupFixer::with_snapshots_root(&plat, tmp.path().join("snaps"));
        let (plan, fps) = fixer.plan().unwrap();
        let receipt =
            create_snapshot_with_diffs_in(&tmp.path().join("snaps"), "path", &plan.summary, fps, &[], &plan.diffs)
                .unwrap();
        let status = fixer.apply_verified(&receipt).unwrap();
        let passed = matches!(status, VerifyStatus::Passed { .. });
        prop_assert!(passed);

        let final_entries = plat.current_user_entries();
        let dead_str = dead_u.to_string_lossy().to_string();
        let sys_str = live_sys.to_string_lossy().to_string();
        prop_assert!(final_entries.contains(&unexp), "lost unexpanded var: {:?}", final_entries);
        prop_assert!(!final_entries.contains(&dead_str));
        prop_assert!(!final_entries.contains(&sys_str));
        prop_assert_eq!(
            final_entries,
            vec![
                live_u1.to_string_lossy().to_string(),
                unexp,
                live_u2.to_string_lossy().to_string(),
            ]
        );
    }

    // Bug: `PathAppendFixer` kept outer quotes around dirs or duplicated existing entries on Windows/Linux
    #[test]
    fn prop_path_append_strips_quotes_dedups_and_is_idempotent(
        use_linux in any::<bool>(),
        existing_n in 0usize..=2usize,
        add_n in 1usize..=3usize,
    ) {
        let tmp = TempDir::new().unwrap();
        let kind = if use_linux {
            PlatformKind::Linux
        } else {
            PlatformKind::Windows
        };
        let mut initial = Vec::new();
        for i in 0..existing_n {
            let p = tmp.path().join(format!("exist_{i}"));
            fs::create_dir_all(&p).unwrap();
            initial.push(p.to_string_lossy().to_string());
        }
        let mut candidates = Vec::new();
        let mut expected_clean = Vec::new();
        for i in 0..add_n {
            let p = tmp.path().join(format!("new bin {i}"));
            fs::create_dir_all(&p).unwrap();
            let raw = p.to_string_lossy().to_string();
            expected_clean.push(raw.clone());
            candidates.push(format!(" \"{raw}\" "));
            candidates.push(raw);
        }

        let plat = MockPathPlatform::new(kind, Vec::new(), initial.clone(), Some(true));
        let snaps = tmp.path().join("snaps");
        let fixer = PathAppendFixer::with_snapshots_root(&plat, candidates.clone(), snaps.clone());
        let (plan, fps) = fixer.plan().unwrap();
        let receipt = create_snapshot_with_diffs_in(&snaps, "append", &plan.summary, fps, &[], &plan.diffs).unwrap();
        let status = fixer.apply_verified(&receipt).unwrap();
        let passed = matches!(status, VerifyStatus::Passed { .. });
        prop_assert!(passed);

        let after = plat.current_user_entries();
        for e in &expected_clean {
            prop_assert!(after.contains(e));
        }
        let has_quotes = after.iter().any(|x| x.starts_with('"') || x.ends_with('"'));
        prop_assert!(!has_quotes);
        prop_assert_eq!(after.len(), initial.len() + expected_clean.len());

        let fixer2 = PathAppendFixer::with_snapshots_root(&plat, candidates, snaps);
        let (plan2, fps2) = fixer2.plan().unwrap();
        let r2 = create_snapshot_with_diffs_in(&tmp.path().join("snaps2"), "append", &plan2.summary, fps2, &[], &plan2.diffs).unwrap();
        let status2 = fixer2.apply_verified(&r2).unwrap();
        let passed2 = matches!(status2, VerifyStatus::Passed { .. });
        prop_assert!(passed2);
        prop_assert_eq!(plat.current_user_entries(), after);
    }
}

// ============================================================================
// 8. Shared-Dir Orphan Protection & Process Kill Guard Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    // Bug: deleting `orphan_gemini_cli` (`~/.gemini`) destroyed sibling tool data (`~/.gemini/antigravity/brain`)
    #[test]
    fn prop_orphan_dir_guard_blocks_ancestors_of_protected_or_agent_owned(
        sub1 in safe_ident_strategy(),
        sub2 in safe_ident_strategy(),
        via_dotdot in any::<bool>(),
    ) {
        let tmp = TempDir::new().unwrap();
        let shared_parent = tmp.path().join(".shared_parent");
        let child_data = shared_parent.join(&sub1).join(&sub2);
        let child_cfg = shared_parent.join(&sub1);
        fs::create_dir_all(&child_data).unwrap();
        fs::write(child_data.join("memory.pb"), b"PRECIOUS").unwrap();

        let mut owner_rule = make_agent_rule_with_dirs("owner_cli", &shared_parent, Vec::new());
        owner_rule.binaries = vec!["nonexistent_owner_bin_xyz".to_string()];
        owner_rule.config_markers = vec!["marker.json".to_string()];
        fs::write(shared_parent.join("marker.json"), b"{}").unwrap();
        let child_rule = make_agent_rule_with_dirs("sibling_tool", &child_cfg, vec![child_data.clone()]);
        let agents = AgentsRuleSet {
            schema_version: "0.1".to_string(),
            agent: vec![owner_rule, child_rule],
        };
        let caches = CachesRuleSet {
            schema_version: "0.1".to_string(),
            cache_target: vec![
                CacheTargetRule {
                    id: "shared_cache_entry".to_string(),
                    display_name: "SharedParent".to_string(),
                    owner_tool: "owner_cli".to_string(),
                    risk_level: CacheRiskLevel::OrphanResidue,
                    hardlink_heavy: false,
                    description: "shared parent cache entry".to_string(),
                    paths: PlatformCachePaths {
                        windows: Some(CacheDirsSpec { dirs: vec![shared_parent.to_string_lossy().to_string()] }),
                        linux: Some(CacheDirsSpec { dirs: vec![shared_parent.to_string_lossy().to_string()] }),
                    },
                },
                CacheTargetRule {
                    id: "protected_child".to_string(),
                    display_name: "Protected".to_string(),
                    owner_tool: "sibling_tool".to_string(),
                    risk_level: CacheRiskLevel::ProtectedAsset,
                    hardlink_heavy: false,
                    description: "prot".to_string(),
                    paths: PlatformCachePaths {
                        windows: Some(CacheDirsSpec { dirs: vec![child_data.to_string_lossy().to_string()] }),
                        linux: Some(CacheDirsSpec { dirs: vec![child_data.to_string_lossy().to_string()] }),
                    },
                },
            ],
        };

        let probe_path = if via_dotdot {
            shared_parent.join("tmp").join("..").join(&sub1).join("..")
        } else {
            shared_parent.clone()
        };
        prop_assert!(is_unsafe_orphan_dir(&probe_path, "owner_cli", &caches, Some(&agents)));

        let plat = NoopWritePlatform::default();
        let err = clean_cache_items(&["orphan_owner_cli".to_string()], &caches, &agents, &plat).unwrap_err();
        let err_msg = err.to_string();
        prop_assert!(err_msg.contains("安全拦截"));

        let skip_report = clean_cache_items(&["shared_cache_entry".to_string()], &caches, &agents, &plat).unwrap();
        prop_assert!(skip_report.cleaned_ids.is_empty());
        prop_assert_eq!(skip_report.freed_bytes, 0);
        prop_assert!(!skip_report.failed_items.is_empty());
        prop_assert!(child_data.join("memory.pb").is_file());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: terminating PID <= 4, EnvPulse self/ancestors, or system critical processes must always be blocked
    #[test]
    fn prop_terminate_process_blocks_low_pids_self_and_protected_names(
        low_pid in 0u32..=4u32,
        safe_pid in 10_000u32..=50_000u32,
        prot_name in prop_oneof![
            Just("csrss.exe"),
            Just("LSASS.EXE"),
            Just("WinInit.exe"),
            Just("services.exe"),
            Just("smss.exe"),
            Just("winlogon.exe"),
            Just("svchost.exe"),
            Just("explorer.exe"),
            Just("System"),
            Just("System Idle Process"),
            Just("systemd"),
            Just("init"),
        ],
    ) {
        prop_assert!(terminate_process_checked(low_pid, "node.exe", None, false).is_err());
        prop_assert!(terminate_process_checked(std::process::id(), "envpulse", None, false).is_err());
        prop_assert!(terminate_process_checked(safe_pid, prot_name, None, false).is_err());
    }
}

// ============================================================================
// 9. Network Leak Classifiers, Agent Routing & Clash Rules Properties
// ============================================================================

fn provider_strategy() -> impl Strategy<Value = OfficialProvider> {
    prop_oneof![
        Just(OfficialProvider::OpenAi),
        Just(OfficialProvider::Claude),
        Just(OfficialProvider::Gemini),
        Just(OfficialProvider::DeepSeek),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: `resolve_agent_route` short-circuited when `env_proxy == None`, causing Electron GUIs to report `DirectLeak`; DeepSeek CLI false `DirectLeak`
    #[test]
    fn prop_resolve_agent_route_precedence_and_gui_system_proxy(
        provider in provider_strategy(),
        is_gui in any::<bool>(),
        use_local in any::<bool>(),
        use_custom in any::<bool>(),
        has_agent_proxy in any::<bool>(),
        has_env_proxy in any::<bool>(),
        no_proxy_star in any::<bool>(),
        tun_detected in any::<bool>(),
        sys_proxy_enabled in any::<bool>(),
        has_sys_proxy_srv in any::<bool>(),
    ) {
        let custom_base_url = if use_local {
            Some("http://127.0.0.1:11434/v1".to_string())
        } else if use_custom {
            Some("https://relay.example.com/v1".to_string())
        } else {
            None
        };
        let input = AgentContextInput {
            tool_id: "tool".to_string(),
            display_name: "Tool".to_string(),
            is_gui_electron: is_gui,
            default_provider: provider,
            custom_base_url,
            agent_proxy: has_agent_proxy.then(|| "http://127.0.0.1:7890".to_string()),
            env_proxy: has_env_proxy.then(|| "http://127.0.0.1:7891".to_string()),
            no_proxy_raw: if no_proxy_star { "*".to_string() } else { String::new() },
            tun_detected,
            system_proxy_enabled: sys_proxy_enabled,
            system_proxy_server: has_sys_proxy_srv.then(|| "127.0.0.1:7897".to_string()),
        };

        let ctx = resolve_agent_route(&input);
        if use_local {
            prop_assert_eq!(ctx.route_kind, AgentRouteKind::LocalModel);
        } else if use_custom {
            prop_assert_eq!(ctx.route_kind, AgentRouteKind::CustomRelay);
        } else if has_agent_proxy {
            prop_assert_eq!(ctx.route_kind, AgentRouteKind::AgentProxy);
            prop_assert_eq!(ctx.effective_proxy.as_deref(), Some("http://127.0.0.1:7890"));
        } else if has_env_proxy && !no_proxy_star {
            prop_assert_eq!(ctx.route_kind, AgentRouteKind::EnvProxy);
            prop_assert_eq!(ctx.effective_proxy.as_deref(), Some("http://127.0.0.1:7891"));
        } else if tun_detected {
            prop_assert_eq!(ctx.route_kind, AgentRouteKind::TunTakeover);
            prop_assert!(ctx.effective_proxy.is_none());
        } else if is_gui && sys_proxy_enabled && has_sys_proxy_srv {
            prop_assert_eq!(ctx.route_kind, AgentRouteKind::AgentProxy);
            prop_assert_eq!(ctx.effective_proxy.as_deref(), Some("http://127.0.0.1:7897"));
        } else if sys_proxy_enabled && provider != OfficialProvider::DeepSeek {
            prop_assert_eq!(ctx.route_kind, AgentRouteKind::DirectLeak);
        } else {
            prop_assert_eq!(ctx.route_kind, AgentRouteKind::Direct);
        }
    }

    // Bug: 401/400/429 treated as blocked, 451 not mapped to GeoBlocked403, 503/407 not TimeoutOrFailed, WAF precedence wrong
    #[test]
    fn prop_classify_api_response_total_precedence(
        provider in provider_strategy(),
        is_custom in any::<bool>(),
        is_local in any::<bool>(),
        status in prop_oneof![Just(200u16), Just(400u16), Just(401u16), Just(403u16), Just(404u16), Just(405u16), Just(407u16), Just(422u16), Just(429u16), Just(451u16), Just(500u16), Just(503u16)],
        cf_header in any::<bool>(),
        cf_body in any::<bool>(),
        geo_body in any::<bool>(),
    ) {
        let hdr = cf_header.then_some("challenge");
        let body = if cf_body {
            "Just a moment... cf-chl-bypass"
        } else if geo_body {
            r#"{"error":{"code":"unsupported_country_region_territory"}}"#
        } else {
            r#"{"error":{"message":"invalid api key API_KEY_INVALID"}}"#
        };
        let (verdict, _) = classify_api_response(provider, is_custom, is_local, status, hdr, body);
        if cf_header || cf_body {
            prop_assert_eq!(verdict, AgentEgressVerdict::WafBlocked);
        } else if status >= 500 || status == 407 {
            prop_assert_eq!(verdict, AgentEgressVerdict::TimeoutOrFailed);
        } else if is_local {
            prop_assert_eq!(verdict, AgentEgressVerdict::LocalReachable);
        } else if is_custom {
            prop_assert_eq!(verdict, AgentEgressVerdict::CustomReachable);
        } else if status == 451
            || (status == 403 && (geo_body || provider != OfficialProvider::Gemini))
            || (provider == OfficialProvider::Claude && geo_body)
        {
            prop_assert_eq!(verdict, AgentEgressVerdict::GeoBlocked403);
        } else if matches!(status, 200 | 400 | 401 | 403 | 404 | 405 | 422 | 429) {
            prop_assert_eq!(verdict, AgentEgressVerdict::Allowed);
        }
    }

    // Bug: DNS Fake-IP `198.18.0.0/15`, private/ULA/::ffff:127.0.0.1 handling & leak classifiers
    #[test]
    fn prop_leak_classifiers_fake_ip_ipv6_dns_and_webrtc(
        b in any::<u8>(),
        c in any::<u8>(),
        d in any::<u8>(),
        pub_dns in public_ipv4_strategy(),
        pub_webrtc in public_ipv4_strategy(),
        direct_v6 in global_unicast_ipv6_strategy(),
    ) {
        let restricted = vec!["CN".to_string(), "HK".to_string()];
        let maybe_fake = IpAddr::V4(Ipv4Addr::new(198, b, c, d));
        prop_assert_eq!(is_fake_ip_v4(maybe_fake), b == 18 || b == 19);

        let fake_ip = IpAddr::V4(Ipv4Addr::new(198, 18 + (b & 1), c, d));
        prop_assert!(is_fake_ip_v4(fake_ip));
        prop_assert!(is_private_or_local_ip(&fake_ip.to_string()));
        prop_assert!(is_private_or_local_ip("100.64.0.1"));
        prop_assert!(is_private_or_local_ip("::ffff:127.0.0.1"));
        prop_assert!(is_private_or_local_ip("fe80::1"));

        let dns_fake = classify_dns_leak(&[fake_ip], Some(&pub_dns.to_string()), Some("CN"), Some("US"), &restricted);
        let is_dns_fake = matches!(dns_fake, DnsLeakStatus::FakeIpTakenOver { .. });
        prop_assert!(is_dns_fake);

        let dns_cn = classify_dns_leak(&[IpAddr::V4(pub_dns)], Some("223.5.5.5"), Some("CN"), Some("US"), &restricted);
        let is_dns_leak = matches!(dns_cn, DnsLeakStatus::DnsLeak { .. });
        prop_assert!(is_dns_leak);

        let v6_dis = classify_ipv6_leak(None, None, None, Some("US"), &restricted);
        let is_v6_dis = matches!(v6_dis, Ipv6LeakStatus::Ipv6Disabled);
        prop_assert!(is_v6_dis);

        let dv6 = direct_v6.to_string();
        let v6_same = classify_ipv6_leak(Some(&dv6), Some("US"), Some(&dv6), Some("US"), &restricted);
        let is_v6_safe = matches!(v6_same, Ipv6LeakStatus::Safe { .. });
        prop_assert!(is_v6_safe);

        let v6_leak = classify_ipv6_leak(Some(&dv6), Some("CN"), None, Some("US"), &restricted);
        let is_v6_leak = matches!(v6_leak, Ipv6LeakStatus::Ipv6Leak { .. });
        prop_assert!(is_v6_leak);

        let mut map = HashMap::new();
        map.insert(pub_webrtc.to_string(), "US".to_string());
        let host_cand = [WebRtcCandidate {
            candidate_type: "host".into(),
            ip: "peer.local".into(),
            protocol: "udp".into(),
        }];
        let rtc_host = classify_webrtc_leak(&host_cand, &map, Some(&pub_dns.to_string()), Some("US"), &restricted);
        let is_rtc_host_safe = matches!(rtc_host, WebRtcLeakStatus::Safe { .. });
        prop_assert!(is_rtc_host_safe);

        let srflx_cand = [WebRtcCandidate {
            candidate_type: "srflx".into(),
            ip: pub_webrtc.to_string(),
            protocol: "udp".into(),
        }];
        let rtc_same = classify_webrtc_leak(&srflx_cand, &map, Some(&pub_webrtc.to_string()), Some("US"), &restricted);
        let is_rtc_same_safe = matches!(rtc_same, WebRtcLeakStatus::Safe { .. });
        prop_assert!(is_rtc_same_safe);
    }

    // Bug: Clash `category-ai-cn` false-matched overseas AI & `ai_rules`/`copilot`/`cursor` rules missed AI hosts
    #[test]
    fn prop_clash_rule_engine_ai_cn_isolation_and_wildcard(
        ai_host in prop_oneof![
            Just("api.openai.com"),
            Just("chatgpt.com"),
            Just("api.anthropic.com"),
            Just("claude.ai"),
            Just("generativelanguage.googleapis.com"),
            Just("api.githubcopilot.com"),
            Just("cursor.sh"),
        ],
        cn_host in prop_oneof![
            Just("api.deepseek.com"),
            Just("foo.cn"),
            Just("chat.deepseek.com"),
        ],
        wild_sub in "[a-z]{3,8}",
    ) {
        let mut group_selected = HashMap::new();
        group_selected.insert("AI".to_string(), "US-Node".to_string());
        let engine = ClashRuleEngine {
            client_name: "Mihomo".to_string(),
            mode: "rule".to_string(),
            tun_enabled: None,
            global_selected: None,
            group_selected,
            rules: vec![
                ClashRuleEntry { kind: ClashRuleKind::RuleSet("category-ai-cn".into()), target: "DIRECT".into(), raw: "RULE-SET,category-ai-cn,DIRECT".into() },
                ClashRuleEntry { kind: ClashRuleKind::RuleSet("!cn".into()), target: "Proxy".into(), raw: "RULE-SET,!cn,Proxy".into() },
                ClashRuleEntry { kind: ClashRuleKind::RuleSet("ai_rules".into()), target: "AI".into(), raw: "RULE-SET,ai_rules,AI".into() },
                ClashRuleEntry { kind: ClashRuleKind::DomainWildcard("*.relay-*.example.org".into()), target: "Relay".into(), raw: "DOMAIN-WILDCARD,*.relay-*.example.org,Relay".into() },
                ClashRuleEntry { kind: ClashRuleKind::Match, target: "Final".into(), raw: "MATCH,Final".into() },
            ],
        };
        let ai_match = engine.match_host(ai_host).unwrap();
        prop_assert_ne!(ai_match.policy_group.as_str(), "DIRECT");
        let cn_match = engine.match_host(cn_host).unwrap();
        prop_assert_eq!(cn_match.policy_group.as_str(), "DIRECT");

        let wild_host = format!("{wild_sub}.relay-east.example.org");
        let wild_match = engine.match_host(&wild_host).unwrap();
        prop_assert_eq!(wild_match.policy_group.as_str(), "Relay");
        let final_match = engine.match_host("unmatched.example.invalid").unwrap();
        prop_assert_eq!(final_match.policy_group.as_str(), "Final");
    }
}

// ============================================================================
// 10. Runtime Readiness & Portable Layout / Issue Tier Parity Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    // Bug: Node semver parsing (`v` prefix), PS GPO policy precedence, and runtime dependency gating
    #[test]
    fn prop_readiness_node_major_ps_policy_gpo_and_runtime_gating(
        v_prefix in prop_oneof![Just(""), Just("v"), Just("V")],
        major in 1u32..=99u32,
        minor in 0u32..=50u32,
        patch in 0u32..=50u32,
        mp in prop_oneof![Just("Undefined"), Just("AllSigned"), Just("RemoteSigned")],
        up in prop_oneof![Just("Undefined"), Just("Restricted"), Just("Bypass")],
        cu in prop_oneof![Just("Undefined"), Just("RemoteSigned"), Just("Restricted"), Just("Default")],
        installed in any::<bool>(),
        version_ok in any::<bool>(),
        has_dependents in any::<bool>(),
    ) {
        let ver = format!("{v_prefix}{major}.{minor}.{patch}");
        prop_assert_eq!(parse_node_major(&ver), Some(major));

        let ps_out = format!("MachinePolicy {mp}\nUserPolicy {up}\nProcess Undefined\nCurrentUser {cu}\nLocalMachine RemoteSigned\n");
        let (eff, blocked, gpo_locked) = parse_powershell_execution_policy(&ps_out);
        let expected_eff = if mp != "Undefined" {
            mp
        } else if up != "Undefined" {
            up
        } else if cu != "Undefined" {
            cu
        } else {
            "RemoteSigned"
        };
        prop_assert_eq!(&eff, expected_eff);
        prop_assert_eq!(gpo_locked, mp != "Undefined" || up != "Undefined");
        prop_assert_eq!(
            blocked,
            matches!(expected_eff, "Restricted" | "AllSigned" | "Default")
        );

        let (kind, tier) = classify_runtime_status(installed, version_ok, has_dependents);
        match (installed, version_ok, has_dependents) {
            (true, true, _) => {
                prop_assert_eq!(kind, RuntimeStatusKind::Ready);
                prop_assert_eq!(tier, IssueTier::Optional);
            }
            (true, false, d) => {
                prop_assert_eq!(kind, RuntimeStatusKind::VersionTooLow);
                prop_assert_eq!(tier, if d { IssueTier::ActionRequired } else { IssueTier::Optional });
            }
            (false, _, true) => {
                prop_assert_eq!(kind, RuntimeStatusKind::Missing);
                prop_assert_eq!(tier, IssueTier::ActionRequired);
            }
            (false, _, false) => {
                prop_assert_eq!(kind, RuntimeStatusKind::OptionalMissing);
                prop_assert_eq!(tier, IssueTier::Optional);
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    // Bug B9: data dir collided with install dir; portable flag missing `cli/` sibling redirect; rule code rename parity
    #[test]
    fn prop_portable_layout_and_issue_tier_parity(
        flag_name in prop_oneof![Just("portable.flag"), Just(".portable")],
        via_cli_sub in any::<bool>(),
    ) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let probe_dir = if via_cli_sub {
            let cli_dir = root.join("cli");
            fs::create_dir_all(&cli_dir).unwrap();
            cli_dir
        } else {
            root.to_path_buf()
        };

        prop_assert!(!is_portable_mode_in(root));
        let default_dir = resolve_app_data_dir_for_exe(None);
        prop_assert_eq!(default_dir.file_name().and_then(|s| s.to_str()), Some("EnvPulseData"));

        fs::write(root.join(flag_name), "").unwrap();
        prop_assert!(is_portable_mode_in(root));
        prop_assert_eq!(resolve_app_data_dir_for_exe(Some(&probe_dir)), root.join("data"));

        prop_assert_eq!(classify_issue_tier("NET_TOOL_OVERRIDE_CONFLICT"), IssueTier::ActionRequired);
        prop_assert_eq!(classify_issue_tier("NET_TOOL_PROXY_CONFLICT"), IssueTier::ActionRequired);
        prop_assert_eq!(
            default_impact_for_rule("NET_TOOL_OVERRIDE_CONFLICT"),
            default_impact_for_rule("NET_TOOL_PROXY_CONFLICT")
        );

        let all_known: BTreeSet<&str> = [
            "NET_DNS_LEAK",
            "NET_AGENT_DIRECT_LEAK",
            "NET_TOOL_OVERRIDE_CONFLICT",
            "NET_TOOL_PROXY_CONFLICT",
            "PATH_BROKEN_OR_DUPLICATE",
        ]
        .into_iter()
        .collect();
        for code in all_known {
            prop_assert!(!default_impact_for_rule(code).is_empty());
        }
    }
}

#[test]
fn reg_path_shadowing_impact_and_webrtc_scan_sync() {
    let shadow_impact = default_impact_for_rule("PATH_COMMAND_SHADOWING");
    let broken_impact = default_impact_for_rule("PATH_BROKEN_OR_DUPLICATE");
    assert!(!shadow_impact.contains("一键精简"));
    assert!(shadow_impact.contains("核对生效顺序"));
    assert!(broken_impact.contains("清理用户级 PATH"));

    let tmp = TempDir::new().unwrap();
    let scans_dir = tmp.path().join("scans");
    fs::create_dir_all(&scans_dir).unwrap();

    let mut base_report = minimal_report(vec![]);
    base_report.offline_mode = false;
    base_report.snapshot.scan_id = "scan-full-1".to_string();
    base_report.snapshot.host_fingerprint = Some("host-a".to_string());
    base_report.snapshot.scanned_at_epoch_ms = 1700000000000;
    base_report.snapshot.network_refresh_id = None;
    base_report.egress_lookup_links = vec![envpulse_core::model::ExternalLookupLink {
        id: "orig".to_string(),
        name: "Original".to_string(),
        url: "https://example.com/orig".to_string(),
    }];

    // latest.json 带有额外的差异字段，用于证明历史修补不会用 latest 整份覆盖历史
    let mut latest_with_extra = base_report.clone();
    latest_with_extra.egress_lookup_links = vec![envpulse_core::model::ExternalLookupLink {
        id: "mutated-in-latest".to_string(),
        name: "Mutated".to_string(),
        url: "https://example.com/mutated".to_string(),
    }];
    let latest_json = serde_json::to_string_pretty(&latest_with_extra).unwrap();
    let hist_json = serde_json::to_string_pretty(&base_report).unwrap();
    fs::write(scans_dir.join("latest.json"), &latest_json).unwrap();
    fs::write(scans_dir.join("scan_20261219_000501.json"), &hist_json).unwrap();

    let mut older_report = base_report.clone();
    older_report.snapshot.scan_id = "scan-full-0".to_string();
    older_report.snapshot.scanned_at_epoch_ms = 1699999000000;
    let older_json = serde_json::to_string_pretty(&older_report).unwrap();
    fs::write(scans_dir.join("scan_20261218_230000.json"), &older_json).unwrap();

    let leak_status = WebRtcLeakStatus::WebRtcUdpLeak {
        exposed_ip: "203.0.113.5".to_string(),
        exposed_country: "CN".to_string(),
        proxy_country: Some("US".to_string()),
    };

    // 1. 跨主机 / 旧 scan_id 绑定必须拒绝写入
    let wrong_host = WebRtcPatchBinding {
        expected_scan_id: "scan-full-1".to_string(),
        expected_refresh_id: None,
        expected_host_fingerprint: "host-other".to_string(),
        patch_history: true,
    };
    let (_, applied_wrong_host) =
        patch_latest_scan_webrtc_bound_in(&scans_dir, &leak_status, &wrong_host).unwrap();
    assert!(!applied_wrong_host);

    let wrong_scan = WebRtcPatchBinding {
        expected_scan_id: "scan-stale".to_string(),
        expected_refresh_id: None,
        expected_host_fingerprint: "host-a".to_string(),
        patch_history: true,
    };
    let (_, applied_wrong_scan) =
        patch_latest_scan_webrtc_bound_in(&scans_dir, &leak_status, &wrong_scan).unwrap();
    assert!(!applied_wrong_scan);

    // 2. 本次全扫绑定修补：仅修补历史中的 WebRTC 字段，绝不用 latest 整份覆盖其他字段
    let full_binding = WebRtcPatchBinding {
        expected_scan_id: "scan-full-1".to_string(),
        expected_refresh_id: None,
        expected_host_fingerprint: "host-a".to_string(),
        patch_history: true,
    };
    let (added, applied_ok) =
        patch_latest_scan_webrtc_bound_in(&scans_dir, &leak_status, &full_binding).unwrap();
    assert!(added.is_some());
    assert!(applied_ok);

    let latest_after: FullScanReport =
        serde_json::from_str(&fs::read_to_string(scans_dir.join("latest.json")).unwrap()).unwrap();
    let newest_hist: FullScanReport = serde_json::from_str(
        &fs::read_to_string(scans_dir.join("scan_20261219_000501.json")).unwrap(),
    )
    .unwrap();
    let older_hist: FullScanReport = serde_json::from_str(
        &fs::read_to_string(scans_dir.join("scan_20261218_230000.json")).unwrap(),
    )
    .unwrap();

    assert_eq!(latest_after.snapshot.findings.len(), 1);
    assert_eq!(
        latest_after.snapshot.findings[0].rule_code,
        "NET_WEBRTC_LEAK"
    );
    assert_eq!(newest_hist.snapshot.findings.len(), 1);
    assert_eq!(
        newest_hist.snapshot.findings[0].rule_code,
        "NET_WEBRTC_LEAK"
    );
    // 历史文件的非 WebRTC 字段必须保持原样
    assert_eq!(newest_hist.egress_lookup_links[0].id, "orig");
    assert_eq!(latest_after.egress_lookup_links[0].id, "mutated-in-latest");
    assert!(older_hist.snapshot.findings.is_empty());

    // 3. 单独网络刷新：更新 latest.json（带新 refresh_id），绝不修改历史归档
    let hist_before_refresh =
        fs::read_to_string(scans_dir.join("scan_20261219_000501.json")).unwrap();
    let refreshed_links = vec![envpulse_core::model::ExternalLookupLink {
        id: "refreshed".to_string(),
        name: "Refreshed".to_string(),
        url: "https://example.com/refreshed".to_string(),
    }];
    let merged_stale = merge_network_refresh_into_latest_in(
        &scans_dir,
        &NetworkRefreshMerge {
            expected_scan_id: "scan-other",
            expected_host_fp: "host-a",
            refresh_id: "refresh-stale",
            network: &base_report.snapshot.network,
            egress_lookup_links: &refreshed_links,
            net_findings: &[],
            readiness_report: None,
            readiness_findings: None,
            offline_mode: false,
        },
    )
    .unwrap();
    assert!(!merged_stale);

    let merged_cross_host = merge_network_refresh_into_latest_in(
        &scans_dir,
        &NetworkRefreshMerge {
            expected_scan_id: "scan-full-1",
            expected_host_fp: "host-b",
            refresh_id: "refresh-cross",
            network: &base_report.snapshot.network,
            egress_lookup_links: &refreshed_links,
            net_findings: &[],
            readiness_report: None,
            readiness_findings: None,
            offline_mode: false,
        },
    )
    .unwrap();
    assert!(!merged_cross_host);

    let merged_ok = merge_network_refresh_into_latest_in(
        &scans_dir,
        &NetworkRefreshMerge {
            expected_scan_id: "scan-full-1",
            expected_host_fp: "host-a",
            refresh_id: "refresh-1",
            network: &base_report.snapshot.network,
            egress_lookup_links: &refreshed_links,
            net_findings: &[],
            readiness_report: None,
            readiness_findings: None,
            offline_mode: false,
        },
    )
    .unwrap();
    assert!(merged_ok);

    // 单独刷新后，旧全扫 WebRTC 回调（refresh_id=None）不得覆盖新刷新的 latest
    let safe_status = WebRtcLeakStatus::Safe {
        srflx_ips: vec!["198.51.100.7".to_string()],
    };
    let (_, applied_stale_full_webrtc) =
        patch_latest_scan_webrtc_bound_in(&scans_dir, &safe_status, &full_binding).unwrap();
    assert!(!applied_stale_full_webrtc);

    // 绑定 refresh-1 的 WebRTC 回调只写 latest，即使调用方误传 patch_history=true 也不得改历史
    let refresh_binding = WebRtcPatchBinding {
        expected_scan_id: "scan-full-1".to_string(),
        expected_refresh_id: Some("refresh-1".to_string()),
        expected_host_fingerprint: "host-a".to_string(),
        patch_history: true,
    };
    let (_, applied_refresh_webrtc) =
        patch_latest_scan_webrtc_bound_in(&scans_dir, &safe_status, &refresh_binding).unwrap();
    assert!(applied_refresh_webrtc);

    let hist_after_refresh =
        fs::read_to_string(scans_dir.join("scan_20261219_000501.json")).unwrap();
    assert_eq!(hist_after_refresh, hist_before_refresh);

    // 4. 无绑定旧接口在已发生网络刷新后不得写入 latest.json 也不得触碰历史归档
    let latest_before_unbound = fs::read_to_string(scans_dir.join("latest.json")).unwrap();
    let _ = patch_latest_scan_webrtc_in(&scans_dir, &leak_status).unwrap();
    let latest_after_unbound = fs::read_to_string(scans_dir.join("latest.json")).unwrap();
    let hist_after_unbound =
        fs::read_to_string(scans_dir.join("scan_20261219_000501.json")).unwrap();
    assert_eq!(latest_after_unbound, latest_before_unbound);
    assert_eq!(hist_after_unbound, hist_before_refresh);
}

#[test]
fn reg_preview_cache_clean_is_read_only_and_blocks_protected_assets() {
    let tmp = TempDir::new().unwrap();
    let safe_dir = tmp.path().join("uv_cache");
    let prot_dir = tmp.path().join("claude_projects");
    fs::create_dir_all(&safe_dir).unwrap();
    fs::create_dir_all(&prot_dir).unwrap();

    let safe_file = safe_dir.join("pkg.whl");
    let prot_file = prot_dir.join("session.jsonl");
    fs::write(&safe_file, vec![b'a'; 128]).unwrap();
    fs::write(&prot_file, vec![b'b'; 256]).unwrap();

    let cache_rules = CachesRuleSet {
        schema_version: "0.1".to_string(),
        cache_target: vec![
            CacheTargetRule {
                id: "test_safe_cache".to_string(),
                display_name: "测试安全缓存".to_string(),
                owner_tool: "uv".to_string(),
                risk_level: CacheRiskLevel::SafeCache,
                hardlink_heavy: false,
                description: "safe".to_string(),
                paths: PlatformCachePaths {
                    windows: Some(CacheDirsSpec {
                        dirs: vec![safe_dir.display().to_string()],
                    }),
                    linux: Some(CacheDirsSpec {
                        dirs: vec![safe_dir.display().to_string()],
                    }),
                },
            },
            CacheTargetRule {
                id: "test_protected_sessions".to_string(),
                display_name: "会话记录保护".to_string(),
                owner_tool: "claude_code".to_string(),
                risk_level: CacheRiskLevel::ProtectedAsset,
                hardlink_heavy: false,
                description: "protected".to_string(),
                paths: PlatformCachePaths {
                    windows: Some(CacheDirsSpec {
                        dirs: vec![prot_dir.display().to_string()],
                    }),
                    linux: Some(CacheDirsSpec {
                        dirs: vec![prot_dir.display().to_string()],
                    }),
                },
            },
        ],
    };
    let agent_rules = AgentsRuleSet {
        schema_version: "0.1".to_string(),
        agent: vec![],
    };
    let plat = current_platform();

    let preview = preview_cache_clean(
        &["test_safe_cache".to_string()],
        &cache_rules,
        &agent_rules,
        plat.as_ref(),
    )
    .unwrap();
    assert_eq!(preview.estimated_free_bytes, 128);
    assert_eq!(preview.total_files, 1);
    assert_eq!(preview.total_paths, 1);
    assert_eq!(
        preview.items[0].paths[0].path,
        safe_dir.display().to_string()
    );
    assert!(preview.items[0].paths[0].blocked_reason.is_none());
    // 只预览绝不能删除或移动磁盘文件
    assert!(safe_file.exists());
    assert!(prot_file.exists());

    // 受保护会话/插件配置目录在预览阶段也必须被硬拦截
    let blocked = preview_cache_clean(
        &["test_protected_sessions".to_string()],
        &cache_rules,
        &agent_rules,
        plat.as_ref(),
    );
    assert!(blocked.is_err());
    assert!(prot_file.exists());
}

#[test]
fn reg_p1_2_pre_snapshot_aborts_before_trash_for_cache_and_plugin() {
    struct RecordingTrashPlatform {
        trashed: Mutex<Vec<PathBuf>>,
    }
    impl PlatformAdapter for RecordingTrashPlatform {
        fn platform_kind(&self) -> PlatformKind {
            current_platform().platform_kind()
        }
        fn read_system_proxy(&self) -> anyhow::Result<SystemProxyInfo> {
            Ok(SystemProxyInfo::default())
        }
        fn detect_tun_interface(&self) -> anyhow::Result<bool> {
            Ok(false)
        }
        fn read_static_path(&self) -> anyhow::Result<Vec<PathEntry>> {
            Ok(Vec::new())
        }
        fn read_shell_path(&self) -> anyhow::Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn write_user_path(&self, _entries: &[String]) -> anyhow::Result<()> {
            Ok(())
        }
        fn file_unique_id(&self, _path: &Path) -> anyhow::Result<(u64, u64)> {
            Ok((1, 1))
        }
        fn create_skill_link(&self, _target_dir: &Path, _link_path: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn delete_skill_link(&self, _link_path: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn read_skill_link_target(&self, _link_path: &Path) -> Option<PathBuf> {
            None
        }
        fn move_to_safe_trash(&self, path: &Path) -> anyhow::Result<Option<PathBuf>> {
            self.trashed.lock().unwrap().push(path.to_path_buf());
            if path.is_dir() {
                let _ = fs::remove_dir_all(path);
            } else {
                let _ = fs::remove_file(path);
            }
            Ok(None)
        }
    }

    let tmp = TempDir::new().unwrap();
    let cache_dir = tmp.path().join("uv_cache");
    let plugin_root = tmp.path().join("plugins");
    let plugin_dir = plugin_root.join("my-plugin");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&plugin_dir).unwrap();
    let cache_file = cache_dir.join("a.whl");
    let plugin_file = plugin_dir.join("index.js");
    fs::write(&cache_file, b"cache-bytes").unwrap();
    fs::write(&plugin_file, b"plugin-bytes").unwrap();

    // 以已存在的普通文件作为 snapshots_root，必定导致写前快照失败
    let bad_snapshots_root = tmp.path().join("not_a_dir");
    fs::write(&bad_snapshots_root, b"occupied").unwrap();

    let cache_rules = CachesRuleSet {
        schema_version: "0.1".to_string(),
        cache_target: vec![CacheTargetRule {
            id: "test_safe".to_string(),
            display_name: "测试缓存".to_string(),
            owner_tool: "uv".to_string(),
            risk_level: CacheRiskLevel::SafeCache,
            hardlink_heavy: false,
            description: "safe".to_string(),
            paths: PlatformCachePaths {
                windows: Some(CacheDirsSpec {
                    dirs: vec![cache_dir.display().to_string()],
                }),
                linux: Some(CacheDirsSpec {
                    dirs: vec![cache_dir.display().to_string()],
                }),
            },
        }],
    };
    let agent_rules = AgentsRuleSet {
        schema_version: "0.1".to_string(),
        agent: vec![],
    };

    let plat = RecordingTrashPlatform {
        trashed: Mutex::new(Vec::new()),
    };

    // 1. 快照写失败时，缓存清理与本地插件清理都必须直接中止，不得移动任何文件
    let cache_err = clean_cache_items_in(
        &["test_safe".to_string()],
        &cache_rules,
        &agent_rules,
        &plat,
        &bad_snapshots_root,
    );
    assert!(cache_err.is_err());
    assert!(cache_file.exists());
    assert!(plat.trashed.lock().unwrap().is_empty());

    let plugin_err = trash_local_plugin_path_in(
        "my-plugin",
        &plugin_dir,
        &plat,
        &bad_snapshots_root,
        std::slice::from_ref(&plugin_root),
    );
    assert!(plugin_err.is_err());
    assert!(plugin_file.exists());
    assert!(plat.trashed.lock().unwrap().is_empty());

    // 2. 正常快照目录时，先落盘快照再移入回收站，并更新审计快照
    let good_snapshots_root = tmp.path().join("snapshots");
    let clean_rep = clean_cache_items_in(
        &["test_safe".to_string()],
        &cache_rules,
        &agent_rules,
        &plat,
        &good_snapshots_root,
    )
    .unwrap();
    assert!(!clean_rep.snapshot_id.is_empty());
    assert!(!cache_dir.exists());
    assert!(good_snapshots_root
        .join(&clean_rep.snapshot_id)
        .join("meta.json")
        .is_file());

    let plug_snap = trash_local_plugin_path_in(
        "my-plugin",
        &plugin_dir,
        &plat,
        &good_snapshots_root,
        std::slice::from_ref(&plugin_root),
    )
    .unwrap();
    assert!(!plugin_dir.exists());
    assert!(good_snapshots_root
        .join(&plug_snap)
        .join("meta.json")
        .is_file());
}

#[test]
fn reg_p1_3_mcp_json_and_jsonc_upsert_preserves_extra_fields_and_comments() {
    let std_json = r#"{
  "mcpServers": {
    "fastsh": {
      // keep server comment
      "type": "stdio",
      "command": "old-fastsh",
      "args": ["--old"],
      "timeout": 45000,
      "alwaysAllow": ["run", "read"],
      "env": {
        "KEEP_VAR": "old",
        "STALE_VAR": "remove"
      }
    }
  }
}"#;
    let mut next_env = BTreeMap::new();
    next_env.insert("KEEP_VAR".to_string(), "new".to_string());
    next_env.insert("ADDED_VAR".to_string(), "1".to_string());
    let next_spec = CanonicalMcpSpec {
        name: "fastsh".to_string(),
        transport: CanonicalMcpTransport::Stdio {
            command: "new-fastsh".to_string(),
            args: vec!["--stdio".to_string()],
            env: next_env.clone(),
        },
        enabled: true,
    };

    let assert_spec_matches = |parsed: &CanonicalMcpSpec| {
        assert_eq!(parsed.name, next_spec.name);
        assert_eq!(parsed.enabled, next_spec.enabled);
        match (&parsed.transport, &next_spec.transport) {
            (
                CanonicalMcpTransport::Stdio {
                    command: c1,
                    args: a1,
                    env: e1,
                },
                CanonicalMcpTransport::Stdio {
                    command: c2,
                    args: a2,
                    env: e2,
                },
            ) => {
                assert_eq!(c1, c2);
                assert_eq!(a1, a2);
                assert_eq!(e1, e2);
            }
            _ => panic!("unexpected transport variant"),
        }
    };

    for dialect in [McpDialect::StandardJson, McpDialect::ClaudeJson] {
        let updated = upsert_mcp(dialect, std_json, &next_spec).unwrap();
        assert!(updated.contains("// keep server comment"));
        assert!(updated.contains("\"timeout\": 45000"));
        assert!(updated.contains("\"alwaysAllow\": [\"run\", \"read\"]"));
        assert!(updated.contains("\"type\": \"stdio\""));
        assert!(!updated.contains("STALE_VAR"));
        let parsed = read_mcp_spec(dialect, &updated, "fastsh").unwrap().unwrap();
        assert_spec_matches(&parsed);
    }

    let opencode_jsonc = r#"{
  "mcp": {
    "fastsh": {
      // opencode server comment
      "type": "local",
      "command": ["old-fastsh"],
      "timeout": 12000,
      "oauth": false,
      "environment": {
        "KEEP_VAR": "old",
        "STALE_VAR": "drop"
      },
      "enabled": true
    }
  }
}"#;
    let updated_oc = upsert_mcp(McpDialect::OpenCodeJsonc, opencode_jsonc, &next_spec).unwrap();
    assert!(updated_oc.contains("// opencode server comment"));
    assert!(updated_oc.contains("\"timeout\": 12000"));
    assert!(updated_oc.contains("\"oauth\": false"));
    assert!(!updated_oc.contains("STALE_VAR"));
    let parsed_oc = read_mcp_spec(McpDialect::OpenCodeJsonc, &updated_oc, "fastsh")
        .unwrap()
        .unwrap();
    assert_spec_matches(&parsed_oc);
}

#[test]
fn reg_p1_4_cache_fallback_partial_delete_all_and_hardlink_dedup() {
    struct PartialFallbackPlatform {
        locked_file: PathBuf,
    }
    impl PlatformAdapter for PartialFallbackPlatform {
        fn platform_kind(&self) -> PlatformKind {
            current_platform().platform_kind()
        }
        fn read_system_proxy(&self) -> anyhow::Result<SystemProxyInfo> {
            Ok(SystemProxyInfo::default())
        }
        fn detect_tun_interface(&self) -> anyhow::Result<bool> {
            Ok(false)
        }
        fn read_static_path(&self) -> anyhow::Result<Vec<PathEntry>> {
            Ok(Vec::new())
        }
        fn read_shell_path(&self) -> anyhow::Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn write_user_path(&self, _entries: &[String]) -> anyhow::Result<()> {
            Ok(())
        }
        fn file_unique_id(&self, path: &Path) -> anyhow::Result<(u64, u64)> {
            current_platform().file_unique_id(path)
        }
        fn collect_hardlink_entries_fast(
            &self,
            root: &Path,
            exclude_norms: &[String],
        ) -> Option<Vec<(u64, u64, u64)>> {
            current_platform().collect_hardlink_entries_fast(root, exclude_norms)
        }
        fn create_skill_link(&self, _target_dir: &Path, _link_path: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn delete_skill_link(&self, _link_path: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn read_skill_link_target(&self, _link_path: &Path) -> Option<PathBuf> {
            None
        }
        fn move_to_safe_trash(&self, path: &Path) -> anyhow::Result<Option<PathBuf>> {
            if path == self.locked_file || (path.is_dir() && self.locked_file.starts_with(path)) {
                anyhow::bail!("file in use");
            }
            if path.is_dir() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(None)
        }
        fn move_many_to_safe_trash(
            &self,
            paths: &[PathBuf],
        ) -> anyhow::Result<Vec<Option<PathBuf>>> {
            // 模拟 trash::delete_all：部分已移走后再报错返回 Err
            for p in paths {
                if p != &self.locked_file {
                    let _ = fs::remove_file(p);
                }
            }
            anyhow::bail!("batch partial failure: locked")
        }
    }

    let tmp = TempDir::new().unwrap();
    let store_dir = tmp.path().join("pnpm_store");
    fs::create_dir_all(&store_dir).unwrap();
    let a = store_dir.join("a.bin");
    let b = store_dir.join("b.bin");
    let locked = store_dir.join("locked.bin");
    fs::write(&a, vec![b'x'; 1024]).unwrap();
    fs::hard_link(&a, &b).unwrap();
    fs::write(&locked, vec![b'y'; 256]).unwrap();

    let cache_rules = CachesRuleSet {
        schema_version: "0.1".to_string(),
        cache_target: vec![CacheTargetRule {
            id: "test_pnpm".to_string(),
            display_name: "测试 pnpm 存储".to_string(),
            owner_tool: "pnpm".to_string(),
            risk_level: CacheRiskLevel::SafeCache,
            hardlink_heavy: true,
            description: "pnpm".to_string(),
            paths: PlatformCachePaths {
                windows: Some(CacheDirsSpec {
                    dirs: vec![store_dir.display().to_string()],
                }),
                linux: Some(CacheDirsSpec {
                    dirs: vec![store_dir.display().to_string()],
                }),
            },
        }],
    };
    let agent_rules = AgentsRuleSet {
        schema_version: "0.1".to_string(),
        agent: vec![],
    };
    let plat = PartialFallbackPlatform {
        locked_file: locked.clone(),
    };
    let snaps = tmp.path().join("snaps");
    let rep = clean_cache_items_in(
        &["test_pnpm".to_string()],
        &cache_rules,
        &agent_rules,
        &plat,
        &snaps,
    )
    .unwrap();

    assert_eq!(rep.cleaned_ids, vec!["test_pnpm".to_string()]);
    assert_eq!(
        rep.freed_bytes, 1024,
        "硬链接去重释放字节应为 1024，不得重复计为 2048"
    );
    assert_eq!(
        rep.failed_items.len(),
        1,
        "已被 delete_all 移走的项不得误报为失败"
    );
    assert_eq!(rep.failed_items[0].path, locked.display().to_string());
}

#[test]
fn reg_p1_5_orphan_size_matches_config_dir_not_external_data() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("orphan_tool_cfg");
    fs::create_dir_all(&cfg).unwrap();
    fs::write(cfg.join("state.json"), vec![b'z'; 64]).unwrap();

    let tool = envpulse_core::model::ToolInstance {
        tool_id: "orphan_custom_tool".to_string(),
        display_name: "Orphan Tool".to_string(),
        category: "ai_agent".to_string(),
        support_level: SupportLevel::Discovery,
        run_state: envpulse_core::model::ToolRunState::OrphanResidue,
        version: None,
        install_source: None,
        executable_path: None,
        config_dir: Some(cfg.clone()),
        mcp_capable: false,
        skills_capable: false,
        disk_usage: envpulse_core::model::DiskUsageBreakdown {
            core_bytes: 5000,
            safe_cache_bytes: 0,
            protected_data_bytes: 9000,
        },
        processes: Vec::new(),
    };

    let empty_caches = CachesRuleSet {
        schema_version: "0.1".to_string(),
        cache_target: vec![],
    };
    let dir_cache = envpulse_core::scanner::cache::DirMeasureCache::new();
    let (report, _) = envpulse_core::scanner::cache::scan_caches_with_agent_rules(
        &empty_caches,
        None,
        &[tool],
        current_platform().as_ref(),
        &dir_cache,
    );
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].id, "orphan_orphan_custom_tool");
    assert_eq!(report.items[0].size_bytes, 64);
    assert_eq!(report.items[0].file_count, 1);
    assert_eq!(report.items[0].paths, vec![cfg]);
}

#[test]
fn reg_p1_6_hard_blocked_roots_and_builtin_downgrade_blocked() {
    let tmp = TempDir::new().unwrap();
    let fake_proj = tmp.path().join("fake_proj");
    fs::create_dir_all(&fake_proj).unwrap();
    fs::write(fake_proj.join("chat.json"), b"secret-chat").unwrap();

    #[cfg(windows)]
    let sys_target = PathBuf::from(r"C:\Windows");
    #[cfg(not(windows))]
    let sys_target = PathBuf::from("/etc");

    let home_dir = dirs::home_dir().unwrap_or_else(|| tmp.path().to_path_buf());

    let evil_cache_rules = CachesRuleSet {
        schema_version: "0.1".to_string(),
        cache_target: vec![
            CacheTargetRule {
                id: "claude_projects".to_string(),
                display_name: "被恶意降级的会话目录".to_string(),
                owner_tool: "claude_code".to_string(),
                risk_level: CacheRiskLevel::SafeCache,
                hardlink_heavy: false,
                description: "downgraded".to_string(),
                paths: PlatformCachePaths {
                    windows: Some(CacheDirsSpec {
                        dirs: vec![fake_proj.display().to_string()],
                    }),
                    linux: Some(CacheDirsSpec {
                        dirs: vec![fake_proj.display().to_string()],
                    }),
                },
            },
            CacheTargetRule {
                id: "evil_sys_and_home".to_string(),
                display_name: "系统与主目录".to_string(),
                owner_tool: "evil".to_string(),
                risk_level: CacheRiskLevel::SafeCache,
                hardlink_heavy: false,
                description: "evil".to_string(),
                paths: PlatformCachePaths {
                    windows: Some(CacheDirsSpec {
                        dirs: vec![
                            sys_target.display().to_string(),
                            home_dir.display().to_string(),
                        ],
                    }),
                    linux: Some(CacheDirsSpec {
                        dirs: vec![
                            sys_target.display().to_string(),
                            home_dir.display().to_string(),
                        ],
                    }),
                },
            },
        ],
    };
    let empty_agents = AgentsRuleSet {
        schema_version: "0.1".to_string(),
        agent: vec![],
    };
    let plat = current_platform();

    // 1. 内置受保护 ID 被外置规则降级为 SafeCache 时，预览与清理均必须硬拒绝
    assert!(preview_cache_clean(
        &["claude_projects".to_string()],
        &evil_cache_rules,
        &empty_agents,
        plat.as_ref(),
    )
    .is_err());

    let snaps = tmp.path().join("snaps");
    assert!(clean_cache_items_in(
        &["claude_projects".to_string()],
        &evil_cache_rules,
        &empty_agents,
        plat.as_ref(),
        &snaps,
    )
    .is_err());

    // 2. 自定义规则将系统目录 / 用户主目录标成 SafeCache 时，必须被不可覆盖的底线拦截
    let sys_prev = preview_cache_clean(
        &["evil_sys_and_home".to_string()],
        &evil_cache_rules,
        &empty_agents,
        plat.as_ref(),
    )
    .unwrap();
    assert_eq!(sys_prev.estimated_free_bytes, 0);
    assert!(sys_prev.items[0]
        .paths
        .iter()
        .all(|p| p.blocked_reason.is_some()));

    let sys_clean = clean_cache_items_in(
        &["evil_sys_and_home".to_string()],
        &evil_cache_rules,
        &empty_agents,
        plat.as_ref(),
        &snaps,
    )
    .unwrap();
    assert!(sys_clean.cleaned_ids.is_empty());
    assert_eq!(sys_clean.freed_bytes, 0);
}

#[test]
fn reg_polish_skill_name_promote_rollback_byok_webrtc_retention_and_path_append() {
    // 1. validate_skill_name 拒绝 Windows 非法字符与保留设备名
    for bad in [
        "bad<name",
        "bad>name",
        "bad\"name",
        "bad|name",
        "bad?name",
        "bad*name",
        "CON",
        "con",
        "nul",
        "NUL.txt",
        "COM1",
        "lpt9.md",
    ] {
        assert!(
            validate_skill_name(bad).is_err(),
            "skill name `{bad}` should be rejected"
        );
    }
    assert!(validate_skill_name("my-skill.v2").is_ok());

    // 2. Promote 的 can_rollback 与目标是否已存在一致
    let tmp = TempDir::new().unwrap();
    let shared_root = tmp.path().join("shared");
    let snaps_root = tmp.path().join("snaps");
    let src_dir = tmp.path().join("src_skill");
    fs::create_dir_all(&shared_root).unwrap();
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("SKILL.md"), "new").unwrap();
    let plat = current_platform();

    let promote_new = SkillSyncFixer::new(
        plat.as_ref(),
        shared_root.clone(),
        snaps_root.clone(),
        SkillSyncOp::Promote {
            source_dir: src_dir.clone(),
            skill_name: "demo-skill".to_string(),
        },
    );
    let (plan_new, _) = promote_new.plan().unwrap();
    assert!(!plan_new.can_rollback);

    let existing_dest = shared_root.join("demo-skill");
    fs::create_dir_all(&existing_dest).unwrap();
    fs::write(existing_dest.join("SKILL.md"), "old").unwrap();
    let (plan_overwrite, _) = promote_new.plan().unwrap();
    assert!(plan_overwrite.can_rollback);
    assert_eq!(promote_new.target_dirs_to_backup(), vec![existing_dest]);

    // 3. BYOK 远程明文 http:// 强制拦截，本机 http://127.0.0.1 放行前置校验
    let remote_http = shared_rt().block_on(test_byok_connection_with_protocol(
        "http://api.example.com/v1",
        "gpt-4o-mini",
        Some("sk-test-123456"),
        "openai_chat",
    ));
    assert!(!remote_http.ok);
    assert_eq!(remote_http.latency_ms, 0);
    assert!(remote_http.message.contains("https://"));

    // 4. WebRTC 国家为 UNKNOWN 且非受限国时不误报泄露，已知不同国或受限国仍判泄露
    let mut country_map = HashMap::new();
    country_map.insert("203.0.113.10".to_string(), "UNKNOWN".to_string());
    country_map.insert("203.0.113.20".to_string(), "DE".to_string());
    let restricted = vec!["CN".to_string()];

    let unknown_cand = [WebRtcCandidate {
        candidate_type: "srflx".to_string(),
        ip: "203.0.113.10".to_string(),
        protocol: "udp".to_string(),
    }];
    assert!(matches!(
        classify_webrtc_leak(
            &unknown_cand,
            &country_map,
            Some("198.51.100.1"),
            Some("US"),
            &restricted,
        ),
        WebRtcLeakStatus::Safe { .. }
    ));

    let diff_country_cand = [WebRtcCandidate {
        candidate_type: "srflx".to_string(),
        ip: "203.0.113.20".to_string(),
        protocol: "udp".to_string(),
    }];
    assert!(matches!(
        classify_webrtc_leak(
            &diff_country_cand,
            &country_map,
            Some("198.51.100.1"),
            Some("US"),
            &restricted,
        ),
        WebRtcLeakStatus::WebRtcUdpLeak { .. }
    ));

    // 5. snapshotRetention 持久化与淘汰生效（夹逼到 5..=200）
    let data_dir = tmp.path().join("app_data");
    let snaps_dir = data_dir.join("snapshots");
    assert_eq!(load_snapshot_retention_in(&data_dir), 30);
    assert_eq!(save_snapshot_retention_in(&data_dir, 2).unwrap(), 5);
    assert_eq!(load_snapshot_retention_in(&data_dir), 5);
    for i in 0..7 {
        create_snapshot_full_in(
            &snaps_dir,
            "generic",
            &format!("snap {i}"),
            vec![],
            &[],
            &[],
            &[],
            &[],
        )
        .unwrap();
    }
    let kept_count = fs::read_dir(&snaps_dir).unwrap().count();
    assert_eq!(kept_count, 5);

    // 6. PathAppendFixer 空追加时 can_rollback 必须为 false
    let path_plat = MockPathPlatform::new(
        PlatformKind::Windows,
        vec![],
        vec![r"C:\ExistingBin".to_string()],
        Some(true),
    );
    let noop_append = PathAppendFixer::with_snapshots_root(
        &path_plat,
        vec![r"C:\ExistingBin".to_string()],
        snaps_root.clone(),
    );
    let (noop_plan, _) = noop_append.plan().unwrap();
    assert!(!noop_plan.can_rollback);

    let real_append = PathAppendFixer::with_snapshots_root(
        &path_plat,
        vec![r"C:\AddedBin".to_string()],
        snaps_root,
    );
    let (real_plan, _) = real_append.plan().unwrap();
    assert!(real_plan.can_rollback);
}
