#![allow(clippy::unwrap_used, clippy::expect_used)]

use envpulse_core::doctor::redact::{redact_public_ip, redact_relay_host, redact_text};
use envpulse_core::model::{
    AgentEgressVerdict, AgentRouteKind, CanonicalMcpSpec, CanonicalMcpTransport, DnsLeakStatus,
    Ipv6LeakStatus, PluginHost, TargetFingerprint, VerifyStatus, WebRtcCandidate, WebRtcLeakStatus,
};
use envpulse_core::platform::{
    current_platform, PathEntry, PathScope, PlatformAdapter, PlatformKind, SystemProxyInfo,
};
use envpulse_core::probe::agent_egress::{
    classify_api_response, parse_cloudflare_trace, resolve_agent_route, AgentContextInput,
    OfficialProvider,
};
use envpulse_core::probe::clash_rules::{
    ClashRouteMatch, ClashRuleEngine, ClashRuleEntry, ClashRuleKind,
};
use envpulse_core::probe::leak::{
    classify_dns_leak, classify_ipv6_leak, classify_webrtc_leak, parse_generic_ip_json,
};
use envpulse_core::repair::executor::{clean_cache_items, terminate_process};
use envpulse_core::repair::guard::{
    assert_fingerprints_unchanged, compute_file_fingerprint, GuardError, SafeFixer,
};
use envpulse_core::repair::mcp_codec::{
    read_mcp_spec, redact_sensitive_diff, remove_mcp, upsert_mcp, McpDialect,
};
use envpulse_core::repair::mcp_fixer::{McpSyncFixer, McpSyncOp};
use envpulse_core::repair::path_fixer::PathCleanupFixer;
use envpulse_core::repair::plugin_fixer::{
    assert_safe_plugin_target_path, toggle_opencode_plugin_jsonc, PluginToggleFixer,
};
use envpulse_core::repair::skill_fixer::{SkillSyncFixer, SkillSyncOp};
use envpulse_core::repair::snapshot::{
    atomic_write_bytes, create_snapshot_full_in, create_snapshot_in, create_snapshot_with_diffs_in,
    rollback_snapshot_in, rollback_snapshot_with_platform_force_in,
};
use envpulse_core::rules::{expand_path_vars, LoadedRules};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tempfile::TempDir;

#[test]
fn embedded_rules_load_cleanly() {
    let rules = LoadedRules::load(None).expect("内置 rules/*.toml 必须可解析");
    assert!(rules.agents.agent.len() >= 20);
    assert!(rules.caches.cache_target.len() >= 7);
    assert!(rules.probes.egress_ip.providers.len() >= 3);
    assert!(rules.probes.endpoint.len() >= 5);
}

#[test]
fn redact_masks_secrets_paths_and_public_ip() {
    let sample = r#"
path=C:\Users\测试用户\.claude\settings.json
linux=/home/alice/.codex/config.toml
OPENAI_API_KEY="sk-1234567890abcdef123456"
auth=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
proxy=http://alice:supersecret@192.168.10.22:7897
"#;
    let out = redact_text(sample);
    assert!(!out.contains("测试用户"));
    assert!(!out.contains("alice"));
    assert!(!out.contains("sk-1234567890"));
    assert!(!out.contains("supersecret"));
    assert!(!out.contains("192.168.10.22"));
    assert!(out.contains("[REDACTED_KEY]"));
    assert!(out.contains("[PRIVATE_IP]"));

    assert_eq!(redact_public_ip("203.0.113.42"), "203.0.113.***");
}

#[test]
fn toctou_blocks_concurrent_modification_and_chinese_space_path_rollback() {
    let dir = TempDir::new().unwrap();
    let nested = dir.path().join("中文 目录");
    fs::create_dir_all(&nested).unwrap();
    let target = nested.join("测试 config.toml");
    let original = b"# comment\nkey = \"old\"\n";
    fs::write(&target, original).unwrap();

    let snap_root = dir.path().join("snapshots");
    let fp1: TargetFingerprint = compute_file_fingerprint(&target).unwrap();
    let receipt = create_snapshot_in(
        &snap_root,
        "test snap",
        vec![fp1.clone()],
        &[target.as_path()],
    )
    .unwrap();

    fs::write(&target, b"# comment\nkey = \"external\"\n").unwrap();
    let fp2 = compute_file_fingerprint(&target).unwrap();
    let err = assert_fingerprints_unchanged(&[fp1], &[fp2]).unwrap_err();
    assert!(matches!(err, GuardError::ConcurrentModification { .. }));

    atomic_write_bytes(&target, b"# modified\n").unwrap();
    rollback_snapshot_in(&snap_root, receipt.snapshot_id()).unwrap();
    assert_eq!(fs::read(&target).unwrap(), original);
}

struct MockPathPlatform {
    user_entries: Mutex<Vec<(String, bool)>>,
    system_entries: Vec<(String, bool)>,
    expand_sz: bool,
    corrupt_write: bool,
}

impl PlatformAdapter for MockPathPlatform {
    fn platform_kind(&self) -> PlatformKind {
        PlatformKind::Windows
    }
    fn read_system_proxy(&self) -> anyhow::Result<SystemProxyInfo> {
        Ok(SystemProxyInfo::default())
    }
    fn detect_tun_interface(&self) -> anyhow::Result<bool> {
        Ok(false)
    }
    fn read_static_path(&self) -> anyhow::Result<Vec<PathEntry>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (raw, exists) in self.user_entries.lock().unwrap().iter() {
            let expanded = expand_path_vars(raw);
            let norm = expanded
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_ascii_lowercase();
            let dup = !seen.insert(norm);
            out.push(PathEntry {
                raw: raw.clone(),
                expanded,
                exists: *exists,
                is_duplicate: dup,
                scope: PathScope::User,
            });
        }
        for (raw, exists) in &self.system_entries {
            let expanded = expand_path_vars(raw);
            let norm = expanded
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_ascii_lowercase();
            let dup = !seen.insert(norm);
            out.push(PathEntry {
                raw: raw.clone(),
                expanded,
                exists: *exists,
                is_duplicate: dup,
                scope: PathScope::System,
            });
        }
        Ok(out)
    }
    fn read_shell_path(&self) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    fn write_user_path(&self, entries: &[String]) -> anyhow::Result<()> {
        let mut guard = self.user_entries.lock().unwrap();
        let old = guard.clone();
        let mut next: Vec<(String, bool)> = entries
            .iter()
            .map(|s| {
                let exists = old
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(s))
                    .map(|(_, e)| *e)
                    .unwrap_or(true);
                (s.clone(), exists)
            })
            .collect();
        if self.corrupt_write {
            next.push((r"C:\unexpected\corruption".to_string(), true));
        }
        *guard = next;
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
    fn user_path_is_expand_sz(&self) -> Option<bool> {
        Some(self.expand_sz)
    }
}

#[test]
fn path_cleanup_preserves_unexpanded_vars_handles_toctou_and_conflict_rollback() {
    let dir = TempDir::new().unwrap();
    let snap_root = dir.path().join("snapshots");
    let platform = MockPathPlatform {
        user_entries: Mutex::new(vec![
            (r"%USERPROFILE%\bin".to_string(), true),
            (r"%userprofile%\bin\".to_string(), true), // 大小写+末尾斜杠重复
            (r"C:\dead\missing".to_string(), false),
            (r"C:\Windows\System32".to_string(), true), // 与系统级跨层重复
        ]),
        system_entries: vec![(r"C:\Windows\System32\".to_string(), true)],
        expand_sz: true,
        corrupt_write: false,
    };

    let fixer = PathCleanupFixer::with_snapshots_root(&platform, snap_root.clone());
    let (plan, fps) = fixer.plan().unwrap();
    // 严格保留未展开的 %USERPROFILE%\bin，而非展开成绝对路径
    assert_eq!(plan.diffs[0].after, r"%USERPROFILE%\bin");

    // 1. TOCTOU 拦截
    platform
        .user_entries
        .lock()
        .unwrap()
        .push((r"C:\external\change".to_string(), true));
    let receipt_stale = create_snapshot_with_diffs_in(
        &snap_root,
        "path_cleanup",
        &plan.summary,
        fps,
        &[],
        &plan.diffs,
    )
    .unwrap();
    let toctou_err = fixer.apply_verified(&receipt_stale).unwrap_err();
    assert!(toctou_err.to_string().contains("已被外部程序修改"));

    // 2. 正常预览 -> 快照 -> 写入 -> 回读校验
    platform.user_entries.lock().unwrap().pop();
    let (plan2, fps2) = fixer.plan().unwrap();
    let receipt_ok = create_snapshot_with_diffs_in(
        &snap_root,
        "path_cleanup",
        &plan2.summary,
        fps2,
        &[],
        &plan2.diffs,
    )
    .unwrap();
    let status = fixer.apply_verified(&receipt_ok).unwrap();
    assert!(matches!(status, VerifyStatus::Passed { .. }));
    assert_eq!(
        platform.user_entries.lock().unwrap()[0].0,
        r"%USERPROFILE%\bin"
    );

    // 3. 模拟用户在应用后再手动改了 PATH -> 回滚前需二次确认，不直接覆盖
    platform
        .user_entries
        .lock()
        .unwrap()
        .push((r"C:\manual\user_new".to_string(), true));
    let check_rb = rollback_snapshot_with_platform_force_in(
        &snap_root,
        receipt_ok.snapshot_id(),
        &platform,
        false,
    )
    .unwrap();
    assert!(check_rb.needs_confirmation);
    assert_eq!(platform.user_entries.lock().unwrap().len(), 2);

    // 4. 确认强制回滚 -> 恢复原值并标记已回滚
    let force_rb = rollback_snapshot_with_platform_force_in(
        &snap_root,
        receipt_ok.snapshot_id(),
        &platform,
        true,
    )
    .unwrap();
    assert!(force_rb.verified);
    assert!(force_rb.meta.rolled_back_at.is_some());
    assert_eq!(platform.user_entries.lock().unwrap().len(), 4);

    // 5. 拒绝重复回滚
    let dup_rb = rollback_snapshot_with_platform_force_in(
        &snap_root,
        receipt_ok.snapshot_id(),
        &platform,
        true,
    );
    assert!(dup_rb.is_err());
}

#[test]
fn path_write_verify_failure_auto_rolls_back() {
    let dir = TempDir::new().unwrap();
    let snap_root = dir.path().join("snapshots");
    let platform = MockPathPlatform {
        user_entries: Mutex::new(vec![
            (r"%USERPROFILE%\bin".to_string(), true),
            (r"C:\dead\missing".to_string(), false),
        ]),
        system_entries: vec![],
        expand_sz: true,
        corrupt_write: true, // 模拟写入后回读不一致
    };

    let fixer = PathCleanupFixer::with_snapshots_root(&platform, snap_root.clone());
    let (plan, fps) = fixer.plan().unwrap();
    let receipt = create_snapshot_with_diffs_in(
        &snap_root,
        "path_cleanup",
        &plan.summary,
        fps,
        &[],
        &plan.diffs,
    )
    .unwrap();

    // 注意：由于 Mock corrupt_write 在回滚写回时也会触发，验证返回的 VerifyStatus 属于回滚分支
    let status = fixer.apply_verified(&receipt).unwrap();
    assert!(!matches!(status, VerifyStatus::Passed { .. }));
}

#[test]
fn clean_cache_items_blocks_protected_asset_and_terminate_blocks_self_and_system() {
    let rules = LoadedRules::load(None).unwrap();
    let platform = MockPathPlatform {
        user_entries: Mutex::new(Vec::new()),
        system_entries: Vec::new(),
        expand_sz: true,
        corrupt_write: false,
    };
    let protected_id = rules
        .caches
        .cache_target
        .iter()
        .find(|t| t.risk_level == envpulse_core::model::CacheRiskLevel::ProtectedAsset)
        .expect("must have protected_asset in caches.toml")
        .id
        .clone();
    assert!(clean_cache_items(&[protected_id], &rules.caches, &rules.agents, &platform).is_err());

    // 硬编码拦截自身 PID 与系统核心进程
    assert!(terminate_process(std::process::id(), "core_safety_tests.exe", false).is_err());
    assert!(terminate_process(99999, "explorer.exe", false).is_err());
    assert!(terminate_process(99998, "svchost.exe", false).is_err());
}

#[test]
fn codex_toml_lossless_mcp_upsert_and_remove_preserves_comments() {
    let original = r#"# Codex top comment
model = "gpt-5"

# Unrelated section must stay untouched
[desktop]
theme = "dark"
"#;
    let mut env = BTreeMap::new();
    env.insert("OPENAI_API_KEY".to_string(), "sk-secret-123".to_string());
    let spec = CanonicalMcpSpec {
        name: "fastsh".to_string(),
        transport: CanonicalMcpTransport::Stdio {
            command: "fastsh.exe".to_string(),
            args: vec!["mcp".to_string()],
            env,
        },
        enabled: true,
    };

    let added = upsert_mcp(McpDialect::CodexToml, original, &spec).unwrap();
    assert!(added.contains("# Codex top comment"));
    assert!(added.contains("# Unrelated section must stay untouched"));
    assert!(added.contains("theme = \"dark\""));
    let parsed = read_mcp_spec(McpDialect::CodexToml, &added, "fastsh")
        .unwrap()
        .unwrap();
    assert_eq!(parsed.name, "fastsh");
    // 预览脱敏应打码密钥，真实写入保留原值
    let masked = redact_sensitive_diff(&added);
    assert!(!masked.contains("sk-secret-123"));
    assert!(masked.contains("[REDACTED]"));

    let removed = remove_mcp(McpDialect::CodexToml, &added, "fastsh").unwrap();
    assert!(removed.contains("# Codex top comment"));
    assert!(removed.contains("theme = \"dark\""));
    assert!(read_mcp_spec(McpDialect::CodexToml, &removed, "fastsh")
        .unwrap()
        .is_none());
}

#[test]
fn opencode_jsonc_lossless_mcp_and_plugin_preserves_comments_and_mapping() {
    let original = r#"{
  // OpenCode 顶部注释
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    "opencode-dcp@latest" // 行尾注释
  ]
}"#;
    let mut env = BTreeMap::new();
    env.insert("API_TOKEN".to_string(), "tok-999".to_string());
    let spec = CanonicalMcpSpec {
        name: "fastsh".to_string(),
        transport: CanonicalMcpTransport::Stdio {
            command: "fastsh.exe".to_string(),
            args: vec!["mcp".to_string(), "--stdio".to_string()],
            env,
        },
        enabled: true,
    };

    let updated = upsert_mcp(McpDialect::OpenCodeJsonc, original, &spec).unwrap();
    assert!(updated.contains("// OpenCode 顶部注释"));
    assert!(updated.contains("// 行尾注释"));
    let parsed = read_mcp_spec(McpDialect::OpenCodeJsonc, &updated, "fastsh")
        .unwrap()
        .unwrap();
    match parsed.transport {
        CanonicalMcpTransport::Stdio { command, args, env } => {
            assert_eq!(command, "fastsh.exe");
            assert_eq!(args, vec!["mcp", "--stdio"]);
            assert_eq!(env.get("API_TOKEN").map(String::as_str), Some("tok-999"));
        }
        _ => panic!("expected Stdio"),
    }

    let with_plugin =
        toggle_opencode_plugin_jsonc(&updated, "opencode-custom@1.0.0", true).unwrap();
    assert!(with_plugin.contains("// OpenCode 顶部注释"));
    assert!(with_plugin.contains("opencode-custom@1.0.0"));
}

#[test]
fn dsh_yaml_edit_preserves_comments_and_blocks_protected_files() {
    let dir = TempDir::new().unwrap();
    let snap_root = dir.path().join("snapshots");

    // 1. 强制拦截 cordis.yml 与 .credentials.yaml
    assert!(assert_safe_plugin_target_path(&dir.path().join("cordis.yml")).is_err());
    assert!(assert_safe_plugin_target_path(&dir.path().join(".credentials.yaml")).is_err());

    // 2. yaml-edit 无损切换 cordis.patch.yml 保留注释与缩进
    let patch_file = dir.path().join("cordis.patch.yml");
    let original_yml = r#"# Your patch layer for this dsh profile
- id: llm-pi-ai # keep comment
  name: "@deepseek-ai/dsh-llm-pi-ai"
  config:
    provider: magpie
# fastsh:start
- insert:
    - id: mcp-fastsh
      name: "@deepseek-ai/dsh-mcp-client"
      config:
        serverName: fastsh
# fastsh:end
"#;
    fs::write(&patch_file, original_yml).unwrap();

    let fixer = PluginToggleFixer::new(
        PluginHost::Dsh,
        "web".to_string(),
        "llm-pi-ai".to_string(),
        "@deepseek-ai/dsh-llm-pi-ai".to_string(),
        patch_file.clone(),
        false,
    )
    .unwrap()
    .with_snapshots_root(snap_root.clone());

    let (plan, fps) = fixer.plan().unwrap();
    let receipt = create_snapshot_with_diffs_in(
        &snap_root,
        "plugin_toggle",
        &plan.summary,
        fps,
        &[patch_file.as_path()],
        &plan.diffs,
    )
    .unwrap();
    let status = fixer.apply_verified(&receipt).unwrap();
    assert!(matches!(status, VerifyStatus::Passed { .. }));

    let after = fs::read_to_string(&patch_file).unwrap();
    assert!(after.contains("# Your patch layer for this dsh profile"));
    assert!(after.contains("# keep comment"));
    assert!(after.contains("# fastsh:start"));
    assert!(after.contains("disabled: true"));
}

#[test]
fn skill_sync_fixer_link_idempotent_unlink_and_rollback_preserves_source() {
    let dir = TempDir::new().unwrap();
    let shared_root = dir.path().join("shared_skills");
    let snap_root = dir.path().join("snapshots");
    let agent_skills = dir.path().join("agent_skills");
    fs::create_dir_all(&agent_skills).unwrap();

    // 创建共享源库 Skill
    let src_skill = shared_root.join("my-skill");
    fs::create_dir_all(&src_skill).unwrap();
    fs::write(
        src_skill.join("SKILL.md"),
        "---\nname: my-skill\ndescription: shared test\n---\n# Shared\n",
    )
    .unwrap();

    // 目标位置预先存在一个独立实体目录（旧版本）
    let target_skill = agent_skills.join("my-skill");
    fs::create_dir_all(&target_skill).unwrap();
    fs::write(target_skill.join("SKILL.md"), "OLD_STANDALONE_CONTENT").unwrap();

    let platform = current_platform();
    let op_link = SkillSyncOp::Link {
        skill_name: "my-skill".to_string(),
        target_agent_id: "codex".to_string(),
        target_agent_name: "Codex".to_string(),
        target_link_path: target_skill.clone(),
    };
    let fixer = SkillSyncFixer::new(
        platform.as_ref(),
        shared_root.clone(),
        snap_root.clone(),
        op_link.clone(),
    );
    let (plan, fps) = fixer.plan().unwrap();
    let dirs = fixer.target_dirs_to_backup();
    let dir_refs: Vec<&Path> = dirs.iter().map(|p| p.as_path()).collect();
    let created_links = fixer.created_links_for_snapshot();
    let receipt = create_snapshot_full_in(
        &snap_root,
        "skill_link",
        &plan.summary,
        fps,
        &[],
        &dir_refs,
        &created_links,
        &plan.diffs,
    )
    .unwrap();
    let status = fixer.apply_verified(&receipt).unwrap();
    assert!(matches!(status, VerifyStatus::Passed { .. }));
    assert!(platform.read_skill_link_target(&target_skill).is_some());

    // 幂等重复建链测试
    let fixer_idem = SkillSyncFixer::new(
        platform.as_ref(),
        shared_root.clone(),
        snap_root.clone(),
        op_link,
    );
    let (_p2, f2) = fixer_idem.plan().unwrap();
    let r2 =
        create_snapshot_full_in(&snap_root, "skill_link", "idem", f2, &[], &[], &[], &[]).unwrap();
    let s2 = fixer_idem.apply_verified(&r2).unwrap();
    assert!(matches!(s2, VerifyStatus::Passed { .. }));

    // 回滚：必须拆除新建链接并无损还原旧实体副本，同时共享源库 100% 完好
    let rb = rollback_snapshot_with_platform_force_in(
        &snap_root,
        receipt.snapshot_id(),
        platform.as_ref(),
        true,
    )
    .unwrap();
    assert!(rb.verified);
    assert_eq!(
        fs::read_to_string(target_skill.join("SKILL.md")).unwrap(),
        "OLD_STANDALONE_CONTENT"
    );
    assert!(src_skill.join("SKILL.md").is_file());

    // 建链后再安全拆链：确保源库 100% 完好
    let target2 = agent_skills.join("my-skill-2");
    let src2 = shared_root.join("my-skill-2");
    fs::create_dir_all(&src2).unwrap();
    fs::write(
        src2.join("SKILL.md"),
        "---\nname: my-skill-2\ndescription: s2\n---\n",
    )
    .unwrap();
    platform.create_skill_link(&src2, &target2).unwrap();
    let unlink_fixer = SkillSyncFixer::new(
        platform.as_ref(),
        shared_root,
        snap_root.clone(),
        SkillSyncOp::Unlink {
            skill_name: "my-skill-2".to_string(),
            target_agent_id: "codex".to_string(),
            target_agent_name: "Codex".to_string(),
            target_link_path: target2.clone(),
        },
    );
    let (_up, ufps) = unlink_fixer.plan().unwrap();
    let urec = create_snapshot_with_diffs_in(&snap_root, "skill_unlink", "unlink", ufps, &[], &[])
        .unwrap();
    assert!(matches!(
        unlink_fixer.apply_verified(&urec).unwrap(),
        VerifyStatus::Passed { .. }
    ));
    assert!(!target2.exists());
    assert!(src2.join("SKILL.md").is_file());
}

#[test]
fn mcp_sync_existed_false_creates_and_rollback_deletes_new_file() {
    let dir = TempDir::new().unwrap();
    let snap_root = dir.path().join("snapshots");
    let new_cfg = dir.path().join("subdir").join("mcp.json");
    assert!(!new_cfg.exists());

    let spec = CanonicalMcpSpec {
        name: "fastsh".to_string(),
        transport: CanonicalMcpTransport::Http {
            url: "http://127.0.0.1:8080/mcp".to_string(),
            headers: BTreeMap::new(),
        },
        enabled: true,
    };
    let fixer = McpSyncFixer::with_path(
        "cursor",
        "Cursor",
        McpDialect::StandardJson,
        new_cfg.clone(),
        McpSyncOp::Enable { spec },
        snap_root.clone(),
    );
    let (plan, fps) = fixer.plan().unwrap();
    assert_eq!(plan.diffs[0].existed, Some(false));
    let receipt = create_snapshot_with_diffs_in(
        &snap_root,
        "mcp_sync",
        &plan.summary,
        fps,
        &[new_cfg.as_path()],
        &plan.diffs,
    )
    .unwrap();
    let status = fixer.apply_verified(&receipt).unwrap();
    assert!(matches!(status, VerifyStatus::Passed { .. }));
    assert!(new_cfg.is_file());

    // 回滚应干净删除本次新建的配置文件
    rollback_snapshot_in(&snap_root, receipt.snapshot_id()).unwrap();
    assert!(!new_cfg.exists());
}

#[test]
fn claude_enabled_plugins_toggle_preserves_other_keys() {
    let dir = TempDir::new().unwrap();
    let snap_root = dir.path().join("snapshots");
    let settings = dir.path().join("settings.json");
    fs::write(
        &settings,
        r#"{
  "model": "sonnet",
  "enabledPlugins": {
    "superpowers@marketplace": true
  }
}"#,
    )
    .unwrap();

    let fixer = PluginToggleFixer::new(
        PluginHost::ClaudeCode,
        "global".to_string(),
        "superpowers@marketplace".to_string(),
        "superpowers@marketplace".to_string(),
        settings.clone(),
        false,
    )
    .unwrap()
    .with_snapshots_root(snap_root.clone());

    let (plan, fps) = fixer.plan().unwrap();
    let receipt = create_snapshot_with_diffs_in(
        &snap_root,
        "plugin_toggle",
        &plan.summary,
        fps,
        &[settings.as_path()],
        &plan.diffs,
    )
    .unwrap();
    let status = fixer.apply_verified(&receipt).unwrap();
    assert!(matches!(status, VerifyStatus::Passed { .. }));

    let out = fs::read_to_string(&settings).unwrap();
    assert!(out.contains("\"model\": \"sonnet\""));
    assert!(out.contains("\"superpowers@marketplace\": false"));
}

#[test]
fn leak_detection_dns_ipv6_and_webrtc_classifiers() {
    let restricted = vec!["CN".to_string(), "HK".to_string()];

    // 1. DNS: Fake-IP 198.18.0.12 -> FakeIpTakenOver
    let fake_ip: std::net::IpAddr = "198.18.0.12".parse().unwrap();
    assert!(matches!(
        classify_dns_leak(&[fake_ip], None, None, Some("US"), &restricted),
        DnsLeakStatus::FakeIpTakenOver { .. }
    ));

    // 2. DNS: Proxy US + recursive DNS exit CN -> DnsLeak
    let real_ip: std::net::IpAddr = "104.18.6.192".parse().unwrap();
    assert!(matches!(
        classify_dns_leak(
            &[real_ip],
            Some("223.5.5.5"),
            Some("CN"),
            Some("US"),
            &restricted
        ),
        DnsLeakStatus::DnsLeak { .. }
    ));

    // 3. IPv6: Proxy US + direct IPv6 CN -> Ipv6Leak; IPv6 unreachable -> Ipv6Disabled
    assert!(matches!(
        classify_ipv6_leak(
            Some("2408:8207:1234::1"),
            Some("CN"),
            None,
            Some("US"),
            &restricted
        ),
        Ipv6LeakStatus::Ipv6Leak { .. }
    ));
    assert!(matches!(
        classify_ipv6_leak(None, None, None, Some("US"), &restricted),
        Ipv6LeakStatus::Ipv6Disabled
    ));

    // 4. WebRTC: srflx CN IP -> WebRtcUdpLeak; mDNS .local / private IP -> Safe
    let mut country_map = std::collections::HashMap::new();
    country_map.insert("114.114.114.114".to_string(), "CN".to_string());
    assert!(matches!(
        classify_webrtc_leak(
            &[WebRtcCandidate {
                candidate_type: "srflx".to_string(),
                ip: "114.114.114.114".to_string(),
                protocol: "udp".to_string(),
            }],
            &country_map,
            Some("154.49.152.35"),
            Some("US"),
            &restricted,
        ),
        WebRtcLeakStatus::WebRtcUdpLeak { .. }
    ));
    assert!(matches!(
        classify_webrtc_leak(
            &[WebRtcCandidate {
                candidate_type: "host".to_string(),
                ip: "abc.local".to_string(),
                protocol: "udp".to_string(),
            }],
            &country_map,
            Some("154.49.152.35"),
            Some("US"),
            &restricted,
        ),
        WebRtcLeakStatus::Safe { .. }
    ));
}

#[test]
fn api_verdict_distinguishes_allowed_geo_block_and_waf() {
    // OpenAI 401 -> Allowed
    let (v1, _) = classify_api_response(OfficialProvider::OpenAi, false, false, 401, None, "{}");
    assert_eq!(v1, AgentEgressVerdict::Allowed);

    // Gemini 403 API_KEY_INVALID -> Allowed
    let (v2, _) = classify_api_response(
        OfficialProvider::Gemini,
        false,
        false,
        403,
        None,
        r#"{"error":{"message":"API key not valid. API_KEY_INVALID"}}"#,
    );
    assert_eq!(v2, AgentEgressVerdict::Allowed);

    // OpenAI 403 unsupported_country_region_territory -> GeoBlocked403
    let (v3, _) = classify_api_response(
        OfficialProvider::OpenAi,
        false,
        false,
        403,
        None,
        r#"{"error":{"code":"unsupported_country_region_territory"}}"#,
    );
    assert_eq!(v3, AgentEgressVerdict::GeoBlocked403);

    // Cloudflare Challenge -> WafBlocked
    let (v4, _) = classify_api_response(
        OfficialProvider::Claude,
        false,
        false,
        403,
        Some("challenge"),
        "Just a moment...",
    );
    assert_eq!(v4, AgentEgressVerdict::WafBlocked);
}

#[test]
fn agent_route_resolution_detects_cli_direct_leak_and_custom_relay() {
    // 仅开 Windows 系统代理（无 env_proxy、无 TUN）时：CLI Agent 标为 DirectLeak，GUI 标为 AgentProxy
    let cli_ctx = resolve_agent_route(&AgentContextInput {
        tool_id: "codex".to_string(),
        display_name: "OpenAI Codex CLI".to_string(),
        is_gui_electron: false,
        default_provider: OfficialProvider::OpenAi,
        custom_base_url: None,
        agent_proxy: None,
        env_proxy: None,
        no_proxy_raw: String::new(),
        tun_detected: false,
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".to_string()),
    });
    assert_eq!(cli_ctx.route_kind, AgentRouteKind::DirectLeak);
    assert!(cli_ctx.effective_proxy.is_none());

    let gui_ctx = resolve_agent_route(&AgentContextInput {
        tool_id: "cursor".to_string(),
        display_name: "Cursor".to_string(),
        is_gui_electron: true,
        default_provider: OfficialProvider::OpenAi,
        custom_base_url: None,
        agent_proxy: None,
        env_proxy: None,
        no_proxy_raw: String::new(),
        tun_detected: false,
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".to_string()),
    });
    assert_eq!(gui_ctx.route_kind, AgentRouteKind::AgentProxy);
    assert_eq!(
        gui_ctx.effective_proxy.as_deref(),
        Some("http://127.0.0.1:7897")
    );

    // 自定义 ANTHROPIC_BASE_URL -> CustomRelay 且不误报官方 403
    let relay_ctx = resolve_agent_route(&AgentContextInput {
        tool_id: "claude_code".to_string(),
        display_name: "Claude Code".to_string(),
        is_gui_electron: false,
        default_provider: OfficialProvider::Claude,
        custom_base_url: Some("https://relay.example.com/v1".to_string()),
        agent_proxy: None,
        env_proxy: None,
        no_proxy_raw: String::new(),
        tun_detected: false,
        system_proxy_enabled: false,
        system_proxy_server: None,
    });
    assert_eq!(relay_ctx.route_kind, AgentRouteKind::CustomRelay);
    assert!(relay_ctx.is_custom_or_local);
    let (relay_verdict, _) = classify_api_response(
        OfficialProvider::Claude,
        relay_ctx.is_custom_or_local,
        false,
        403,
        None,
        "missing bearer",
    );
    assert_eq!(relay_verdict, AgentEgressVerdict::CustomReachable);
}

#[test]
fn redact_masks_ipv6_and_custom_relay_host() {
    assert_eq!(
        redact_public_ip("2408:8207:191c:abcd::1"),
        "2408:8207:****:****"
    );
    assert_eq!(redact_relay_host("api.my-private-relay.com"), "api.***.com");
    assert_eq!(redact_relay_host("api.openai.com"), "api.openai.com");
}

#[test]
fn clash_rule_engine_resolves_ai_split_route_and_cf_trace() {
    let mut group_selected = std::collections::HashMap::new();
    group_selected.insert("Proxy".to_string(), "🇭🇰 [HK]".to_string());
    group_selected.insert("AI".to_string(), "🇺🇸 [US]-1".to_string());
    group_selected.insert("Final".to_string(), "Proxy".to_string());

    let engine = ClashRuleEngine {
        client_name: "Clash Verge".to_string(),
        mode: "rule".to_string(),
        tun_enabled: None,
        global_selected: None,
        group_selected,
        rules: vec![
            ClashRuleEntry {
                kind: ClashRuleKind::GeoSite("openai".to_string()),
                target: "AI".to_string(),
                raw: "GEOSITE,openai,AI".to_string(),
            },
            ClashRuleEntry {
                kind: ClashRuleKind::RuleSet("ai-rules".to_string()),
                target: "AI".to_string(),
                raw: "RULE-SET,ai-rules,AI".to_string(),
            },
            ClashRuleEntry {
                kind: ClashRuleKind::DomainSuffix("generativelanguage.googleapis.com".to_string()),
                target: "AI".to_string(),
                raw: "DOMAIN-SUFFIX,generativelanguage.googleapis.com,AI".to_string(),
            },
            ClashRuleEntry {
                kind: ClashRuleKind::Match,
                target: "Final".to_string(),
                raw: "MATCH,Final".to_string(),
            },
        ],
    };

    let m_openai: ClashRouteMatch = engine.match_host("api.openai.com").unwrap();
    assert_eq!(m_openai.policy_group, "AI");
    let m_claude: ClashRouteMatch = engine.match_host("api.anthropic.com").unwrap();
    assert_eq!(m_claude.policy_group, "AI");
    let m_gemini: ClashRouteMatch = engine
        .match_host("generativelanguage.googleapis.com")
        .unwrap();
    assert_eq!(m_gemini.policy_group, "AI");
    assert_eq!(m_gemini.selected_node.as_deref(), Some("🇺🇸 [US]-1"));

    let m_default: ClashRouteMatch = engine.match_host("api.ipapi.is").unwrap();
    assert_eq!(m_default.policy_group, "Final");
    assert_eq!(m_default.selected_node.as_deref(), Some("🇭🇰 [HK]"));

    let trace = "fl=1293f145\nip=72.1.182.160\ncolo=IAD\nloc=US\n";
    assert_eq!(
        parse_cloudflare_trace(trace),
        Some(("72.1.182.160".to_string(), "US".to_string()))
    );

    let custom_json = serde_json::json!({
        "ip_address": "198.51.100.42",
        "country_iso": "US",
        "city": "Los Angeles",
        "asn_org": "Cloudflare, Inc.",
        "hosting": true
    });
    let parsed = parse_generic_ip_json("my_worker", &custom_json, &["CN".to_string()]).unwrap();
    assert_eq!(parsed.ip, "198.51.100.42");
    assert_eq!(parsed.country_code, "US");
    assert_eq!(parsed.provider, "my_worker");
    assert!(!parsed.is_restricted_region);
}

#[test]
fn portable_mode_redirects_data_dir_to_sibling_data() {
    use envpulse_core::rules::{is_portable_mode_in, resolve_app_data_dir_for_exe};

    let tmp = tempfile::tempdir().unwrap();
    let exe_dir = tmp.path();

    // 默认不存在标记文件时，不应判定为便携模式
    assert!(!is_portable_mode_in(exe_dir));
    let std_dir = resolve_app_data_dir_for_exe(Some(exe_dir));
    assert_ne!(std_dir, exe_dir.join("data"));

    // 放置 portable.flag 后自动重定向至同级 ./data/
    let flag = exe_dir.join("portable.flag");
    fs::write(&flag, "").unwrap();
    assert!(is_portable_mode_in(exe_dir));
    assert_eq!(
        resolve_app_data_dir_for_exe(Some(exe_dir)),
        exe_dir.join("data")
    );

    // 改用 .portable 同样生效
    fs::remove_file(&flag).unwrap();
    fs::write(exe_dir.join(".portable"), "").unwrap();
    assert!(is_portable_mode_in(exe_dir));
    assert_eq!(
        resolve_app_data_dir_for_exe(Some(exe_dir)),
        exe_dir.join("data")
    );

    // 兼容 Windows 便携包 cli/envpulse.exe 子目录共享上层 ./data/
    let cli_sub = exe_dir.join("cli");
    fs::create_dir_all(&cli_sub).unwrap();
    assert_eq!(
        resolve_app_data_dir_for_exe(Some(&cli_sub)),
        exe_dir.join("data")
    );
}

#[test]
fn qa_fixes_byok_validation_deepseek_provider_and_isolated_data_dir() {
    use envpulse_core::doctor::byok::test_byok_connection;
    use envpulse_core::rules::resolve_app_data_dir_for_exe;

    // 1. 数据目录与安装目录 EnvPulse 隔离（B9）
    let std_dir = resolve_app_data_dir_for_exe(None);
    assert_eq!(
        std_dir.file_name().and_then(|s| s.to_str()),
        Some("EnvPulseData")
    );

    // 2. DeepSeek Harness 映射至 OfficialProvider::DeepSeek 而非 OpenAI（误报修复）
    let dsh_ctx = resolve_agent_route(&AgentContextInput {
        tool_id: "deepseek_harness".to_string(),
        display_name: "DeepSeek Harness".to_string(),
        is_gui_electron: false,
        default_provider: OfficialProvider::DeepSeek,
        custom_base_url: None,
        agent_proxy: None,
        env_proxy: None,
        no_proxy_raw: String::new(),
        tun_detected: false,
        system_proxy_enabled: false,
        system_proxy_server: None,
    });
    assert_eq!(dsh_ctx.target_host, "api.deepseek.com");
    let (v_ds, _) =
        classify_api_response(OfficialProvider::DeepSeek, false, false, 401, None, "{}");
    assert_eq!(v_ds, AgentEgressVerdict::Allowed);

    // 3. BYOK 空 Key 与无效 URL 在 0ms 内前置拦截并返回中文提示（B5）
    let rt = tokio::runtime::Runtime::new().unwrap();
    let bad_url = rt.block_on(test_byok_connection("not-a-url", "gpt-4o-mini", None));
    assert!(!bad_url.ok);
    assert!(bad_url.message.contains("http://"));

    let empty_key = rt.block_on(test_byok_connection(
        "https://api.openai.com/v1",
        "gpt-4o-mini",
        Some(""),
    ));
    assert!(!empty_key.ok);
    assert_eq!(empty_key.latency_ms, 0);
    assert!(empty_key.message.contains("API Key"));
}

#[test]
fn issue_tier_and_portable_ignored_findings_persistence() {
    use envpulse_core::model::{classify_issue_tier, default_impact_for_rule, IssueTier};
    use envpulse_core::repair::snapshot::{load_ignored_findings_in, save_ignored_findings_in};
    use envpulse_core::rules::resolve_app_data_dir_for_exe;

    assert_eq!(
        classify_issue_tier("NET_DNS_LEAK"),
        IssueTier::ActionRequired
    );
    assert_eq!(
        classify_issue_tier("NET_AGENT_DIRECT_LEAK"),
        IssueTier::ActionRequired
    );
    assert_eq!(
        classify_issue_tier("PATH_BROKEN_OR_DUPLICATE"),
        IssueTier::Optional
    );
    assert_eq!(
        classify_issue_tier("SKILL_HEALTH_OR_DRIFT"),
        IssueTier::Optional
    );
    assert!(!default_impact_for_rule("PATH_BROKEN_OR_DUPLICATE").is_empty());

    // 便携模式 ./data/ignored_findings.json 与标准模式数据目录均可读写持久化
    let tmp = tempfile::tempdir().unwrap();
    let exe_dir = tmp.path();
    fs::write(exe_dir.join("portable.flag"), "").unwrap();
    let portable_data = resolve_app_data_dir_for_exe(Some(exe_dir));
    assert_eq!(portable_data, exe_dir.join("data"));

    let codes = vec![
        "PATH_BROKEN_OR_DUPLICATE".to_string(),
        "CACHE_SAFE_RECLAIMABLE".to_string(),
        "PATH_BROKEN_OR_DUPLICATE".to_string(),
    ];
    save_ignored_findings_in(&portable_data, &codes).unwrap();
    assert!(portable_data.join("ignored_findings.json").is_file());
    let loaded = load_ignored_findings_in(&portable_data);
    assert_eq!(
        loaded,
        vec![
            "PATH_BROKEN_OR_DUPLICATE".to_string(),
            "CACHE_SAFE_RECLAIMABLE".to_string()
        ]
    );
}

#[test]
fn readiness_runtime_gating_ps_policy_mcp_cmd_and_credential_redline() {
    use envpulse_core::model::{
        IssueTier, PathHealthReport, RuntimeStatusKind, ToolInstance, ToolRunState,
    };
    use envpulse_core::probe::readiness::{
        classify_runtime_status, parse_node_major, parse_powershell_execution_policy,
        scan_readiness, verify_mcp_command_with,
    };

    // 1. 依赖分级：有依赖缺运行时 -> ActionRequired；无依赖缺运行时 -> OptionalMissing (Optional)
    assert_eq!(parse_node_major("v22.14.0"), Some(22));
    assert_eq!(
        classify_runtime_status(false, false, true),
        (RuntimeStatusKind::Missing, IssueTier::ActionRequired)
    );
    assert_eq!(
        classify_runtime_status(false, false, false),
        (RuntimeStatusKind::OptionalMissing, IssueTier::Optional)
    );
    assert_eq!(
        classify_runtime_status(true, false, true),
        (RuntimeStatusKind::VersionTooLow, IssueTier::ActionRequired)
    );

    // 2. PowerShell Get-ExecutionPolicy -List 解析
    let restricted_out = "\n        Scope ExecutionPolicy\n        ----- ---------------\nMachinePolicy       Undefined\n   UserPolicy       Undefined\n      Process       Undefined\n  CurrentUser      Restricted\n LocalMachine       Undefined\n";
    assert_eq!(
        parse_powershell_execution_policy(restricted_out),
        ("Restricted".to_string(), true, false)
    );

    let ok_out = "MachinePolicy Undefined\nUserPolicy Undefined\nProcess Undefined\nCurrentUser RemoteSigned\nLocalMachine Restricted\n";
    assert_eq!(
        parse_powershell_execution_policy(ok_out),
        ("RemoteSigned".to_string(), false, false)
    );

    let gpo_out = "MachinePolicy AllSigned\nCurrentUser Bypass\n";
    assert_eq!(
        parse_powershell_execution_policy(gpo_out),
        ("AllSigned".to_string(), true, true)
    );

    // 3. MCP 命令可执行性校验（Mock which 与 file_exists）
    let which_stub = |cmd: &str| -> Option<std::path::PathBuf> {
        if cmd == "npx" {
            Some(std::path::PathBuf::from(
                "C:\\Program Files\\nodejs\\npx.cmd",
            ))
        } else {
            None
        }
    };
    assert!(verify_mcp_command_with("npx", which_stub, |_| false).is_some());
    assert!(verify_mcp_command_with("uvx", which_stub, |_| false).is_none());
    assert!(
        verify_mcp_command_with("C:\\nonexistent\\mcp-server.exe", which_stub, |_| false).is_none()
    );

    // 4. 凭据红线：即使存在任意环境变量密钥，ReadinessReport JSON 中绝不含明文密钥
    let dummy_tool = ToolInstance {
        tool_id: "claude_code".to_string(),
        display_name: "Claude Code".to_string(),
        category: "ai_coding".to_string(),
        support_level: envpulse_core::model::SupportLevel::Full,
        run_state: ToolRunState::Installed,
        version: Some("1.0.0".to_string()),
        install_source: None,
        executable_path: None,
        config_dir: None,
        mcp_capable: true,
        skills_capable: true,
        disk_usage: Default::default(),
        processes: Vec::new(),
    };
    let (rd, _findings) = scan_readiness(&[dummy_tool], &PathHealthReport::default(), &[], &[]);
    let json = serde_json::to_string(&rd).unwrap();
    assert!(!json.contains("sk-ant-"));
    assert!(!json.contains("sk-"));
}

#[test]
fn guard_rejects_empty_expected_and_mismatched_uri_sets() {
    use envpulse_core::repair::guard::{assert_fingerprints_unchanged, compute_text_fingerprint};

    let fp_a = compute_text_fingerprint("file:///tmp/a.json", "content-a");
    let fp_b = compute_text_fingerprint("file:///tmp/b.json", "content-b");

    // Empty expected must reject non-empty current
    assert!(assert_fingerprints_unchanged(&[], std::slice::from_ref(&fp_a)).is_err());

    // Mismatched URI sets in either direction must fail
    assert!(assert_fingerprints_unchanged(
        std::slice::from_ref(&fp_a),
        std::slice::from_ref(&fp_b)
    )
    .is_err());
    assert!(
        assert_fingerprints_unchanged(std::slice::from_ref(&fp_a), &[fp_a.clone(), fp_b]).is_err()
    );
    assert!(assert_fingerprints_unchanged(
        std::slice::from_ref(&fp_a),
        std::slice::from_ref(&fp_a)
    )
    .is_ok());
}

#[test]
fn snapshot_plan_safety_and_backup_created_dedup() {
    use envpulse_core::model::FixPlan;
    use envpulse_core::repair::guard::compute_text_fingerprint;
    use envpulse_core::repair::snapshot::{
        compute_action_hash, create_snapshot_full_in, save_plan_with_action_in, validate_safe_id,
        verify_and_consume_plan_in, SnapshotMeta,
    };

    assert!(validate_safe_id("").is_err());
    assert!(validate_safe_id("../escape").is_err());
    assert!(validate_safe_id("a/b").is_err());
    assert!(validate_safe_id(r"a\b").is_err());
    assert!(validate_safe_id("plan_valid-123").is_ok());

    let dir = TempDir::new().unwrap();
    let plans_dir = dir.path().join("plans");
    let snaps_dir = dir.path().join("snapshots");

    let plan = FixPlan {
        plan_id: "plan_safety_test_01".to_string(),
        finding_id: "TEST".to_string(),
        summary: "test".to_string(),
        impact: None,
        diffs: Vec::new(),
        requires_elevation: false,
        can_rollback: true,
    };
    let fps = vec![compute_text_fingerprint("file:///tmp/x.json", "abc")];
    let action_hash = compute_action_hash(&serde_json::json!({ "op": "enable", "id": 1 })).unwrap();

    save_plan_with_action_in(&plans_dir, &plan, &fps, "mcp_sync", &action_hash).unwrap();

    // Wrong action_tag or action_hash must be rejected without consuming the valid plan
    assert!(verify_and_consume_plan_in(
        &plans_dir,
        &plan.plan_id,
        "plugin_toggle",
        Some(&action_hash)
    )
    .is_err());
    assert!(
        verify_and_consume_plan_in(&plans_dir, &plan.plan_id, "mcp_sync", Some("wrong_hash"))
            .is_err()
    );

    // Matching tag + hash consumes plan once; replay must fail
    verify_and_consume_plan_in(&plans_dir, &plan.plan_id, "mcp_sync", Some(&action_hash)).unwrap();
    assert!(
        verify_and_consume_plan_in(&plans_dir, &plan.plan_id, "mcp_sync", Some(&action_hash))
            .is_err()
    );

    // Future-dated or expired timestamps must be rejected
    let plan2 = FixPlan {
        plan_id: "plan_safety_test_02".to_string(),
        ..plan.clone()
    };
    let p2_path =
        save_plan_with_action_in(&plans_dir, &plan2, &fps, "mcp_sync", &action_hash).unwrap();
    let mut val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&p2_path).unwrap()).unwrap();
    val["created_at_epoch_secs"] = serde_json::json!(chrono::Utc::now().timestamp() + 3600);
    fs::write(&p2_path, serde_json::to_string_pretty(&val).unwrap()).unwrap();
    assert!(
        verify_and_consume_plan_in(&plans_dir, &plan2.plan_id, "mcp_sync", Some(&action_hash))
            .is_err()
    );

    val["created_at_epoch_secs"] = serde_json::json!(1_i64);
    fs::write(&p2_path, serde_json::to_string_pretty(&val).unwrap()).unwrap();
    assert!(
        verify_and_consume_plan_in(&plans_dir, &plan2.plan_id, "mcp_sync", Some(&action_hash))
            .is_err()
    );

    // file_backups & created_files deduplication: existing backed-up path is not recorded in created_files
    let existing_file = dir.path().join("existing.json");
    fs::write(&existing_file, "{\"ok\":true}").unwrap();
    let receipt = create_snapshot_full_in(
        &snaps_dir,
        "test",
        "dedup",
        Vec::new(),
        &[existing_file.as_path()],
        &[],
        &[],
        &[],
    )
    .unwrap();
    let meta_raw =
        fs::read_to_string(snaps_dir.join(receipt.snapshot_id()).join("meta.json")).unwrap();
    let meta: SnapshotMeta = serde_json::from_str(&meta_raw).unwrap();
    assert_eq!(meta.file_backups.len(), 1);
    assert!(meta.created_files.is_empty());
}

#[test]
fn mcp_codec_cst_escaping_bom_codex_inline_headers_and_disable_absent() {
    use envpulse_core::model::{CanonicalMcpSpec, CanonicalMcpTransport};
    use envpulse_core::repair::mcp_codec::{read_mcp_spec, upsert_mcp, McpDialect};
    use envpulse_core::repair::mcp_fixer::{McpSyncFixer, McpSyncOp};
    use envpulse_core::repair::snapshot::create_snapshot_in;

    let mut env_map = BTreeMap::new();
    env_map.insert(
        "OPENAI_API_KEY".to_string(),
        "sk-proj-secret1234567890abcdef".to_string(),
    );
    let win_spec = CanonicalMcpSpec {
        name: "win-tool".to_string(),
        transport: CanonicalMcpTransport::Stdio {
            command: r"C:\Users\alice\bin\tool.exe".to_string(),
            args: vec![
                "--flag=\"quoted\"".to_string(),
                "line1\nline2\tindent".to_string(),
            ],
            env: env_map,
        },
        enabled: true,
    };

    // Preserve UTF-8 BOM + roundtrip backslashes, quotes, control chars cleanly
    let json_bom = "\u{feff}{\n  \"mcpServers\": {}\n}\n";
    let updated_json = upsert_mcp(McpDialect::StandardJson, json_bom, &win_spec).unwrap();
    assert!(updated_json.starts_with('\u{feff}'));
    assert!(
        serde_json::from_str::<serde_json::Value>(updated_json.trim_start_matches('\u{feff}'))
            .is_ok()
    );
    let parsed_back = read_mcp_spec(McpDialect::StandardJson, &updated_json, "win-tool")
        .unwrap()
        .unwrap();
    assert_eq!(parsed_back.transport, win_spec.transport);

    // Non-object mcpServers must return Err instead of destructive overwrite
    assert!(upsert_mcp(
        McpDialect::StandardJson,
        r#"{"mcpServers": "not-an-object"}"#,
        &win_spec,
    )
    .is_err());

    // CodexToml preserves comments and supports inline headers
    let codex_initial = "# top user comment\n[mcp_servers]\n";
    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".to_string(),
        "Bearer tok-xyz-999".to_string(),
    );
    let http_spec = CanonicalMcpSpec {
        name: "remote-http".to_string(),
        transport: CanonicalMcpTransport::Http {
            url: "https://mcp.example.com/sse".to_string(),
            headers,
        },
        enabled: true,
    };
    let updated_toml = upsert_mcp(McpDialect::CodexToml, codex_initial, &http_spec).unwrap();
    assert!(updated_toml.contains("# top user comment"));
    let parsed_http = read_mcp_spec(McpDialect::CodexToml, &updated_toml, "remote-http")
        .unwrap()
        .unwrap();
    assert_eq!(parsed_http.transport, http_spec.transport);

    // Disable on absent file must be a clean no-op creating no file
    let tmp = TempDir::new().unwrap();
    let missing_cfg = tmp.path().join("nonexistent-mcp.json");
    let snaps_root = tmp.path().join("snapshots");
    let fixer = McpSyncFixer::with_path(
        "claude_code",
        "Claude Code",
        McpDialect::StandardJson,
        missing_cfg.clone(),
        McpSyncOp::Disable {
            mcp_name: "ghost".to_string(),
        },
        snaps_root.clone(),
    );
    let (plan, fps) = fixer.plan().unwrap();
    let receipt = create_snapshot_in(&snaps_root, &plan.summary, fps, &[]).unwrap();
    let status = fixer.apply_verified(&receipt).unwrap();
    assert!(matches!(status, VerifyStatus::Passed { .. }));
    assert!(!missing_cfg.exists());
}

#[test]
fn plugin_fixer_protected_paths_allowlist_and_dsh_empty_disable() {
    use envpulse_core::model::PluginHost;
    use envpulse_core::repair::plugin_fixer::{
        assert_dir_contains_no_protected_files, assert_safe_plugin_target_path,
        toggle_dsh_patch_yaml, PluginToggleFixer,
    };

    let tmp = TempDir::new().unwrap();
    for forbidden in [
        "cordis.yml",
        "cordis.yaml",
        "cordis.yml.",
        "cordis.yml:ads",
        ".credentials.json",
        "auth.json",
        "oauth_creds.json",
    ] {
        assert!(
            assert_safe_plugin_target_path(&tmp.path().join(forbidden)).is_err(),
            "expected protection error for {forbidden}"
        );
    }
    assert!(
        assert_safe_plugin_target_path(&tmp.path().join("sub").join("..").join("cordis.yml"))
            .is_err()
    );

    let safe_dir = tmp.path().join("safe-plugin-dir");
    fs::create_dir_all(&safe_dir).unwrap();
    fs::write(safe_dir.join("index.js"), "console.log(1);").unwrap();
    assert!(assert_dir_contains_no_protected_files(&safe_dir).is_ok());

    let cred_dir = tmp.path().join("cred-plugin-dir");
    fs::create_dir_all(&cred_dir).unwrap();
    fs::write(cred_dir.join(".credentials.json"), "{}").unwrap();
    assert!(assert_dir_contains_no_protected_files(&cred_dir).is_err());

    // Host filename allowlist blocks arbitrary filenames
    assert!(PluginToggleFixer::new(
        PluginHost::ClaudeCode,
        "global".to_string(),
        "demo@mkt".to_string(),
        "demo".to_string(),
        tmp.path().join("random.json"),
        false,
    )
    .is_err());

    // Empty / BOM cordis.patch.yml disable must cleanly create disabled sequence entry
    let yaml_out = toggle_dsh_patch_yaml("\u{feff}", "my-plugin", false).unwrap();
    assert!(yaml_out.starts_with('\u{feff}'));
    assert!(yaml_out.contains("my-plugin"));
    assert!(yaml_out.contains("disabled: true"));
    assert!(toggle_dsh_patch_yaml("", "my-plugin", true).is_err());
}

#[test]
fn skill_fixer_validation_same_path_promote_and_unify_shared_dest() {
    use envpulse_core::repair::skill_fixer::{
        unify_skill_apply, unify_skill_plan, validate_skill_name, SkillSyncFixer, SkillSyncOp,
    };
    use envpulse_core::rules::{AgentPathSpec, AgentRule, PlatformAgentPaths};

    for bad in ["", ".", "..", "a/b", r"a\b", "bad.", "bad ", "evil:ads"] {
        assert!(validate_skill_name(bad).is_err(), "expected invalid: {bad}");
    }
    assert!(validate_skill_name("valid-skill_01").is_ok());

    let tmp = TempDir::new().unwrap();
    let shared_root = tmp.path().join("shared_skills");
    let snaps_root = tmp.path().join("snapshots");
    let shared_dest = shared_root.join("s1");
    fs::create_dir_all(&shared_dest).unwrap();
    fs::write(shared_dest.join("SKILL.md"), "# S1\n").unwrap();

    let platform = current_platform();
    let same_path_fixer = SkillSyncFixer::new(
        platform.as_ref(),
        shared_root.clone(),
        snaps_root.clone(),
        SkillSyncOp::Promote {
            source_dir: shared_dest.clone(),
            skill_name: "s1".to_string(),
        },
    );
    assert!(same_path_fixer.plan().is_err());

    // Unify when shared_dest already has an existing dir & rollback restores it cleanly
    let skill_name = "team-skill";
    let existing_shared = shared_root.join(skill_name);
    fs::create_dir_all(&existing_shared).unwrap();
    fs::write(existing_shared.join("SKILL.md"), "OLD_SHARED_CONTENT").unwrap();

    let baseline = tmp.path().join("baseline_skill");
    fs::create_dir_all(&baseline).unwrap();
    fs::write(baseline.join("SKILL.md"), "NEW_BASELINE_CONTENT").unwrap();

    let agent_skills_dir = tmp.path().join("agent_skills");
    fs::create_dir_all(&agent_skills_dir).unwrap();
    let spec = AgentPathSpec {
        skills_dir: Some(agent_skills_dir.to_string_lossy().to_string()),
        ..Default::default()
    };
    let rule = AgentRule {
        id: "mock_agent".to_string(),
        display_name: "Mock Agent".to_string(),
        category: "ai_coding".to_string(),
        support_level: envpulse_core::model::SupportLevel::Full,
        paths: Some(PlatformAgentPaths {
            windows: Some(spec.clone()),
            linux: Some(spec),
        }),
        ..Default::default()
    };

    let unify_plan = unify_skill_plan(
        platform.as_ref(),
        &shared_root,
        skill_name,
        &baseline,
        &[&rule],
    )
    .unwrap();
    let dir_refs: Vec<&Path> = unify_plan
        .dirs_to_backup
        .iter()
        .map(|p| p.as_path())
        .collect();
    let receipt = create_snapshot_full_in(
        &snaps_root,
        "skill_unify",
        &unify_plan.plan.summary,
        unify_plan.fingerprints.clone(),
        &[],
        &dir_refs,
        &unify_plan.created_links,
        &unify_plan.plan.diffs,
    )
    .unwrap();
    let status = unify_skill_apply(
        platform.as_ref(),
        &shared_root,
        &snaps_root,
        skill_name,
        &baseline,
        &[&rule],
        &receipt,
    )
    .unwrap();
    assert!(matches!(status, VerifyStatus::Passed { .. }));
    assert_eq!(
        fs::read_to_string(existing_shared.join("SKILL.md")).unwrap(),
        "NEW_BASELINE_CONTENT"
    );
    assert!(platform
        .read_skill_link_target(&agent_skills_dir.join(skill_name))
        .is_some());

    let rb = rollback_snapshot_with_platform_force_in(
        &snaps_root,
        receipt.snapshot_id(),
        platform.as_ref(),
        true,
    )
    .unwrap();
    assert!(rb.verified);
    assert_eq!(
        fs::read_to_string(existing_shared.join("SKILL.md")).unwrap(),
        "OLD_SHARED_CONTENT"
    );
    assert!(!agent_skills_dir.join(skill_name).exists());
}

#[test]
fn redact_ipv6_paths_schemes_and_agent_egress_verdicts() {
    use envpulse_core::model::{AgentEgressVerdict, AgentRouteKind};
    use envpulse_core::probe::agent_egress::{
        classify_api_response, resolve_agent_route, AgentContextInput, OfficialProvider,
    };

    let sample = "ipv6=2001::1 alt=2408:8207:: mac=/Users/alice/work wsl=/mnt/c/Users/bob/proj \
                  proxy=socks4://user:pass@127.0.0.1:1080 hf=hf_abcdefghijklmnopqrstuvwxyz123456 \
                  gsk=gsk_abcdefghijklmnopqrstuvwxyz123456 xai=xai-abcdefghijklmnopqrstuvwxyz123456";
    let masked = envpulse_core::doctor::redact::redact_text_with_public_ips(sample);
    assert!(!masked.contains("2001::1"));
    assert!(!masked.contains("2408:8207::"));
    assert!(!masked.contains("alice"));
    assert!(!masked.contains("bob"));
    assert!(!masked.contains("user:pass"));
    assert!(masked.contains("127.0.0.1"));
    assert!(!masked.contains("hf_abcdefghijklmnopqrstuvwxyz"));
    assert!(!masked.contains("gsk_abcdefghijklmnopqrstuvwxyz"));
    assert!(!masked.contains("xai-abcdefghijklmnopqrstuvwxyz"));

    let (v451, _) = classify_api_response(OfficialProvider::OpenAi, false, false, 451, None, "");
    assert_eq!(v451, AgentEgressVerdict::GeoBlocked403);
    let (v503, _) = classify_api_response(OfficialProvider::OpenAi, false, false, 503, None, "");
    assert_eq!(v503, AgentEgressVerdict::TimeoutOrFailed);
    let (v407, _) = classify_api_response(OfficialProvider::OpenAi, false, false, 407, None, "");
    assert_eq!(v407, AgentEgressVerdict::TimeoutOrFailed);

    let deepseek_ctx = resolve_agent_route(&AgentContextInput {
        tool_id: "deepseek".to_string(),
        display_name: "DeepSeek CLI".to_string(),
        is_gui_electron: false,
        default_provider: OfficialProvider::DeepSeek,
        custom_base_url: None,
        agent_proxy: None,
        env_proxy: None,
        no_proxy_raw: String::new(),
        tun_detected: false,
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".to_string()),
    });
    assert_eq!(deepseek_ctx.route_kind, AgentRouteKind::Direct);

    let gui_ctx = resolve_agent_route(&AgentContextInput {
        tool_id: "cursor".to_string(),
        display_name: "Cursor".to_string(),
        is_gui_electron: true,
        default_provider: OfficialProvider::OpenAi,
        custom_base_url: None,
        agent_proxy: None,
        env_proxy: None,
        no_proxy_raw: String::new(),
        tun_detected: false,
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".to_string()),
    });
    assert_eq!(gui_ctx.route_kind, AgentRouteKind::AgentProxy);
    assert_eq!(
        gui_ctx.effective_proxy.as_deref(),
        Some("http://127.0.0.1:7897")
    );
}

#[test]
fn gemini_shared_dir_never_misclassified_or_deleted_as_orphan_gemini_cli() {
    use envpulse_core::model::{CacheRiskLevel, SupportLevel, ToolRunState};
    use envpulse_core::platform::InstalledDesktopApp;
    use envpulse_core::rules::{
        AgentPathSpec, AgentRule, AgentsRuleSet, CacheDirsSpec, CacheTargetRule, CachesRuleSet,
        PlatformAgentPaths, PlatformCachePaths,
    };
    use envpulse_core::scanner::agent::scan_agents;
    use envpulse_core::scanner::cache::{
        is_unsafe_orphan_dir, scan_caches_with_agent_rules, DirMeasureCache,
    };

    struct DesktopMockPlatform {
        apps: Vec<InstalledDesktopApp>,
    }

    impl PlatformAdapter for DesktopMockPlatform {
        fn platform_kind(&self) -> PlatformKind {
            PlatformKind::Windows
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
            panic!("安全测试中禁止触发删除路径: {}", path.display());
        }
        fn list_installed_desktop_apps(&self) -> Vec<InstalledDesktopApp> {
            self.apps.clone()
        }
    }

    let tmp = TempDir::new().unwrap();
    let gemini_root = tmp.path().join(".gemini");
    let agy_dir = gemini_root.join("antigravity");
    let agy_brain = agy_dir.join("brain");
    let agy_cfg = gemini_root.join("config");
    let agy_cli_dir = gemini_root.join("antigravity-cli");
    fs::create_dir_all(&agy_brain).unwrap();
    fs::create_dir_all(&agy_cfg).unwrap();
    fs::create_dir_all(&agy_cli_dir).unwrap();
    fs::write(agy_brain.join("memory.pb"), b"ANTIGRAVITY_BRAIN_DATA_12345").unwrap();
    fs::write(agy_cfg.join("mcp_config.json"), b"{\"mcpServers\":{}}").unwrap();
    fs::write(agy_cli_dir.join("cli.log"), b"agy log").unwrap();

    let fake_agy_app_dir = tmp.path().join("AntigravityApp");
    fs::create_dir_all(&fake_agy_app_dir).unwrap();
    let fake_agy_exe = fake_agy_app_dir.join("Antigravity.exe");
    fs::write(&fake_agy_exe, b"MZ").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_agy_exe, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let empty_orphan_dir = tmp.path().join(".empty_tool");
    fs::create_dir_all(&empty_orphan_dir).unwrap();

    let vscode_ext_dir = tmp
        .path()
        .join("CodeGlobalStorage")
        .join("saoudrizwan.claude-dev");
    fs::create_dir_all(&vscode_ext_dir).unwrap();
    fs::write(vscode_ext_dir.join("tasks.json"), b"{\"tasks\":[]}").unwrap();
    let vscode_app_dir = tmp.path().join("VSCodeApp");
    fs::create_dir_all(&vscode_app_dir).unwrap();
    let fake_vscode_exe = vscode_app_dir.join("Code.exe");
    fs::write(&fake_vscode_exe, b"MZ").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_vscode_exe, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let make_paths = |spec: AgentPathSpec| {
        Some(PlatformAgentPaths {
            windows: Some(spec.clone()),
            linux: Some(spec),
        })
    };

    let agents = AgentsRuleSet {
        schema_version: "0.1".to_string(),
        agent: vec![
            AgentRule {
                id: "antigravity".to_string(),
                display_name: "Antigravity".to_string(),
                category: "ai_coding".to_string(),
                support_level: SupportLevel::Full,
                binaries: vec!["agy_missing_bin".to_string()],
                gui_executables: vec!["Antigravity.exe".to_string()],
                paths: make_paths(AgentPathSpec {
                    config_dir: Some(agy_dir.to_string_lossy().to_string()),
                    extra_config_dirs: vec![agy_cfg.to_string_lossy().to_string()],
                    mcp_config: Some(
                        agy_cfg
                            .join("mcp_config.json")
                            .to_string_lossy()
                            .to_string(),
                    ),
                    data_dirs: vec![agy_brain.to_string_lossy().to_string()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            AgentRule {
                id: "gemini_cli".to_string(),
                display_name: "Gemini CLI".to_string(),
                category: "ai_coding".to_string(),
                support_level: SupportLevel::Full,
                binaries: vec!["gemini_missing_bin".to_string()],
                config_markers: vec![
                    "settings.json".to_string(),
                    "oauth_creds.json".to_string(),
                    "google_accounts.json".to_string(),
                    ".env".to_string(),
                    "tmp".to_string(),
                ],
                allow_orphan_cleanup: Some(false),
                paths: make_paths(AgentPathSpec {
                    config_dir: Some(gemini_root.to_string_lossy().to_string()),
                    mcp_config: Some(
                        gemini_root
                            .join("settings.json")
                            .to_string_lossy()
                            .to_string(),
                    ),
                    skills_dir: Some(gemini_root.join("skills").to_string_lossy().to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            AgentRule {
                id: "empty_tool".to_string(),
                display_name: "Empty Tool".to_string(),
                category: "ai_coding".to_string(),
                support_level: SupportLevel::Basic,
                binaries: vec!["empty_missing_bin".to_string()],
                paths: make_paths(AgentPathSpec {
                    config_dir: Some(empty_orphan_dir.to_string_lossy().to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            AgentRule {
                id: "vscode".to_string(),
                display_name: "VS Code".to_string(),
                category: "runtime".to_string(),
                support_level: SupportLevel::Discovery,
                binaries: vec!["code_missing_bin".to_string()],
                gui_executables: vec!["Code.exe".to_string()],
                ..Default::default()
            },
            AgentRule {
                id: "cline_cli".to_string(),
                display_name: "Cline".to_string(),
                category: "ai_coding".to_string(),
                support_level: SupportLevel::Basic,
                binaries: vec!["cline_missing_bin".to_string()],
                host_tools: vec!["vscode".to_string()],
                paths: make_paths(AgentPathSpec {
                    config_dir: Some(tmp.path().join(".cline").to_string_lossy().to_string()),
                    extra_config_dirs: vec![vscode_ext_dir.to_string_lossy().to_string()],
                    data_dirs: vec![vscode_ext_dir.to_string_lossy().to_string()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        ],
    };

    let caches = CachesRuleSet {
        schema_version: "0.1".to_string(),
        cache_target: vec![CacheTargetRule {
            id: "antigravity_brain".to_string(),
            display_name: "Antigravity 记忆".to_string(),
            owner_tool: "antigravity".to_string(),
            risk_level: CacheRiskLevel::ProtectedAsset,
            hardlink_heavy: false,
            description: "protected".to_string(),
            paths: PlatformCachePaths {
                windows: Some(CacheDirsSpec {
                    dirs: vec![agy_brain.to_string_lossy().to_string()],
                }),
                linux: Some(CacheDirsSpec {
                    dirs: vec![agy_brain.to_string_lossy().to_string()],
                }),
            },
        }],
    };

    let plat = DesktopMockPlatform {
        apps: vec![
            InstalledDesktopApp {
                display_name: "Antigravity".to_string(),
                install_location: Some(fake_agy_app_dir),
                display_icon: Some(fake_agy_exe.clone()),
                executable_path: Some(fake_agy_exe),
            },
            InstalledDesktopApp {
                display_name: "Visual Studio Code".to_string(),
                install_location: Some(vscode_app_dir),
                display_icon: Some(fake_vscode_exe.clone()),
                executable_path: Some(fake_vscode_exe),
            },
        ],
    };

    // 1. 仅存在 Antigravity 子目录时，gemini_cli 绝不能被识别，Antigravity 必须识别为 Installed，空目录与 VS Code 扩展不误报孤儿
    let (tools, _) = scan_agents(&agents, &plat);
    assert!(
        tools.iter().all(|t| t.tool_id != "gemini_cli"),
        "仅含 Antigravity 目录的 .gemini 绝不能触发 gemini_cli 识别"
    );
    assert!(
        tools.iter().all(|t| t.tool_id != "empty_tool"),
        "0 字节空目录绝不能触发孤儿残留"
    );
    let agy_tool = tools.iter().find(|t| t.tool_id == "antigravity").unwrap();
    assert_eq!(agy_tool.run_state, ToolRunState::Installed);
    let cline_tool = tools.iter().find(|t| t.tool_id == "cline_cli").unwrap();
    assert_eq!(cline_tool.run_state, ToolRunState::Installed);

    // 2. 即使写入了 Gemini CLI settings.json 且未安装 gemini 命令，也绝不能把 .gemini 归入可清理的 orphan_gemini_cli 或删除
    fs::write(gemini_root.join("settings.json"), b"{\"theme\":\"dark\"}").unwrap();
    let (tools_with_settings, _) = scan_agents(&agents, &plat);
    let gcli = tools_with_settings
        .iter()
        .find(|t| t.tool_id == "gemini_cli")
        .expect("存在 settings.json 时可识别 gemini_cli");
    // gemini_cli 的 core_bytes 必须排除 Antigravity 资产大小
    assert!(gcli.disk_usage.core_bytes < 100);

    assert!(is_unsafe_orphan_dir(
        &gemini_root,
        "gemini_cli",
        &caches,
        Some(&agents)
    ));
    let (cache_rep, _) = scan_caches_with_agent_rules(
        &caches,
        Some(&agents),
        &tools_with_settings,
        &plat,
        &DirMeasureCache::new(),
    );
    assert!(
        cache_rep.items.iter().all(|i| i.id != "orphan_gemini_cli"),
        "共享父目录 .gemini 绝不能生成 orphan_gemini_cli 清理项"
    );

    // 3. 即使强制调用 clean_cache_items(["orphan_gemini_cli"]) 也必须被安全拦截，Antigravity 文件完好无损
    let clean_err =
        clean_cache_items(&["orphan_gemini_cli".to_string()], &caches, &agents, &plat).unwrap_err();
    assert!(
        clean_err.to_string().contains("安全拦截"),
        "意外错误文案: {clean_err}"
    );
    assert!(agy_brain.join("memory.pb").is_file());
    assert!(agy_cfg.join("mcp_config.json").is_file());
}

#[test]
fn codex_http_headers_and_extra_fields_preserved_and_clash_ai_rules_matched() {
    use envpulse_core::model::{CanonicalMcpSpec, CanonicalMcpTransport};
    use envpulse_core::probe::clash_rules::{ClashRuleEngine, ClashRuleEntry, ClashRuleKind};
    use envpulse_core::repair::mcp_codec::{read_mcp_spec, upsert_mcp, McpDialect};

    // 1. Codex TOML 保留 http_headers 与 startup_timeout_sec 扩展字段
    let initial = r#"[mcp_servers.remote]
url = "https://old.example.com/mcp"
http_headers = { Authorization = "Bearer old" }
startup_timeout_sec = 30
enabled = true
"#;
    let parsed_initial = read_mcp_spec(McpDialect::CodexToml, initial, "remote")
        .unwrap()
        .unwrap();
    match &parsed_initial.transport {
        CanonicalMcpTransport::Http { headers, .. } => {
            assert_eq!(
                headers.get("Authorization").map(String::as_str),
                Some("Bearer old")
            );
        }
        _ => panic!("expected Http"),
    }

    let mut next_headers = BTreeMap::new();
    next_headers.insert("Authorization".to_string(), "Bearer new".to_string());
    let updated_spec = CanonicalMcpSpec {
        name: "remote".to_string(),
        transport: CanonicalMcpTransport::Http {
            url: "https://new.example.com/mcp".to_string(),
            headers: next_headers,
        },
        enabled: true,
    };
    let updated = upsert_mcp(McpDialect::CodexToml, initial, &updated_spec).unwrap();
    assert!(updated.contains("startup_timeout_sec = 30"));
    assert!(updated.contains("http_headers"));
    let parsed_updated = read_mcp_spec(McpDialect::CodexToml, &updated, "remote")
        .unwrap()
        .unwrap();
    assert_eq!(parsed_updated.transport, updated_spec.transport);

    // 2. Clash RuleSet `ai_rules` / `copilot` / `cursor` 语义匹配
    let mut group_selected = std::collections::HashMap::new();
    group_selected.insert("AI".to_string(), "US-Node".to_string());
    let engine = ClashRuleEngine {
        client_name: "Clash Verge".to_string(),
        mode: "rule".to_string(),
        tun_enabled: None,
        global_selected: None,
        group_selected,
        rules: vec![
            ClashRuleEntry {
                kind: ClashRuleKind::RuleSet("ai_rules".to_string()),
                target: "AI".to_string(),
                raw: "RULE-SET,ai_rules,AI".to_string(),
            },
            ClashRuleEntry {
                kind: ClashRuleKind::Match,
                target: "DIRECT".to_string(),
                raw: "MATCH,DIRECT".to_string(),
            },
        ],
    };
    assert_eq!(
        engine
            .match_host("api.githubcopilot.com")
            .unwrap()
            .policy_group,
        "AI"
    );
    assert_eq!(engine.match_host("cursor.sh").unwrap().policy_group, "AI");
    assert_eq!(
        engine.match_host("baidu.com").unwrap().policy_group,
        "DIRECT"
    );
}

#[test]
fn invariant_counterexamples_are_patched() {
    use envpulse_core::doctor::redact::redact_text_with_public_ips;
    use envpulse_core::model::{CanonicalMcpSpec, CanonicalMcpTransport, FixPlan};
    use envpulse_core::platform::current_platform;
    use envpulse_core::repair::guard::SafeFixer;
    use envpulse_core::repair::mcp_codec::{read_mcp_spec, remove_mcp, upsert_mcp, McpDialect};
    use envpulse_core::repair::mcp_fixer::{McpSyncFixer, McpSyncOp};
    use envpulse_core::repair::skill_fixer::{SkillSyncFixer, SkillSyncOp};
    use envpulse_core::repair::snapshot::{
        compute_action_hash, create_snapshot_full_in, create_snapshot_in,
        rollback_snapshot_with_platform_in, save_plan_with_action_in, verify_and_consume_plan_in,
    };
    use envpulse_core::scanner::cache::{measure_dirs_bytes, norm_path_str, prune_nested_dirs};

    let tmp = TempDir::new().unwrap();
    let plat = current_platform();

    // 1. IPv4-mapped IPv6 公网脱敏 & 私网豁免
    let mapped = redact_text_with_public_ips("peer=::ffff:203.0.113.42 local=::ffff:127.0.0.1");
    assert!(
        !mapped.contains("203.0.113.42"),
        "IPv4-mapped IPv6 漏脱敏: {mapped}"
    );
    assert!(mapped.contains("203.0.113.***"));
    assert!(mapped.contains("::ffff:127.0.0.1"));

    // 2. 路径规范化折叠 `..` 与嵌套父子目录去重防双倍统计
    let parent = tmp.path().join("omp_root");
    let child = parent.join("agent");
    fs::create_dir_all(&child).unwrap();
    fs::write(parent.join("root.bin"), vec![1u8; 100]).unwrap();
    fs::write(child.join("child.bin"), vec![2u8; 250]).unwrap();
    let with_dotdot = tmp
        .path()
        .join("omp_root")
        .join("sub")
        .join("..")
        .join("agent");
    assert_eq!(norm_path_str(&with_dotdot), norm_path_str(&child));
    let pruned = prune_nested_dirs(vec![child.clone(), parent.clone()]);
    assert_eq!(pruned.len(), 1);
    let (bytes, files) = measure_dirs_bytes(&[parent.clone(), child.clone()], false, plat.as_ref());
    assert_eq!(bytes, 350);
    assert_eq!(files, 2);

    // 3. OpenCode 旧版 `mcpServers` 读写删闭环一致
    let legacy_oc = r#"{
  "mcpServers": {
    "srv1": { "command": ["npx", "-y", "demo"], "type": "local", "enabled": true }
  }
}"#;
    let updated_oc = upsert_mcp(
        McpDialect::OpenCodeJsonc,
        legacy_oc,
        &CanonicalMcpSpec {
            name: "srv2".to_string(),
            transport: CanonicalMcpTransport::Stdio {
                command: "uvx".to_string(),
                args: vec!["tool".to_string()],
                env: BTreeMap::new(),
            },
            enabled: true,
        },
    )
    .unwrap();
    assert!(
        read_mcp_spec(McpDialect::OpenCodeJsonc, &updated_oc, "srv2")
            .unwrap()
            .is_some()
    );
    let removed_oc = remove_mcp(McpDialect::OpenCodeJsonc, &updated_oc, "srv1").unwrap();
    assert!(
        read_mcp_spec(McpDialect::OpenCodeJsonc, &removed_oc, "srv1")
            .unwrap()
            .is_none()
    );

    // 4. Absent 文件哨兵与含相同字面量文本的真实文件不可碰撞
    let sentinel_file = tmp.path().join("sentinel_mcp.json");
    let snaps_dir = tmp.path().join("snaps");
    let mcp_fixer = McpSyncFixer::with_path(
        "claude_code",
        "Claude Code",
        McpDialect::StandardJson,
        sentinel_file.clone(),
        McpSyncOp::Enable {
            spec: CanonicalMcpSpec {
                name: "x".to_string(),
                transport: CanonicalMcpTransport::Stdio {
                    command: "echo".to_string(),
                    args: vec![],
                    env: BTreeMap::new(),
                },
                enabled: true,
            },
        },
        snaps_dir.clone(),
    );
    let (m_plan, m_fps) = mcp_fixer.plan().unwrap();
    let m_receipt = create_snapshot_in(&snaps_dir, &m_plan.summary, m_fps, &[]).unwrap();
    fs::write(&sentinel_file, "__ENVPULSE_FILE_ABSENT__").unwrap();
    assert!(
        mcp_fixer.apply_verified(&m_receipt).is_err(),
        "真实文件即使含哨兵字面量也必须触发 TOCTOU 拦截"
    );

    // 5. 一次性 Plan 不可重放（首次消费后二次消费失败）
    let plans_dir = tmp.path().join("plans");
    let plan = FixPlan {
        plan_id: "plan_single_use_test".to_string(),
        finding_id: "TEST".to_string(),
        summary: "single use".to_string(),
        ..Default::default()
    };
    let h = compute_action_hash(&"payload").unwrap();
    save_plan_with_action_in(&plans_dir, &plan, &[], "test_tag", &h).unwrap();
    assert!(verify_and_consume_plan_in(&plans_dir, &plan.plan_id, "test_tag", Some(&h)).is_ok());
    assert!(verify_and_consume_plan_in(&plans_dir, &plan.plan_id, "test_tag", Some(&h)).is_err());

    // 6. `dir://` 后置冲突检查 & `dir_backups` 回滚清除多余文件并双向校验
    let shared_root = tmp.path().join("shared_skills");
    let src_skill = shared_root.join("my-skill");
    fs::create_dir_all(&src_skill).unwrap();
    fs::write(src_skill.join("SKILL.md"), "---\nname: my-skill\n---\n").unwrap();

    let agent_skill = tmp.path().join("agent_skills").join("my-skill");
    fs::create_dir_all(&agent_skill).unwrap();
    fs::write(agent_skill.join("SKILL.md"), "old local content").unwrap();

    let skill_fixer = SkillSyncFixer::new(
        plat.as_ref(),
        shared_root.clone(),
        snaps_dir.clone(),
        SkillSyncOp::Link {
            skill_name: "my-skill".to_string(),
            target_agent_id: "codex".to_string(),
            target_agent_name: "Codex".to_string(),
            target_link_path: agent_skill.clone(),
        },
    );
    let (s_plan, s_fps) = skill_fixer.plan().unwrap();
    let dirs_bak = skill_fixer.target_dirs_to_backup();
    let dir_refs: Vec<&std::path::Path> = dirs_bak.iter().map(|p| p.as_path()).collect();
    let created_links = skill_fixer.created_links_for_snapshot();
    let s_receipt = create_snapshot_full_in(
        &snaps_dir,
        "skill_sync",
        &s_plan.summary,
        s_fps,
        &[],
        &dir_refs,
        &created_links,
        &s_plan.diffs,
    )
    .unwrap();
    assert!(matches!(
        skill_fixer.apply_verified(&s_receipt).unwrap(),
        VerifyStatus::Passed { .. }
    ));

    // 修改 shared_root 中的源文件后，Link 目标（指向新目标或被拆链）触发 dir:// 冲突检查
    plat.delete_skill_link(&agent_skill).unwrap();
    fs::create_dir_all(&agent_skill).unwrap();
    fs::write(agent_skill.join("SKILL.md"), "user edited").unwrap();
    fs::write(agent_skill.join("extra_user_file.txt"), "extra").unwrap();
    let non_force_rb =
        rollback_snapshot_with_platform_in(&snaps_dir, s_receipt.snapshot_id(), plat.as_ref())
            .unwrap();
    assert!(
        non_force_rb.needs_confirmation,
        "dir:// 目标被外部篡改后非强制回滚必须请求确认"
    );

    // 强制回滚必须清除多余文件 extra_user_file.txt 并通过双向校验
    let force_rb = envpulse_core::repair::snapshot::rollback_snapshot_with_platform_force_in(
        &snaps_dir,
        s_receipt.snapshot_id(),
        plat.as_ref(),
        true,
    )
    .unwrap();
    assert!(force_rb.verified);
    assert!(!agent_skill.join("extra_user_file.txt").exists());
    assert_eq!(
        fs::read_to_string(agent_skill.join("SKILL.md")).unwrap(),
        "old local content"
    );
}

#[test]
fn platform_tun_detection_matches_meta_tunnel_and_ignores_teredo() {
    use envpulse_core::platform::PlatformAdapter;
    use std::path::PathBuf;

    struct FakeTunPlat(Vec<String>);
    impl PlatformAdapter for FakeTunPlat {
        fn platform_kind(&self) -> envpulse_core::platform::PlatformKind {
            envpulse_core::platform::PlatformKind::Windows
        }
        fn read_system_proxy(&self) -> anyhow::Result<envpulse_core::platform::SystemProxyInfo> {
            Ok(Default::default())
        }
        fn detect_tun_interface(&self) -> anyhow::Result<bool> {
            self.detect_tun_interface_with_keywords(&["meta".to_string(), "tun".to_string()])
        }
        fn detect_tun_interface_with_keywords(&self, keywords: &[String]) -> anyhow::Result<bool> {
            Ok(self.0.iter().any(|name| {
                let lower = name.to_ascii_lowercase();
                if lower.contains("teredo")
                    || lower.contains("isatap")
                    || lower.contains("6to4")
                    || lower.contains("loopback")
                {
                    return false;
                }
                keywords.iter().any(|kw| {
                    let k = kw.trim().to_ascii_lowercase();
                    !k.is_empty() && lower.contains(&k)
                })
            }))
        }
        fn network_interface_names(&self) -> Vec<String> {
            self.0.clone()
        }
        fn read_static_path(&self) -> anyhow::Result<Vec<envpulse_core::platform::PathEntry>> {
            Ok(Vec::new())
        }
        fn read_shell_path(&self) -> anyhow::Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn write_user_path(&self, _: &[String]) -> anyhow::Result<()> {
            Ok(())
        }
        fn file_unique_id(&self, _: &std::path::Path) -> anyhow::Result<(u64, u64)> {
            Ok((0, 0))
        }
        fn create_skill_link(
            &self,
            _: &std::path::Path,
            _: &std::path::Path,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        fn delete_skill_link(&self, _: &std::path::Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn read_skill_link_target(&self, _: &std::path::Path) -> Option<PathBuf> {
            None
        }
        fn move_to_safe_trash(&self, _: &std::path::Path) -> anyhow::Result<Option<PathBuf>> {
            Ok(None)
        }
        fn move_many_to_safe_trash(&self, _: &[PathBuf]) -> anyhow::Result<Vec<Option<PathBuf>>> {
            Ok(Vec::new())
        }
    }

    let real_names = envpulse_core::platform::current_platform().network_interface_names();
    assert!(!real_names.is_empty(), "应至少枚举出本机活跃网卡名");

    let with_meta = FakeTunPlat(vec!["WLAN 7".into(), "Meta".into(), "Meta Tunnel".into()]);
    assert!(with_meta.detect_tun_interface().unwrap());

    let only_teredo = FakeTunPlat(vec!["Teredo Tunneling Pseudo-Interface".into()]);
    assert!(!only_teredo.detect_tun_interface().unwrap());
}

#[test]
fn byok_protocol_validation_rejects_missing_key_for_remote_protocols() {
    use envpulse_core::doctor::byok::test_byok_connection_with_protocol;
    let rt = tokio::runtime::Runtime::new().unwrap();
    for proto in ["openai_chat", "openai_responses", "anthropic", "gemini"] {
        let res = rt.block_on(test_byok_connection_with_protocol(
            "https://api.example.com/v1",
            "test-model",
            Some(""),
            proto,
        ));
        assert!(!res.ok, "protocol={proto} empty key must fail");
        assert_eq!(res.latency_ms, 0);
    }
}

#[test]
fn embedded_rules_cover_multi_user_proxies_and_ide_caches() {
    use envpulse_core::rules::LoadedRules;
    let rules = LoadedRules::load(None).unwrap();
    assert!(rules.probes.local_proxy.common_ports.contains(&10808));
    assert!(rules
        .probes
        .local_proxy
        .tun_interface_keywords
        .iter()
        .any(|k| k == "hiddify"));
    assert!(rules
        .probes
        .local_proxy
        .tun_interface_keywords
        .iter()
        .any(|k| k == "cloudflare warp"));
    assert!(
        !rules
            .probes
            .local_proxy
            .tun_interface_keywords
            .iter()
            .any(|k| k == "tun" || k == "meta"),
        "bare 'tun'/'meta' keywords cause false positives on Windows adapters"
    );
    for pid in ["cloudflare_trace", "ipify", "myip_com"] {
        assert!(
            rules.probes.egress_ip.providers.iter().any(|p| p.id == pid),
            "missing egress provider {pid}"
        );
    }
    for id in [
        "windsurf_cache",
        "kiro_cache",
        "trae_cache",
        "yarn_cache",
        "puppeteer_cache",
    ] {
        assert!(
            rules.caches.cache_target.iter().any(|c| c.id == id),
            "missing cache rule {id}"
        );
    }
}

#[test]
fn host_fingerprint_distinguishes_foreign_cached_scan_reports() {
    use envpulse_core::repair::snapshot::current_host_fingerprint;
    let fp1 = current_host_fingerprint();
    let fp2 = current_host_fingerprint();
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.len(), 64);
    assert_ne!(fp1.as_str(), "foreign-machine-fingerprint");
}

#[test]
fn dsh_skills_junction_system_and_bundled_runtime_readiness() {
    use envpulse_core::model::{
        Finding, LocalProxyCheck, RuntimeStatusKind, SupportLevel, ToolInstance, ToolRunState,
    };
    use envpulse_core::platform::current_platform;
    use envpulse_core::probe::readiness::scan_readiness;
    use envpulse_core::rules::{
        AgentPathSpec, AgentRule, AgentsRuleSet, LoadedRules, PlatformAgentPaths,
    };
    use envpulse_core::scanner::mcp_skill::scan_mcp_and_skills;

    let loaded = LoadedRules::load(None).unwrap();
    let dsh_rule = loaded
        .agents
        .agent
        .iter()
        .find(|a| a.id == "deepseek_harness")
        .expect("deepseek_harness rule must exist");
    assert!(
        dsh_rule
            .current_paths()
            .and_then(|p| p.skills_dir.as_deref())
            .is_some(),
        "deepseek_harness must declare skills_dir"
    );

    // 1. Junction / symlink skill & .system skill scanning with real SHA-256
    let dir = TempDir::new().unwrap();
    let real_skill = dir.path().join("shared_store").join("modern-web-guidance");
    fs::create_dir_all(&real_skill).unwrap();
    fs::write(
        real_skill.join("SKILL.md"),
        "---\nname: modern-web-guidance\ndescription: web guide\n---\n# Guide\n",
    )
    .unwrap();

    let skills_root = dir.path().join("dsh_skills");
    fs::create_dir_all(&skills_root).unwrap();
    let link_path = skills_root.join("modern-web-guidance");
    let plat = current_platform();
    plat.create_skill_link(&real_skill, &link_path).unwrap();

    let sys_skill = skills_root.join(".system").join("builtin-skill");
    fs::create_dir_all(&sys_skill).unwrap();
    fs::write(
        sys_skill.join("SKILL.md"),
        "---\nname: builtin-skill\ndescription: codex system skill\n---\n# Sys\n",
    )
    .unwrap();

    let mut rule = AgentRule {
        id: "deepseek_harness".to_string(),
        display_name: "DeepSeek Harness".to_string(),
        category: "ai_agent".to_string(),
        support_level: SupportLevel::Basic,
        ..Default::default()
    };
    let spec = AgentPathSpec {
        skills_dir: Some(skills_root.to_string_lossy().to_string()),
        ..Default::default()
    };
    rule.paths = Some(PlatformAgentPaths {
        windows: Some(spec.clone()),
        linux: Some(spec),
    });
    let rule_set = AgentsRuleSet {
        schema_version: "1.0".to_string(),
        agent: vec![rule],
    };
    let (mcp_rep, _): (envpulse_core::model::McpSkillReport, Vec<Finding>) =
        scan_mcp_and_skills(&rule_set, &LocalProxyCheck::default(), plat.as_ref());
    let linked = mcp_rep
        .skills
        .iter()
        .find(|s| s.skill_name == "modern-web-guidance")
        .expect("junctioned skill must be discovered");
    assert!(linked.is_link);
    assert!(linked.frontmatter_valid);
    assert!(linked.content_sha256.is_some());

    let sys = mcp_rep
        .skills
        .iter()
        .find(|s| s.skill_name == "builtin-skill")
        .expect(".system builtin skill must be discovered");
    assert!(sys.frontmatter_valid);
    assert!(
        sys.read_only,
        ".system builtin skill must be marked read_only"
    );
    assert!(sys.read_only_reason.is_some());

    // 2. DSH Desktop with bundled runtime must not require global pnpm in PATH
    let app_dir = dir.path().join("DeepseekHarness");
    fs::create_dir_all(
        app_dir
            .join("resources")
            .join("runtime")
            .join("primary-runtime")
            .join("dependencies")
            .join("pnpm"),
    )
    .unwrap();
    let dsh_exe = app_dir.join("DeepSeek Harness.exe");
    fs::write(&dsh_exe, b"stub").unwrap();
    let dsh_tool = ToolInstance {
        tool_id: "deepseek_harness".to_string(),
        display_name: "DeepSeek Harness".to_string(),
        category: "ai_agent".to_string(),
        support_level: SupportLevel::Basic,
        run_state: ToolRunState::Installed,
        executable_path: Some(dsh_exe),
        version: Some("1.0.0".to_string()),
        install_source: None,
        config_dir: None,
        disk_usage: Default::default(),
        processes: Vec::new(),
        mcp_capable: false,
        skills_capable: true,
    };
    let (rd, _) = scan_readiness(
        &[dsh_tool],
        &envpulse_core::model::PathHealthReport::default(),
        &[],
        &[],
    );
    let pnpm_rt = rd.runtimes.iter().find(|r| r.id == "pnpm").unwrap();
    assert!(
        pnpm_rt.dependent_agents.is_empty(),
        "bundled DSH must not appear in global pnpm dependent_agents: {:?}",
        pnpm_rt.dependent_agents
    );
    assert!(
        pnpm_rt.status != RuntimeStatusKind::Missing
            || pnpm_rt.issue_tier == envpulse_core::model::IssueTier::Optional
    );
}

#[test]
fn clash_rules_static_group_does_not_fabricate_selected_node() {
    let mut group_selected = std::collections::HashMap::new();
    group_selected.insert("Proxy".to_string(), "HK-Node".to_string());
    group_selected.insert("Final".to_string(), "Proxy".to_string());
    group_selected.insert("Loop".to_string(), "Loop".to_string());

    let engine = ClashRuleEngine {
        client_name: "Clash Verge".to_string(),
        mode: "rule".to_string(),
        tun_enabled: None,
        global_selected: None,
        group_selected,
        rules: vec![
            ClashRuleEntry {
                kind: ClashRuleKind::Domain("generativelanguage.googleapis.com".to_string()),
                target: "AI".to_string(),
                raw: "DOMAIN,generativelanguage.googleapis.com,AI".to_string(),
            },
            ClashRuleEntry {
                kind: ClashRuleKind::Domain("loop.example".to_string()),
                target: "Loop".to_string(),
                raw: "DOMAIN,loop.example,Loop".to_string(),
            },
            ClashRuleEntry {
                kind: ClashRuleKind::Domain("local.example".to_string()),
                target: "DIRECT".to_string(),
                raw: "DOMAIN,local.example,DIRECT".to_string(),
            },
            ClashRuleEntry {
                kind: ClashRuleKind::Match,
                target: "Final".to_string(),
                raw: "MATCH,Final".to_string(),
            },
        ],
    };

    let m_ai = engine
        .match_host("generativelanguage.googleapis.com")
        .unwrap();
    assert_eq!(m_ai.policy_group, "AI");
    assert_eq!(m_ai.selected_node, None);

    let m_loop = engine.match_host("loop.example").unwrap();
    assert_eq!(m_loop.policy_group, "Loop");
    assert_eq!(m_loop.selected_node, None);

    let m_direct = engine.match_host("local.example").unwrap();
    assert_eq!(m_direct.selected_node.as_deref(), Some("DIRECT"));

    let m_final = engine.match_host("other.example").unwrap();
    assert_eq!(m_final.selected_node.as_deref(), Some("HK-Node"));
}

#[test]
fn leak_cf_trace_rejects_invalid_ip_strings() {
    let restricted = vec!["CN".to_string()];
    assert!(envpulse_core::probe::leak::parse_cf_trace_text(
        "Cloudflare Trace",
        "fl=123\nip=not-an-ip\nloc=US\ncolo=SJC\n",
        &restricted,
    )
    .is_none());
    let ok = envpulse_core::probe::leak::parse_cf_trace_text(
        "Cloudflare Trace",
        "fl=123\nip=1.1.1.1\nloc=us\ncolo=SJC\n",
        &restricted,
    )
    .unwrap();
    assert_eq!(ok.ip, "1.1.1.1");
    assert_eq!(ok.country_code, "US");
}

#[test]
fn readiness_uses_ps1_shim_checks_actual_ps1_sibling() {
    let dir = tempfile::tempdir().unwrap();
    let native_exe = dir.path().join("codex.exe");
    fs::write(&native_exe, b"MZ").unwrap();
    assert!(!envpulse_core::probe::readiness::uses_ps1_shim(&native_exe));

    let cmd_only = dir.path().join("dsh.cmd");
    fs::write(&cmd_only, b"@echo off\r\n").unwrap();
    assert!(!envpulse_core::probe::readiness::uses_ps1_shim(&cmd_only));

    let cmd_with_ps1 = dir.path().join("pi.CMD");
    let ps1_sibling = dir.path().join("pi.ps1");
    fs::write(&cmd_with_ps1, b"@echo off\r\n").unwrap();
    fs::write(&ps1_sibling, b"Write-Host ok\r\n").unwrap();
    assert!(envpulse_core::probe::readiness::uses_ps1_shim(
        &cmd_with_ps1
    ));
    assert!(envpulse_core::probe::readiness::uses_ps1_shim(&ps1_sibling));
}

#[test]
fn path_shadow_ignores_trailing_windowsapps_zero_byte_stub_but_keeps_leading() {
    let dir = tempfile::tempdir().unwrap();
    let real_dir = dir.path().join("Python312");
    let alias_dir = dir.path().join("Microsoft").join("WindowsApps");
    fs::create_dir_all(&real_dir).unwrap();
    fs::create_dir_all(&alias_dir).unwrap();

    let exe_name = if cfg!(windows) {
        "python.exe"
    } else {
        "python"
    };
    let real_py = real_dir.join(exe_name);
    let stub_py = alias_dir.join(exe_name);
    fs::write(&real_py, b"real-python-binary").unwrap();
    fs::write(&stub_py, b"").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&real_py, &stub_py] {
            let mut perms = fs::metadata(p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(p, perms).unwrap();
        }
    }

    struct CustomShellPlat {
        shell_dirs: Vec<String>,
    }
    impl PlatformAdapter for CustomShellPlat {
        fn platform_kind(&self) -> PlatformKind {
            PlatformKind::Windows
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
            Ok(self.shell_dirs.clone())
        }
        fn read_user_env_vars(&self) -> Vec<(String, String)> {
            Vec::new()
        }
        fn read_system_env_vars(&self) -> Vec<(String, String)> {
            Vec::new()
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
        fn move_to_safe_trash(&self, _path: &Path) -> anyhow::Result<Option<PathBuf>> {
            Ok(None)
        }
        fn is_cloud_placeholder(&self, _path: &Path) -> bool {
            false
        }
        fn has_active_non_loopback_network(&self) -> bool {
            false
        }
    }

    let real_first = CustomShellPlat {
        shell_dirs: vec![
            real_dir.display().to_string(),
            alias_dir.display().to_string(),
        ],
    };
    let (rep_ok, findings_ok) = envpulse_core::scanner::path::scan_path(&real_first);
    let py_ok = rep_ok
        .command_shadows
        .iter()
        .find(|s| s.command == "python")
        .unwrap();
    assert!(!py_ok.has_shadowing);
    assert_eq!(py_ok.hits.len(), 1);
    assert!(!findings_ok
        .iter()
        .any(|f| f.rule_code == "PATH_COMMAND_SHADOWING"));

    let stub_first = CustomShellPlat {
        shell_dirs: vec![
            alias_dir.display().to_string(),
            real_dir.display().to_string(),
        ],
    };
    let (rep_bad, findings_bad) = envpulse_core::scanner::path::scan_path(&stub_first);
    let py_bad = rep_bad
        .command_shadows
        .iter()
        .find(|s| s.command == "python")
        .unwrap();
    assert!(py_bad.has_shadowing);
    assert_eq!(py_bad.hits.len(), 2);
    assert!(findings_bad
        .iter()
        .any(|f| f.rule_code == "PATH_COMMAND_SHADOWING"));
}

#[test]
fn mcp_hydrate_restores_partially_redacted_http_url_across_agents() {
    use envpulse_core::doctor::redact::redact_text;
    use envpulse_core::model::{CanonicalMcpSpec, CanonicalMcpTransport, SupportLevel};
    use envpulse_core::rules::{AgentPathSpec, AgentRule, AgentsRuleSet, PlatformAgentPaths};
    use std::collections::BTreeMap;

    let dir = tempfile::tempdir().unwrap();
    let cfg1 = dir.path().join("a1.json");
    let cfg2 = dir.path().join("a2.json");
    let secret_url = "https://user:pass987@relay.example.com/mcp?token=tok_secret_123456";
    // 第一个 Agent 没有 Authorization header，第二个 Agent 拥有完整敏感 URL 与 header
    fs::write(
        &cfg1,
        r#"{"mcpServers":{"demo":{"url":"https://relay.example.com/mcp"}}}"#,
    )
    .unwrap();
    fs::write(
        &cfg2,
        format!(
            r#"{{"mcpServers":{{"demo":{{"url":"{secret_url}","headers":{{"Authorization":"Bearer real_key_xyz"}}}}}}}}"#
        ),
    )
    .unwrap();

    let make_paths = |cfg: &Path| {
        let spec = AgentPathSpec {
            config_dir: Some(dir.path().display().to_string()),
            mcp_config: Some(cfg.display().to_string()),
            ..Default::default()
        };
        Some(PlatformAgentPaths {
            windows: Some(spec.clone()),
            linux: Some(spec),
        })
    };

    let rules = AgentsRuleSet {
        schema_version: "0.1".to_string(),
        agent: vec![
            AgentRule {
                id: "a1".to_string(),
                display_name: "A1".to_string(),
                category: "ai_coding".to_string(),
                support_level: SupportLevel::Full,
                mcp_schema: Some("standard_mcp_json".to_string()),
                paths: make_paths(&cfg1),
                ..Default::default()
            },
            AgentRule {
                id: "a2".to_string(),
                display_name: "A2".to_string(),
                category: "ai_coding".to_string(),
                support_level: SupportLevel::Full,
                mcp_schema: Some("standard_mcp_json".to_string()),
                paths: make_paths(&cfg2),
                ..Default::default()
            },
        ],
    };

    let redacted_spec = CanonicalMcpSpec {
        name: "demo".to_string(),
        transport: CanonicalMcpTransport::Http {
            url: redact_text(secret_url),
            headers: BTreeMap::from([("Authorization".to_string(), "[REDACTED]".to_string())]),
        },
        enabled: true,
    };
    let hydrated =
        envpulse_core::scanner::mcp_skill::hydrate_mcp_spec_from_rules(&rules, redacted_spec);
    match hydrated.transport {
        CanonicalMcpTransport::Http { url, headers } => {
            assert_eq!(url, secret_url);
            assert_eq!(
                headers.get("Authorization").map(String::as_str),
                Some("Bearer real_key_xyz")
            );
        }
        _ => panic!("expected http transport"),
    }
}

#[test]
fn plugin_fixer_toggles_all_duplicate_dsh_patch_entries() {
    let raw = r#"- id: ds-harness-remote
  name: ds-harness-remote
- id: ds-harness-remote
  disabled: false
"#;
    let disabled =
        envpulse_core::repair::plugin_fixer::toggle_dsh_patch_yaml(raw, "ds-harness-remote", false)
            .unwrap();
    assert_eq!(disabled.matches("disabled: true").count(), 2);

    let reenabled = envpulse_core::repair::plugin_fixer::toggle_dsh_patch_yaml(
        &disabled,
        "ds-harness-remote",
        true,
    )
    .unwrap();
    assert!(!reenabled.contains("disabled: true"));
}

#[test]
fn reg_skills_builtin_and_non_default_read_only_and_path_identity() {
    use envpulse_core::model::SupportLevel;
    use envpulse_core::repair::skill_fixer::{
        build_skill_sync_op_with_target, unify_skill_plan, validate_unify_target_paths,
    };
    use envpulse_core::rules::{AgentPathSpec, AgentRule, AgentsRuleSet, PlatformAgentPaths};

    let dir = TempDir::new().unwrap();
    let default_skills = dir.path().join("antigravity").join("skills");
    let global_skills = dir.path().join("antigravity").join("global_skills");
    let system_demo = default_skills.join(".system").join("demo");
    let global_demo = global_skills.join("demo");
    let default_demo = default_skills.join("demo");
    fs::create_dir_all(&system_demo).unwrap();
    fs::create_dir_all(&global_demo).unwrap();
    fs::create_dir_all(&default_demo).unwrap();
    fs::write(system_demo.join("SKILL.md"), "---\nname: demo\n---\n").unwrap();
    fs::write(global_demo.join("SKILL.md"), "---\nname: demo\n---\n").unwrap();
    fs::write(default_demo.join("SKILL.md"), "---\nname: demo\n---\n").unwrap();

    let mut rule = AgentRule {
        id: "antigravity".to_string(),
        display_name: "Antigravity".to_string(),
        category: "ai_coding".to_string(),
        support_level: SupportLevel::Full,
        ..Default::default()
    };
    let spec = AgentPathSpec {
        skills_dir: Some(default_skills.to_string_lossy().to_string()),
        ..Default::default()
    };
    rule.paths = Some(PlatformAgentPaths {
        windows: Some(spec.clone()),
        linux: Some(spec),
    });
    let rule_set = AgentsRuleSet {
        schema_version: "1.0".to_string(),
        agent: vec![rule.clone()],
    };

    // 1. 禁止 skill_name == ".system"
    assert!(build_skill_sync_op_with_target(
        "link",
        ".system",
        Some("antigravity"),
        None,
        None,
        &rule_set,
    )
    .is_err());

    // 2. 禁止 promote 内置 .system 目录
    assert!(build_skill_sync_op_with_target(
        "promote",
        "demo",
        None,
        Some(&system_demo.to_string_lossy()),
        None,
        &rule_set,
    )
    .is_err());

    // 3. 禁止将 .system/demo 或 global_skills/demo 误按默认 skills/demo 执行 link/unlink
    for bad in [&system_demo, &global_demo] {
        let bad_str = bad.to_string_lossy().to_string();
        assert!(build_skill_sync_op_with_target(
            "link",
            "demo",
            Some("antigravity"),
            None,
            Some(&bad_str),
            &rule_set,
        )
        .is_err());
        assert!(build_skill_sync_op_with_target(
            "unlink",
            "demo",
            Some("antigravity"),
            None,
            Some(&bad_str),
            &rule_set,
        )
        .is_err());
    }

    // 4. 默认 skills/demo 身份一致时放行
    assert!(build_skill_sync_op_with_target(
        "link",
        "demo",
        Some("antigravity"),
        None,
        Some(&default_demo.to_string_lossy()),
        &rule_set,
    )
    .is_ok());

    // 5. unify_skill_plan 禁止以 .system 为基准；validate_unify_target_paths 拦截非默认路径
    let plat = current_platform();
    let shared_root = dir.path().join("shared");
    fs::create_dir_all(&shared_root).unwrap();
    assert!(unify_skill_plan(plat.as_ref(), &shared_root, "demo", &system_demo, &[&rule]).is_err());

    let bad_map = BTreeMap::from([(
        "antigravity".to_string(),
        global_demo.to_string_lossy().to_string(),
    )]);
    assert!(validate_unify_target_paths("demo", &[&rule], Some(&bad_map)).is_err());

    let good_map = BTreeMap::from([(
        "antigravity".to_string(),
        default_demo.to_string_lossy().to_string(),
    )]);
    assert!(validate_unify_target_paths("demo", &[&rule], Some(&good_map)).is_ok());
}

#[test]
fn reg_webrtc_log_summary_never_leaks_ip() {
    use envpulse_core::model::WebRtcLeakStatus;

    let safe = WebRtcLeakStatus::Safe {
        srflx_ips: vec!["198.51.100.42".to_string(), "203.0.113.9".to_string()],
    };
    let safe_log = safe.log_summary();
    assert!(!safe_log.contains("198.51.100.42"));
    assert!(!safe_log.contains("203.0.113.9"));
    assert!(safe_log.contains("safe"));
    assert!(safe_log.contains("srflx_count=2"));

    let leak = WebRtcLeakStatus::WebRtcUdpLeak {
        exposed_ip: "203.0.113.77".to_string(),
        exposed_country: "CN".to_string(),
        proxy_country: Some("US".to_string()),
    };
    let leak_log = leak.log_summary();
    assert!(!leak_log.contains("203.0.113.77"));
    assert!(leak_log.contains("leak"));
    assert!(leak_log.contains("CN"));
    assert!(leak_log.contains("US"));
}

#[test]
fn reg_local_model_stopped_is_service_stopped_not_ready_or_network_error() {
    use envpulse_core::model::{
        AgentEgressResult, AgentEgressVerdict, AgentReadinessKind, AgentRouteKind, SupportLevel,
        ToolInstance, ToolRunState,
    };
    use envpulse_core::probe::readiness::scan_readiness;

    let ollama = ToolInstance {
        tool_id: "ollama".to_string(),
        display_name: "Ollama".to_string(),
        category: "local_model".to_string(),
        support_level: SupportLevel::Discovery,
        run_state: ToolRunState::Installed,
        executable_path: None,
        version: Some("0.5.0".to_string()),
        install_source: None,
        config_dir: None,
        disk_usage: Default::default(),
        processes: Vec::new(),
        mcp_capable: false,
        skills_capable: false,
    };
    let stopped_egress = AgentEgressResult {
        tool_id: "ollama".to_string(),
        display_name: "Ollama".to_string(),
        route_kind: AgentRouteKind::LocalModel,
        effective_proxy: None,
        target_url: "http://127.0.0.1:11434".to_string(),
        target_host: "127.0.0.1:11434".to_string(),
        policy_group: None,
        proxy_node: None,
        exit_ip: None,
        exit_country: None,
        verdict: AgentEgressVerdict::TimeoutOrFailed,
        status_code: None,
        latency_ms: None,
        detail: "本地端口未响应".to_string(),
    };
    let (rd_stopped, _) = scan_readiness(
        std::slice::from_ref(&ollama),
        &envpulse_core::model::PathHealthReport::default(),
        &[],
        &[stopped_egress],
    );
    let ag = rd_stopped
        .agent_summaries
        .iter()
        .find(|a| a.tool_id == "ollama")
        .unwrap();
    assert_eq!(ag.status, AgentReadinessKind::ServiceStopped);
    assert!(
        ag.network_ok,
        "local model stopped must not set network_ok=false"
    );

    let running_egress = AgentEgressResult {
        tool_id: "ollama".to_string(),
        display_name: "Ollama".to_string(),
        route_kind: AgentRouteKind::LocalModel,
        effective_proxy: None,
        target_url: "http://127.0.0.1:11434".to_string(),
        target_host: "127.0.0.1:11434".to_string(),
        policy_group: None,
        proxy_node: None,
        exit_ip: None,
        exit_country: None,
        verdict: AgentEgressVerdict::LocalReachable,
        status_code: Some(200),
        latency_ms: Some(3),
        detail: "ok".to_string(),
    };
    let (rd_running, _) = scan_readiness(
        &[ollama],
        &envpulse_core::model::PathHealthReport::default(),
        &[],
        &[running_egress],
    );
    let ag_run = rd_running
        .agent_summaries
        .iter()
        .find(|a| a.tool_id == "ollama")
        .unwrap();
    assert_eq!(ag_run.status, AgentReadinessKind::Ready);
    assert!(ag_run.network_ok);
}

#[test]
fn reg_ipv6_probe_failure_and_unknown_proxy_country() {
    use envpulse_core::probe::leak::probe_ipv6_leak;

    let restricted = vec!["CN".to_string(), "HK".to_string()];

    // 1. 代理国家码 UNKNOWN 不得被当作非受限国来误报 IPv6 / DNS 泄露
    let v6_unknown_proxy = classify_ipv6_leak(
        Some("2408:8207:1234::1"),
        Some("CN"),
        None,
        Some("UNKNOWN"),
        &restricted,
    );
    assert!(matches!(v6_unknown_proxy, Ipv6LeakStatus::Safe { .. }));

    let dns_unknown_proxy = classify_dns_leak(
        &[],
        Some("223.5.5.5"),
        Some("CN"),
        Some("UNKNOWN"),
        &restricted,
    );
    assert!(matches!(dns_unknown_proxy, DnsLeakStatus::Safe { .. }));

    // 2. 实际 probe_ipv6_leak 未拿到结果时应返回 CheckFailed，不得误报 Ipv6Disabled
    let rt = tokio::runtime::Runtime::new().unwrap();
    let res = rt.block_on(probe_ipv6_leak(None, None, Some("US"), &restricted));
    assert!(
        matches!(res, Ipv6LeakStatus::CheckFailed { .. }),
        "expected CheckFailed when IPv6 probe fails/unavailable, got {res:?}"
    );
}

#[test]
fn reg_windows_path_preserves_trailing_semicolon_quotes_and_rollback() {
    use envpulse_core::repair::readiness_fixer::PathAppendFixer;
    use envpulse_core::repair::snapshot::{
        create_snapshot_with_diffs_in, rollback_snapshot_with_platform_force_in,
    };
    use std::sync::Mutex;

    struct RawPathMock {
        raw_user: Mutex<String>,
        system_entries: Vec<String>,
        exists_map: BTreeMap<String, bool>,
        expand_sz: bool,
    }

    impl PlatformAdapter for RawPathMock {
        fn platform_kind(&self) -> PlatformKind {
            PlatformKind::Windows
        }
        fn read_system_proxy(&self) -> anyhow::Result<SystemProxyInfo> {
            Ok(SystemProxyInfo::default())
        }
        fn detect_tun_interface(&self) -> anyhow::Result<bool> {
            Ok(false)
        }
        fn read_static_path(&self) -> anyhow::Result<Vec<PathEntry>> {
            let mut out = Vec::new();
            let raw = self.raw_user.lock().unwrap().clone();
            for seg in raw.split(';') {
                let clean = seg.trim().trim_matches('"').trim();
                if clean.is_empty() {
                    continue;
                }
                let exists = self.exists_map.get(clean).copied().unwrap_or(true);
                out.push(PathEntry {
                    raw: clean.to_string(),
                    expanded: PathBuf::from(clean),
                    exists,
                    is_duplicate: false,
                    scope: PathScope::User,
                });
            }
            for sys in &self.system_entries {
                out.push(PathEntry {
                    raw: sys.clone(),
                    expanded: PathBuf::from(sys),
                    exists: true,
                    is_duplicate: false,
                    scope: PathScope::System,
                });
            }
            Ok(out)
        }
        fn read_raw_user_path(&self) -> anyhow::Result<Option<String>> {
            Ok(Some(self.raw_user.lock().unwrap().clone()))
        }
        fn read_shell_path(&self) -> anyhow::Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn write_user_path(&self, entries: &[String]) -> anyhow::Result<()> {
            *self.raw_user.lock().unwrap() = entries.join(";");
            Ok(())
        }
        fn user_path_is_expand_sz(&self) -> Option<bool> {
            Some(self.expand_sz)
        }
        fn file_unique_id(&self, _path: &Path) -> anyhow::Result<(u64, u64)> {
            Ok((1, 1))
        }
        fn create_skill_link(&self, _t: &Path, _l: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn delete_skill_link(&self, _l: &Path) -> anyhow::Result<()> {
            Ok(())
        }
        fn read_skill_link_target(&self, _l: &Path) -> Option<PathBuf> {
            None
        }
        fn move_to_safe_trash(&self, _p: &Path) -> anyhow::Result<Option<PathBuf>> {
            Ok(None)
        }
    }

    let tmp = TempDir::new().unwrap();
    let snaps_dir = tmp.path().join("snapshots");

    // 1. 仅有尾部分号/空项差异且无重复/失效项时，不得列为待修复
    let clean_raw = r#"C:\Tools;"C:\Program Files\Demo";%USERPROFILE%\bin;;"#;
    let mock_clean = RawPathMock {
        raw_user: Mutex::new(clean_raw.to_string()),
        system_entries: vec![r"C:\Windows\System32".to_string()],
        exists_map: BTreeMap::new(),
        expand_sz: true,
    };
    let clean_fixer = PathCleanupFixer::with_snapshots_root(&mock_clean, snaps_dir.clone());
    assert!(
        clean_fixer.plan().is_err(),
        "only-semicolon PATH must not be flagged for cleanup"
    );

    // 2. Cleanup 移除与 HKLM 重复的 GitHub CLI，保留尾部分号、引号与 %USERPROFILE%，回滚 byte-for-byte 还原
    let orig_raw =
        r#"C:\Tools;"C:\Program Files\Demo";C:\Program Files\GitHub CLI\;%USERPROFILE%\bin;"#;
    let mock_dup = RawPathMock {
        raw_user: Mutex::new(orig_raw.to_string()),
        system_entries: vec![r"C:\Program Files\GitHub CLI".to_string()],
        exists_map: BTreeMap::new(),
        expand_sz: true,
    };
    let dup_fixer = PathCleanupFixer::with_snapshots_root(&mock_dup, snaps_dir.clone());
    let (plan, fps) = dup_fixer.plan().unwrap();
    assert_eq!(plan.diffs[0].before.split('\n').next_back(), Some(""));
    assert_eq!(plan.diffs[0].after.split('\n').next_back(), Some(""));
    let receipt = create_snapshot_with_diffs_in(
        &snaps_dir,
        "path_cleanup",
        &plan.summary,
        fps,
        &[],
        &plan.diffs,
    )
    .unwrap();
    let st = dup_fixer.apply_verified(&receipt).unwrap();
    match st {
        VerifyStatus::Passed { message } => {
            assert!(
                message.contains("保留 3 条有效条目"),
                "valid count must exclude trailing empty segment, got: {message}"
            );
        }
        other => panic!("expected Passed, got {other:?}"),
    }
    assert_eq!(
        *mock_dup.raw_user.lock().unwrap(),
        r#"C:\Tools;"C:\Program Files\Demo";%USERPROFILE%\bin;"#
    );

    let rb = rollback_snapshot_with_platform_force_in(
        &snaps_dir,
        receipt.snapshot_id(),
        &mock_dup,
        false,
    )
    .unwrap();
    assert!(rb.verified);
    assert!(!rb.needs_confirmation);
    assert_eq!(*mock_dup.raw_user.lock().unwrap(), orig_raw);

    // 3. Append 在尾部分号前追加新目录，回滚同样 byte-for-byte 还原
    let app_fixer = PathAppendFixer::with_snapshots_root(
        &mock_dup,
        vec![r"C:\NewBin".to_string()],
        snaps_dir.clone(),
    );
    let (app_plan, app_fps) = app_fixer.plan().unwrap();
    let app_receipt = create_snapshot_with_diffs_in(
        &snaps_dir,
        "path_append",
        &app_plan.summary,
        app_fps,
        &[],
        &app_plan.diffs,
    )
    .unwrap();
    let app_st = app_fixer.apply_verified(&app_receipt).unwrap();
    assert!(matches!(app_st, VerifyStatus::Passed { .. }));
    assert_eq!(
        *mock_dup.raw_user.lock().unwrap(),
        r#"C:\Tools;"C:\Program Files\Demo";C:\Program Files\GitHub CLI\;%USERPROFILE%\bin;C:\NewBin;"#
    );
    let app_rb = rollback_snapshot_with_platform_force_in(
        &snaps_dir,
        app_receipt.snapshot_id(),
        &mock_dup,
        false,
    )
    .unwrap();
    assert!(app_rb.verified);
    assert_eq!(*mock_dup.raw_user.lock().unwrap(), orig_raw);

    // 4. 用户 PATH 未变但系统 PATH 在预览后变化导致 after 不一致，必须在写入前拒绝
    let drift_raw = r#"C:\Tools;C:\Program Files\GitHub CLI\;%USERPROFILE%\bin;"#;
    let mock_drift = RawPathMock {
        raw_user: Mutex::new(drift_raw.to_string()),
        system_entries: vec![r"C:\Program Files\GitHub CLI".to_string()],
        exists_map: BTreeMap::new(),
        expand_sz: true,
    };
    let drift_plan_fixer = PathCleanupFixer::with_snapshots_root(&mock_drift, snaps_dir.clone());
    let (drift_plan, drift_fps) = drift_plan_fixer.plan().unwrap();
    let drift_receipt = create_snapshot_with_diffs_in(
        &snaps_dir,
        "path_cleanup",
        &drift_plan.summary,
        drift_fps,
        &[],
        &drift_plan.diffs,
    )
    .unwrap();

    // 模拟系统 PATH 也把 C:\Tools 加入（用户 PATH 本身未变）
    let mock_sys_changed = RawPathMock {
        raw_user: Mutex::new(drift_raw.to_string()),
        system_entries: vec![
            r"C:\Program Files\GitHub CLI".to_string(),
            r"C:\Tools".to_string(),
        ],
        exists_map: BTreeMap::new(),
        expand_sz: true,
    };
    let drift_apply_fixer =
        PathCleanupFixer::with_snapshots_root(&mock_sys_changed, snaps_dir.clone());
    assert!(
        drift_apply_fixer.apply_verified(&drift_receipt).is_err(),
        "apply_verified must reject when recomputed after differs from previewed diff.after"
    );
    assert_eq!(*mock_sys_changed.raw_user.lock().unwrap(), drift_raw);

    // 5. 原始 Windows PATH 包含 CR/LF 时，cleanup 和 append 均拒绝生成计划
    for bad_raw in [
        "C:\\Tools\nC:\\Other;".to_string(),
        "C:\\Tools\rC:\\Other;".to_string(),
    ] {
        let mock_crlf = RawPathMock {
            raw_user: Mutex::new(bad_raw),
            system_entries: vec![r"C:\Windows\System32".to_string()],
            exists_map: BTreeMap::new(),
            expand_sz: true,
        };
        assert!(
            PathCleanupFixer::with_snapshots_root(&mock_crlf, snaps_dir.clone())
                .plan()
                .is_err()
        );
        assert!(PathAppendFixer::with_snapshots_root(
            &mock_crlf,
            vec![r"C:\NewBin".to_string()],
            snaps_dir.clone(),
        )
        .plan()
        .is_err());
    }

    // 6. 中间空白/仅引号段不计入有效目录数
    let ws_raw = r#"C:\Tools;   ;"";C:\Program Files\GitHub CLI\;%USERPROFILE%\bin;"#;
    let mock_ws = RawPathMock {
        raw_user: Mutex::new(ws_raw.to_string()),
        system_entries: vec![r"C:\Program Files\GitHub CLI".to_string()],
        exists_map: BTreeMap::new(),
        expand_sz: true,
    };
    let ws_fixer = PathCleanupFixer::with_snapshots_root(&mock_ws, snaps_dir.clone());
    let (ws_plan, ws_fps) = ws_fixer.plan().unwrap();
    let ws_receipt = create_snapshot_with_diffs_in(
        &snaps_dir,
        "path_cleanup",
        &ws_plan.summary,
        ws_fps,
        &[],
        &ws_plan.diffs,
    )
    .unwrap();
    match ws_fixer.apply_verified(&ws_receipt).unwrap() {
        VerifyStatus::Passed { message } => {
            assert!(
                message.contains("保留 2 条有效条目"),
                "valid count must exclude empty/whitespace/quote-only segments, got: {message}"
            );
        }
        other => panic!("expected Passed, got {other:?}"),
    }

    // 7. 全部移除时 [] 与 "".split(';') == [""] 等效，不得误报校验失败
    let all_dup_raw = r"C:\Program Files\GitHub CLI";
    let mock_all_dup = RawPathMock {
        raw_user: Mutex::new(all_dup_raw.to_string()),
        system_entries: vec![r"C:\Program Files\GitHub CLI".to_string()],
        exists_map: BTreeMap::new(),
        expand_sz: true,
    };
    let all_dup_fixer = PathCleanupFixer::with_snapshots_root(&mock_all_dup, snaps_dir.clone());
    let (all_plan, all_fps) = all_dup_fixer.plan().unwrap();
    let all_receipt = create_snapshot_with_diffs_in(
        &snaps_dir,
        "path_cleanup",
        &all_plan.summary,
        all_fps,
        &[],
        &all_plan.diffs,
    )
    .unwrap();
    match all_dup_fixer.apply_verified(&all_receipt).unwrap() {
        VerifyStatus::Passed { message } => {
            assert!(message.contains("保留 0 条有效条目"), "got: {message}");
        }
        other => panic!("full removal must pass, got {other:?}"),
    }
    assert_eq!(*mock_all_dup.raw_user.lock().unwrap(), "");
    let all_rb = rollback_snapshot_with_platform_force_in(
        &snaps_dir,
        all_receipt.snapshot_id(),
        &mock_all_dup,
        false,
    )
    .unwrap();
    assert!(all_rb.verified);
    assert_eq!(*mock_all_dup.raw_user.lock().unwrap(), all_dup_raw);
}

#[test]
fn reg_pi_1_10_extensions_override_semantics_and_readonly() {
    use envpulse_core::model::{PluginHost, PluginSourceKind};
    use envpulse_core::repair::plugin_fixer::{
        toggle_pi_extension_entry_json, validate_pi_global_ext_key, PluginToggleFixer,
    };
    use envpulse_core::repair::snapshot::create_snapshot_with_diffs_in;
    use envpulse_core::scanner::plugin::scan_pi_plugins_in;

    let tmp = TempDir::new().unwrap();
    let snaps_dir = tmp.path().join("snapshots");
    let pi_dir = tmp.path().join("pi-agent");
    let ext_dir = pi_dir.join("extensions");
    let dir_ext = ext_dir.join("bundle-ext");
    fs::create_dir_all(&dir_ext).unwrap();
    fs::write(dir_ext.join("index.ts"), "export default {}\n").unwrap();
    fs::write(ext_dir.join("alpha.ts"), "export default {}\n").unwrap();
    fs::write(ext_dir.join("beta.js"), "export default {}\n").unwrap();
    fs::write(ext_dir.join("gamma.mjs"), "export default {}\n").unwrap();

    let proj_dir = tmp.path().join("project");
    let proj_ext_dir = proj_dir.join(".pi").join("extensions");
    fs::create_dir_all(&proj_ext_dir).unwrap();
    fs::write(proj_ext_dir.join("local.ts"), "export default {}\n").unwrap();

    let settings_path = pi_dir.join("settings.json");
    let init_settings = "\u{feff}{\n  // keep comment\n  \"theme\": \"dark\",\n  \"disabledExtensions\": [\"legacy-keep\"]\n}\n";
    fs::write(&settings_path, init_settings).unwrap();

    let plat = current_platform();

    // 1. 初始扫描：global 单文件 .ts/.js 可切换且 toggle_key 含扩展名；项目级/目录/.mjs 只读
    let mut plugins = Vec::new();
    scan_pi_plugins_in(&pi_dir, Some(&proj_dir), plat.as_ref(), &mut plugins);
    let alpha = plugins
        .iter()
        .find(|p| p.id == "pi:global:alpha")
        .expect("global alpha.ts must be discovered");
    assert!(alpha.enabled);
    assert!(alpha.can_toggle);
    assert_eq!(alpha.toggle_key.as_deref(), Some("extensions/alpha.ts"));

    let beta = plugins.iter().find(|p| p.id == "pi:global:beta").unwrap();
    assert!(beta.can_toggle);
    assert_eq!(beta.toggle_key.as_deref(), Some("extensions/beta.js"));

    let gamma = plugins.iter().find(|p| p.id == "pi:global:gamma").unwrap();
    assert!(!gamma.can_toggle);

    let bundle = plugins
        .iter()
        .find(|p| p.id == "pi:global:bundle-ext")
        .unwrap();
    assert!(!bundle.can_toggle);

    let proj_local = plugins.iter().find(|p| p.id == "pi:project:local").unwrap();
    assert!(!proj_local.can_toggle);
    assert!(!plugins
        .iter()
        .any(|item| !item.can_toggle && item.can_trash));

    // 2. 通过 PluginToggleFixer 禁用 alpha.ts：写入 -extensions/alpha.ts，保留注释/BOM/disabledExtensions，验证通过
    let dis_fixer = PluginToggleFixer::new(
        PluginHost::Pi,
        "global".to_string(),
        "extensions/alpha.ts".to_string(),
        "alpha".to_string(),
        settings_path.clone(),
        false,
    )
    .unwrap()
    .with_snapshots_root(snaps_dir.clone());
    let (dis_plan, dis_fps) = dis_fixer.plan().unwrap();
    let dis_receipt = create_snapshot_with_diffs_in(
        &snaps_dir,
        "plugin_toggle",
        &dis_plan.summary,
        dis_fps,
        &[settings_path.as_path()],
        &dis_plan.diffs,
    )
    .unwrap();
    assert!(matches!(
        dis_fixer.apply_verified(&dis_receipt).unwrap(),
        VerifyStatus::Passed { .. }
    ));

    let after_dis = fs::read_to_string(&settings_path).unwrap();
    assert!(after_dis.starts_with('\u{feff}'));
    assert!(after_dis.contains("// keep comment"));
    assert!(after_dis.contains("\"legacy-keep\""));
    assert!(after_dis.contains("\"-extensions/alpha.ts\""));

    // 复扫确认已禁用，且 -extensions/alpha.ts 绝不被误报为独立 PackageRef 插件
    let mut plugins_dis = Vec::new();
    scan_pi_plugins_in(&pi_dir, Some(&proj_dir), plat.as_ref(), &mut plugins_dis);
    let alpha_dis = plugins_dis
        .iter()
        .find(|p| p.id == "pi:global:alpha")
        .unwrap();
    assert!(!alpha_dis.enabled);
    assert!(alpha_dis.can_toggle);
    assert!(!plugins_dis
        .iter()
        .any(|p| p.source_kind == PluginSourceKind::PackageRef && p.name.starts_with('-')));

    // 幂等重复禁用不产生重复条目
    let after_dis_twice =
        toggle_pi_extension_entry_json(&after_dis, "extensions/alpha.ts", false).unwrap();
    assert_eq!(after_dis_twice.matches("-extensions/alpha.ts").count(), 1);

    let overrides = r#"{"extensions":["-extensions/Alpha.ts","+extensions/alpha.ts"]}"#;
    let disabled = toggle_pi_extension_entry_json(overrides, "extensions/alpha.ts", false).unwrap();
    assert!(disabled.contains("-extensions/alpha.ts"));
    let enabled = toggle_pi_extension_entry_json(&disabled, "extensions/alpha.ts", true).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&enabled).unwrap(),
        serde_json::from_str::<serde_json::Value>(overrides).unwrap()
    );
    assert!(toggle_pi_extension_entry_json(
        r#"{"extensions":[false]}"#,
        "extensions/alpha.ts",
        false
    )
    .is_err());

    // 3. 重新启用 alpha.ts：移除 -extensions/alpha.ts，复扫确认恢复启用
    let en_fixer = PluginToggleFixer::new(
        PluginHost::Pi,
        "global".to_string(),
        "extensions/alpha.ts".to_string(),
        "alpha".to_string(),
        settings_path.clone(),
        true,
    )
    .unwrap()
    .with_snapshots_root(snaps_dir.clone());
    let (en_plan, en_fps) = en_fixer.plan().unwrap();
    let en_receipt = create_snapshot_with_diffs_in(
        &snaps_dir,
        "plugin_toggle",
        &en_plan.summary,
        en_fps,
        &[settings_path.as_path()],
        &en_plan.diffs,
    )
    .unwrap();
    assert!(matches!(
        en_fixer.apply_verified(&en_receipt).unwrap(),
        VerifyStatus::Passed { .. }
    ));
    let mut plugins_en = Vec::new();
    scan_pi_plugins_in(&pi_dir, Some(&proj_dir), plat.as_ref(), &mut plugins_en);
    assert!(
        plugins_en
            .iter()
            .find(|p| p.id == "pi:global:alpha")
            .unwrap()
            .enabled
    );

    // 4. +/- 优先级、! glob 只读、plain 显式声明只读、规则项不误报为独立插件
    let both_rules = r#"{"extensions": ["+extensions/alpha.ts", "-extensions/alpha.ts", "+extensions/beta.js"]}"#;
    fs::write(&settings_path, both_rules).unwrap();
    let mut plugins_both = Vec::new();
    scan_pi_plugins_in(&pi_dir, None, plat.as_ref(), &mut plugins_both);
    assert!(
        !plugins_both
            .iter()
            .find(|p| p.id == "pi:global:alpha")
            .unwrap()
            .enabled
    );
    assert!(!plugins_both
        .iter()
        .any(|p| p.source_kind == PluginSourceKind::PackageRef
            && (p.name.starts_with('+') || p.name.starts_with('-') || p.name.starts_with('!'))));

    let glob_rules = r#"{"extensions": ["!extensions/*.ts"]}"#;
    fs::write(&settings_path, glob_rules).unwrap();
    let mut plugins_glob = Vec::new();
    scan_pi_plugins_in(&pi_dir, None, plat.as_ref(), &mut plugins_glob);
    assert!(!plugins_glob.iter().any(|item| item.can_trash));
    assert!(
        !plugins_glob
            .iter()
            .find(|p| p.id == "pi:global:alpha")
            .unwrap()
            .can_toggle
    );
    assert!(!plugins_glob
        .iter()
        .any(|p| p.source_kind == PluginSourceKind::PackageRef && p.name.starts_with('!')));
    assert!(toggle_pi_extension_entry_json(glob_rules, "extensions/alpha.ts", false).is_err());

    let plain_rules = r#"{"extensions": ["./extensions/alpha.ts"]}"#;
    fs::write(&settings_path, plain_rules).unwrap();
    let mut plugins_plain = Vec::new();
    scan_pi_plugins_in(&pi_dir, None, plat.as_ref(), &mut plugins_plain);
    assert!(
        !plugins_plain
            .iter()
            .find(|p| p.id == "pi:global:alpha")
            .unwrap()
            .can_toggle
    );
    assert!(!plugins_plain
        .iter()
        .any(|p| p.source_kind == PluginSourceKind::PackageRef));
    assert!(toggle_pi_extension_entry_json(plain_rules, "extensions/alpha.ts", false).is_err());

    // 5. 拒绝项目级写入与非法 key
    assert!(PluginToggleFixer::new(
        PluginHost::Pi,
        "project".to_string(),
        "extensions/alpha.ts".to_string(),
        "alpha".to_string(),
        settings_path,
        false,
    )
    .is_err());
    for bad_key in [
        "alpha",
        "extensions/alpha.mjs",
        "extensions/sub/index.ts",
        "-extensions/alpha.ts",
        "extensions/../alpha.ts",
        "extensions/*.ts",
    ] {
        assert!(
            validate_pi_global_ext_key(bad_key).is_err(),
            "expected invalid key rejected: {bad_key}"
        );
    }
}

#[test]
fn reg_markdown_report_neutral_dns_webrtc_and_http_403_wording() {
    use envpulse_core::doctor::report::generate_markdown_report;
    use envpulse_core::model::{
        CacheHealthReport, EndpointProbeResult, EndpointStatus, EnvironmentSnapshot,
        FullScanReport, LeakReport, LocalProxyCheck, McpSkillReport, NetworkHealthReport,
        PathHealthReport, PluginReport, ReadinessReport, WebRtcLeakStatus,
    };

    let make_report = |leak_report: LeakReport| FullScanReport {
        snapshot: EnvironmentSnapshot {
            snapshot_version: "0.1".to_string(),
            scan_id: "md-test".to_string(),
            platform: "windows".to_string(),
            host_fingerprint: None,
            network_refresh_id: None,
            scanned_at_epoch_ms: 0,
            duration_ms: 10,
            tools: Vec::new(),
            network: NetworkHealthReport {
                direct_ip: None,
                proxy_ip: None,
                endpoints: vec![EndpointProbeResult {
                    name: "Example".to_string(),
                    url: "https://example.com".to_string(),
                    status: EndpointStatus::BlockedOrForbidden { status_code: 403 },
                }],
                local_check: LocalProxyCheck::default(),
                leak_report,
                agent_egress: Vec::new(),
            },
            findings: Vec::new(),
        },
        path_report: PathHealthReport::default(),
        mcp_skill_report: McpSkillReport {
            mcp_servers: Vec::new(),
            skills: Vec::new(),
            config_errors: Vec::new(),
        },
        cache_report: CacheHealthReport {
            items: Vec::new(),
            total_safe_cache_bytes: 0,
            total_protected_bytes: 0,
            total_orphan_bytes: 0,
        },
        plugin_report: PluginReport::default(),
        shared_skills: Vec::new(),
        readiness_report: ReadinessReport::default(),
        egress_lookup_links: Vec::new(),
        offline_mode: false,
        rules_source: "embedded".to_string(),
    };

    let md_empty = generate_markdown_report(
        &make_report(LeakReport {
            ipv6: Ipv6LeakStatus::CheckFailed {
                reason: "timeout".to_string(),
            },
            dns: DnsLeakStatus::Safe {
                dns_exit_ip: None,
                country_code: None,
            },
            webrtc: WebRtcLeakStatus::Safe { srflx_ips: vec![] },
        }),
        None,
    );
    assert!(md_empty.contains("HTTP 403"));
    assert!(!md_empty.contains("地区受限"));
    assert!(md_empty.contains("WebRTC 未获取反射地址/未知 (srflx=0 项)"));
    assert!(md_empty.contains("DNS 未确认"));

    let md_unknown_dns = generate_markdown_report(
        &make_report(LeakReport {
            ipv6: Ipv6LeakStatus::Safe {
                direct_ipv6: None,
                proxy_ipv6: None,
                country_code: Some("US".to_string()),
            },
            dns: DnsLeakStatus::Safe {
                dns_exit_ip: Some("203.0.113.8".to_string()),
                country_code: Some("UNKNOWN".to_string()),
            },
            webrtc: WebRtcLeakStatus::Safe {
                srflx_ips: vec!["198.51.100.1".to_string()],
            },
        }),
        None,
    );
    assert!(md_unknown_dns.contains("DNS 未确认"));
    assert!(md_unknown_dns.contains("IPv6 未确认"));
    assert!(md_unknown_dns.contains("WebRTC 未发现泄露 (srflx=1 项)"));

    let md_known_and_fake = generate_markdown_report(
        &make_report(LeakReport {
            ipv6: Ipv6LeakStatus::Ipv6Disabled,
            dns: DnsLeakStatus::FakeIpTakenOver {
                resolved_ip: "198.18.0.5".to_string(),
            },
            webrtc: WebRtcLeakStatus::Unchecked,
        }),
        None,
    );
    assert!(md_known_and_fake.contains("Fake-IP 已接管本次解析 (198.18.0.5)"));
    assert!(!md_known_and_fake.contains("无本地 DNS 泄露"));

    let md_dns_known = generate_markdown_report(
        &make_report(LeakReport {
            ipv6: Ipv6LeakStatus::Ipv6Disabled,
            dns: DnsLeakStatus::Safe {
                dns_exit_ip: Some("203.0.113.8".to_string()),
                country_code: Some("US".to_string()),
            },
            webrtc: WebRtcLeakStatus::Unchecked,
        }),
        None,
    );
    assert!(md_dns_known.contains("DNS 未发现泄露"));
    assert!(md_dns_known.contains("US"));
}

#[test]
fn reg_dns_txt_parsing_and_anti_flap_samples() {
    use envpulse_core::probe::leak::{
        classify_dns_leak_samples, extract_dns_resolver_ip_from_txt_records,
    };

    // Akamai whoami：优先取 "ns"，忽略 "ip" / "ecs"
    let aka_records = vec![
        "\"ecs\" \"198.51.100.0/24\"".to_string(),
        "\"ip\" \"198.51.100.9\"".to_string(),
        "\"ns\" \"203.0.113.53\"".to_string(),
    ];
    assert_eq!(
        extract_dns_resolver_ip_from_txt_records("whoami.ds.akahelp.net.", &aka_records).as_deref(),
        Some("203.0.113.53")
    );

    // Google o-o：跳过 edns0-client-subnet
    let google_records = vec![
        "edns0-client-subnet 198.51.100.0/24".to_string(),
        "203.0.113.54".to_string(),
    ];
    assert_eq!(
        extract_dns_resolver_ip_from_txt_records("o-o.myaddr.l.google.com.", &google_records)
            .as_deref(),
        Some("203.0.113.54")
    );

    let restricted = vec!["CN".to_string(), "HK".to_string()];
    let fake_ip: std::net::IpAddr = "198.18.0.9".parse().unwrap();
    let real_ip: std::net::IpAddr = "104.18.7.192".parse().unwrap();

    assert!(matches!(
        classify_dns_leak_samples(
            &[real_ip],
            true,
            &[("223.5.5.5".to_string(), Some("CN".to_string()))],
            Some("UNKNOWN"),
            &restricted,
        ),
        DnsLeakStatus::CheckFailed { .. }
    ));

    // 命中 Fake-IP 优先返回 FakeIpTakenOver
    assert!(matches!(
        classify_dns_leak_samples(&[fake_ip], true, &[], Some("US"), &restricted),
        DnsLeakStatus::FakeIpTakenOver { .. }
    ));

    // 无样本返回中性 CheckFailed，而非 Safe
    assert!(matches!(
        classify_dns_leak_samples(&[real_ip], true, &[], Some("US"), &restricted),
        DnsLeakStatus::CheckFailed { .. }
    ));

    // Fake-IP 解析失败 + 仅有单一已识别受限样本（即使第二样本为 UNKNOWN）-> 中性 CheckFailed
    assert!(matches!(
        classify_dns_leak_samples(
            &[],
            false,
            &[("223.5.5.5".to_string(), Some("CN".to_string()))],
            Some("US"),
            &restricted,
        ),
        DnsLeakStatus::CheckFailed { .. }
    ));
    assert!(matches!(
        classify_dns_leak_samples(
            &[],
            false,
            &[
                ("223.5.5.5".to_string(), Some("CN".to_string())),
                ("203.0.113.1".to_string(), Some("UNKNOWN".to_string())),
            ],
            Some("US"),
            &restricted,
        ),
        DnsLeakStatus::CheckFailed { .. }
    ));

    // 多源归属不一致（分流/波动）-> 中性 CheckFailed
    assert!(matches!(
        classify_dns_leak_samples(
            &[real_ip],
            true,
            &[
                ("223.5.5.5".to_string(), Some("CN".to_string())),
                ("8.8.8.8".to_string(), Some("US".to_string())),
            ],
            Some("US"),
            &restricted,
        ),
        DnsLeakStatus::CheckFailed { .. }
    ));

    // 两个独立受限样本交叉确认 -> 确定 DnsLeak（不隐藏真实泄露）
    assert!(matches!(
        classify_dns_leak_samples(
            &[],
            false,
            &[
                ("223.5.5.5".to_string(), Some("CN".to_string())),
                ("119.29.29.29".to_string(), Some("CN".to_string())),
            ],
            Some("US"),
            &restricted,
        ),
        DnsLeakStatus::DnsLeak { .. }
    ));

    // 非 Fake-IP 正常解析 + 单一受限样本 -> DnsLeak
    assert!(matches!(
        classify_dns_leak_samples(
            &[real_ip],
            true,
            &[("223.5.5.5".to_string(), Some("CN".to_string()))],
            Some("US"),
            &restricted,
        ),
        DnsLeakStatus::DnsLeak { .. }
    ));
}

#[test]
fn reg_ipv6_multi_endpoint_fallback_and_error_classification() {
    use envpulse_core::probe::leak::probe_ipv6_addr_with_endpoints;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_stub(status_line: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}/")
    }

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // 1. 主端点 503 失败时自动回退至备用端点拿到合法 IPv6
        let bad_url = spawn_stub("503 Service Unavailable", "oops").await;
        let ok_url = spawn_stub("200 OK", "2001:db8::42\n").await;
        let got = probe_ipv6_addr_with_endpoints(&client, &[&bad_url, &ok_url], 1500)
            .await
            .unwrap();
        assert_eq!(got, "2001:db8::42");

        // 2. IPv4-only / 500 响应被拒绝并给出不含 IP 的分类错误
        let v4_url = spawn_stub("200 OK", "203.0.113.5").await;
        let err_url = spawn_stub("500 Internal Server Error", "err").await;
        let err = probe_ipv6_addr_with_endpoints(&client, &[&v4_url, &err_url], 1500)
            .await
            .unwrap_err();
        assert!(!err.contains("203.0.113.5"));
        assert!(err.contains("invalid_ipv6_body"));
        assert!(err.contains("http_500"));

        for address in ["::1", "::ffff:203.0.113.2", "fd00::1", "ff02::1"] {
            let url = spawn_stub("200 OK", address).await;
            assert!(probe_ipv6_addr_with_endpoints(&client, &[&url], 1500)
                .await
                .unwrap_err()
                .contains("invalid_ipv6_body"));
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 512];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            probe_ipv6_addr_with_endpoints(&client, &[&url], 200),
        )
        .await;
        server.abort();
        assert!(result.unwrap().unwrap_err().contains("IPv6 探测超时"));
    });
}

#[test]
fn reg_webrtc_runtime_distinguishes_missing_evidence_from_success() {
    use envpulse_core::model::WebRtcGatherOutcome;
    use envpulse_core::probe::leak::evaluate_webrtc_candidates_async;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let outcome = WebRtcGatherOutcome::StunError;
        let empty = evaluate_webrtc_candidates_async(&[], outcome, None, None, &[], false).await;
        assert!(matches!(
            empty,
            WebRtcLeakStatus::CheckFailed {
                reason: WebRtcGatherOutcome::StunError
            }
        ));
        assert_eq!(
            serde_json::to_value(&empty).unwrap()["reason"],
            "stun_error"
        );
        let offline = evaluate_webrtc_candidates_async(&[], outcome, None, None, &[], true).await;
        assert!(matches!(offline, WebRtcLeakStatus::Offline));
        let candidate = WebRtcCandidate {
            candidate_type: "srflx".into(),
            ip: "203.0.113.77".into(),
            protocol: "udp".into(),
        };
        let partial = evaluate_webrtc_candidates_async(
            &[candidate],
            outcome,
            Some("203.0.113.77"),
            Some("US"),
            &[],
            false,
        )
        .await;
        assert!(matches!(partial, WebRtcLeakStatus::Safe { .. }));
        assert!(!partial.log_summary().contains("203.0.113.77"));
    });
}
