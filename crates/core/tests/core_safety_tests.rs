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
