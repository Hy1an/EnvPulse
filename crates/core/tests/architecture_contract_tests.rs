#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            collect_rs(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn read_normalized(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .replace("\r\n", "\n")
}

fn code_lines(src: &str) -> impl Iterator<Item = &str> {
    src.lines().filter(|line| {
        let t = line.trim_start();
        !t.starts_with("//") && !t.starts_with("/*") && !t.starts_with('*')
    })
}

fn toml_array_values(src: &str, key: &str) -> Vec<String> {
    let start = src
        .find(&format!("{key} = ["))
        .unwrap_or_else(|| panic!("missing {key}"))
        + key.len()
        + 4;
    let rest = &src[start..];
    let end = rest.find(']').expect("array close");
    rest[..end]
        .split(',')
        .map(|part| part.trim().trim_matches('"').trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

#[test]
fn workspace_shape_lints_and_forbidden_dependencies_are_locked() {
    let root = repo_root();
    let cargo = read_normalized(&root.join("Cargo.toml"));

    assert_eq!(
        toml_array_values(&cargo, "members"),
        vec!["crates/core", "crates/cli", "apps/desktop/src-tauri"]
    );
    assert_eq!(
        toml_array_values(&cargo, "default-members"),
        vec!["crates/core", "crates/cli"]
    );
    assert!(cargo.contains("unsafe_code = \"deny\""));
    assert!(cargo.contains("rustls-tls"));

    let lock = read_normalized(&root.join("Cargo.lock"));
    let package_names: Vec<String> = lock
        .lines()
        .filter_map(|l| l.strip_prefix("name = \""))
        .filter_map(|l| l.strip_suffix('"'))
        .map(str::to_ascii_lowercase)
        .collect();
    for name in &package_names {
        assert!(
            !name.contains("openssl") && !name.contains("sqlite"),
            "forbidden dependency in Cargo.lock: {name}"
        );
    }

    let core_cargo = read_normalized(&root.join("crates/core/Cargo.toml"));
    assert!(
        !core_cargo.lines().any(|l| {
            let l = l.trim().to_ascii_lowercase();
            l.starts_with("tauri") || l.starts_with("react") || l.starts_with("leptos")
        }),
        "envpulse-core must stay UI-free"
    );
}

#[test]
fn platform_apis_stay_under_platform_and_registry_broadcast_is_safe() {
    let root = repo_root();
    let core_src = root.join("crates/core/src");
    let mut files = Vec::new();
    for sub in ["scanner", "repair", "model", "doctor"] {
        collect_rs(&core_src.join(sub), &mut files);
    }
    for file in files {
        let src = read_normalized(&file);
        for banned in ["winreg::", "windows::Win32", "junction::", "sysproxy::"] {
            assert!(
                !src.contains(banned),
                "platform-specific API `{banned}` leaked into {}",
                file.display()
            );
        }
    }

    let windows = read_normalized(&core_src.join("platform/windows.rs"));
    for required in [
        "SendMessageTimeoutW",
        "SMTO_ABORTIFHUNG",
        "REG_EXPAND_SZ",
        "FILE_FLAG_OPEN_REPARSE_POINT",
        "FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS",
    ] {
        assert!(
            windows.contains(required),
            "platform/windows.rs must contain `{required}`"
        );
    }
    assert!(
        !windows.contains("SendMessageW("),
        "synchronous SendMessageW is forbidden"
    );
}

#[test]
fn unsafe_is_confined_to_windows_platform_with_safety_comments() {
    let root = repo_root();
    let mut files = Vec::new();
    collect_rs(&root.join("crates"), &mut files);
    collect_rs(&root.join("apps/desktop/src-tauri/src"), &mut files);

    let allowed_windows = root.join("crates/core/src/platform/windows.rs");
    let myself = root.join("crates/core/tests/architecture_contract_tests.rs");
    for file in &files {
        if file == &myself {
            continue;
        }
        let src = read_normalized(file);
        let has_unsafe_code = code_lines(&src).any(|line| {
            line.contains("unsafe {")
                || line.contains("unsafe fn")
                || line.contains("unsafe impl")
                || line.contains("unsafe extern")
        });
        if has_unsafe_code {
            assert!(
                file == &allowed_windows,
                "unsafe code found outside platform/windows.rs: {}",
                file.display()
            );
        }
    }

    let windows = read_normalized(&allowed_windows);
    let lines: Vec<&str> = windows.lines().collect();
    let allow_lines: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains("#[allow(unsafe_code)]"))
        .map(|(i, _)| i)
        .collect();
    assert!(!allow_lines.is_empty());
    for idx in allow_lines {
        let window_end = (idx + 8).min(lines.len());
        assert!(
            lines[idx..window_end]
                .iter()
                .any(|l| l.contains("// SAFETY:")),
            "every #[allow(unsafe_code)] needs a nearby SAFETY comment"
        );
    }

    for forbidden_crate in [
        root.join("crates/cli/src/main.rs"),
        root.join("apps/desktop/src-tauri/src/lib.rs"),
        root.join("apps/desktop/src-tauri/src/main.rs"),
    ] {
        assert!(
            read_normalized(&forbidden_crate).contains("#![forbid(unsafe_code)]"),
            "missing #![forbid(unsafe_code)] in {}",
            forbidden_crate.display()
        );
    }
}

#[test]
fn scanner_read_only_probe_and_scan_safety_contracts_are_locked() {
    let root = repo_root();
    let scanner_dir = root.join("crates/core/src/scanner");
    let mut files = Vec::new();
    collect_rs(&scanner_dir, &mut files);
    for file in &files {
        let src = read_normalized(file);
        for banned in [
            "remove_file",
            "remove_dir_all",
            "fs::write",
            "File::create",
            "std::fs::write",
        ] {
            assert!(
                !src.contains(banned),
                "scanner file {} contains forbidden write/delete API `{banned}`",
                file.display()
            );
        }
        if src.contains("atomic_write_bytes") {
            assert!(
                file.ends_with("scanner/agent.rs"),
                "only scanner/agent.rs version cache may write via atomic_write_bytes"
            );
        }
    }

    let scanner_mod = read_normalized(&scanner_dir.join("mod.rs"));
    assert!(scanner_mod.contains("pub read_only_probe: bool"));
    assert!(scanner_mod.contains("skip_cache_write = options.read_only_probe"));
    let agent_src = read_normalized(&scanner_dir.join("agent.rs"));
    assert!(agent_src.contains("if !skip_cache_write"));
    assert!(scanner_mod.contains("scan_agents_with_options"));

    let cli_src = read_normalized(&root.join("crates/cli/src/main.rs"));
    let full_scan_calls = cli_src.matches("run_full_scan(").count();
    assert!(full_scan_calls >= 2);
    assert_eq!(
        cli_src.matches("read_only_probe: true").count(),
        full_scan_calls,
        "every CLI full scan must enable read_only_probe"
    );
    for banned in [
        "save_latest_scan",
        "update_latest_scan_only",
        "save_plan",
        "create_snapshot",
        "atomic_write_bytes",
        "remove_file",
        "fs::write",
    ] {
        assert!(
            !cli_src.contains(banned),
            "CLI must stay read-only; found `{banned}`"
        );
    }

    let cache_src = read_normalized(&scanner_dir.join("cache.rs"));
    assert!(cache_src.contains("is_metadata_cloud_placeholder"));
    assert!(cache_src.contains("ft.is_symlink()"));
}

#[test]
fn permanent_delete_is_confined_to_snapshot_and_platform_link_cleanup() {
    let root = repo_root();
    let core_src = root.join("crates/core/src");
    let mut files = Vec::new();
    collect_rs(&core_src, &mut files);
    let allowed = [
        "crates/core/src/repair/snapshot.rs",
        "crates/core/src/platform/linux.rs",
        "crates/core/src/platform/windows.rs",
    ];
    for file in &files {
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if allowed.contains(&rel.as_str()) {
            continue;
        }
        let src = read_normalized(file);
        for line in code_lines(&src) {
            assert!(
                !line.contains("remove_file(") && !line.contains("remove_dir_all("),
                "permanent delete outside snapshot/platform in {rel}: {line}"
            );
        }
    }

    let executor = read_normalized(&core_src.join("repair/executor.rs"));
    assert!(executor.contains("move_to_safe_trash"));
    let plugin_fixer = read_normalized(&core_src.join("repair/plugin_fixer.rs"));
    assert!(plugin_fixer.contains("move_to_safe_trash"));
}

#[test]
fn anti_crawl_logging_error_boundary_and_secret_contracts_are_locked() {
    let root = repo_root();
    let mut rs_files = Vec::new();
    collect_rs(&root.join("crates/core/src"), &mut rs_files);
    collect_rs(&root.join("crates/cli/src"), &mut rs_files);
    collect_rs(&root.join("apps/desktop/src-tauri/src"), &mut rs_files);
    for file in &rs_files {
        let src = read_normalized(file);
        assert!(
            !src.contains("ping0.cc") && !src.contains("ipip.net"),
            "anti-crawl pages must not be hardcoded in Rust source: {}",
            file.display()
        );
    }
    let probes = read_normalized(&root.join("rules/probes.toml"));
    assert!(probes.contains("ping0.cc") && probes.contains("ipip.net"));

    let desktop_lib = read_normalized(&root.join("apps/desktop/src-tauri/src/lib.rs"));
    for token in [
        "LevelFilter::Info",
        "RotationStrategy::KeepSome(4)",
        "max_file_size(2 * 1024 * 1024)",
        "redact_text(&message.to_string())",
        "redact_text(record.target())",
    ] {
        assert!(
            desktop_lib.contains(token),
            "desktop logging contract missing `{token}`"
        );
    }

    let error_boundary =
        read_normalized(&root.join("apps/desktop/src/components/ErrorBoundary.tsx"));
    assert!(error_boundary.contains("maskSensitiveText("));
    let utils = read_normalized(&root.join("apps/desktop/src/utils.ts"));
    assert!(utils.contains("export function maskSensitiveText"));

    let byok = read_normalized(&root.join("crates/core/src/doctor/byok.rs"));
    assert!(byok.contains("keyring::Entry::new"));
    assert!(byok.contains("SERVICE_NAME: &str = \"envpulse-byok\""));
    assert!(!byok.contains("std::fs"));
    assert!(!byok.contains("println!"));

    let readiness = read_normalized(&root.join("crates/core/src/probe/readiness.rs"));
    let start = readiness
        .find("fn check_agent_credential_exists")
        .expect("credential check function");
    let end = readiness[start..]
        .find("\nfn ")
        .map(|off| start + off)
        .unwrap_or(readiness.len());
    let credential_fn = &readiness[start..end];
    assert!(credential_fn.contains("metadata"));
    assert!(!credential_fn.contains("read_to_string"));
}

#[test]
fn offline_probes_short_circuit_without_network() {
    use envpulse_core::model::{
        AgentEgressVerdict, DnsLeakStatus, Ipv6LeakStatus, LocalProxyCheck, SupportLevel,
        ToolInstance, ToolRunState, WebRtcLeakStatus,
    };
    use envpulse_core::probe::agent_egress::probe_agents_egress;
    use envpulse_core::probe::leak::probe_leaks;

    let tool = ToolInstance {
        tool_id: "codex".to_string(),
        display_name: "OpenAI Codex CLI".to_string(),
        category: "ai_coding".to_string(),
        support_level: SupportLevel::Full,
        run_state: ToolRunState::Installed,
        version: Some("0.1.0".to_string()),
        install_source: None,
        executable_path: None,
        config_dir: None,
        mcp_capable: true,
        skills_capable: true,
        disk_usage: Default::default(),
        processes: Vec::new(),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let results = probe_agents_egress(
            &[tool],
            &LocalProxyCheck::default(),
            &["CN".to_string()],
            true,
        )
        .await;
        assert!(!results.is_empty());
        assert!(results
            .iter()
            .all(|r| r.verdict == AgentEgressVerdict::Offline));

        let leaks = probe_leaks(None, None, None, &["CN".to_string()], true).await;
        assert!(matches!(leaks.ipv6, Ipv6LeakStatus::Offline));
        assert!(matches!(leaks.dns, DnsLeakStatus::Offline));
        assert!(matches!(leaks.webrtc, WebRtcLeakStatus::Offline));
    });
}
