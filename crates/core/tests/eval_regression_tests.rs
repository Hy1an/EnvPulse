#![allow(clippy::unwrap_used, clippy::expect_used)]

use envpulse_core::doctor::redact::{redact_public_ip, redact_text_with_public_ips};
use envpulse_core::model::{CanonicalMcpSpec, CanonicalMcpTransport};
use envpulse_core::platform::current_platform;
use envpulse_core::repair::mcp_codec::{read_mcp_spec, remove_mcp, upsert_mcp, McpDialect};
use envpulse_core::scanner::cache::{measure_dirs_bytes_cached, DirMeasureCache};
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

#[test]
fn redaction_masks_public_ip_after_colon_and_mapped_v6_but_keeps_mapped_loopback() {
    let sample =
        "host:203.0.113.42 mapped=::ffff:203.0.113.42 loop=::ffff:127.0.0.1 中文=203.0.113.42";
    let masked = redact_text_with_public_ips(sample);
    assert!(
        !masked.contains("203.0.113.42"),
        "plain public IPv4 leaked: {masked}"
    );
    assert!(
        masked.contains("host:203.0.113.***"),
        "colon-prefixed public IPv4 not masked: {masked}"
    );
    assert!(
        masked.contains("::ffff:203.0.113.***"),
        "mapped public IPv6 not masked: {masked}"
    );
    assert!(
        masked.contains("::ffff:127.0.0.1"),
        "mapped loopback must remain intact: {masked}"
    );
    assert!(
        masked.contains("中文=203.0.113.***"),
        "unicode prefix broke IPv4 tokenization: {masked}"
    );
    assert_eq!(redact_public_ip("::ffff:127.0.0.1"), "::ffff:127.0.0.1");
}

#[test]
fn cached_dir_measure_normalizes_aliases_and_prunes_nested_roots() {
    let tmp = TempDir::new().unwrap();
    let parent = tmp.path().join("root");
    let child = parent.join("agent");
    fs::create_dir_all(&child).unwrap();
    fs::write(parent.join("a.bin"), vec![1u8; 100]).unwrap();
    fs::write(child.join("b.bin"), vec![2u8; 250]).unwrap();
    let alias = parent.join("sub").join("..").join("agent");

    let plat = current_platform();
    let cache = DirMeasureCache::new();
    let stats = measure_dirs_bytes_cached(
        &[parent.clone(), child.clone(), alias.clone()],
        false,
        plat.as_ref(),
        &cache,
    );
    assert_eq!(stats, (350, 2));

    // Semantically identical alias and canonical path must share the same cache key.
    let via_alias =
        measure_dirs_bytes_cached(std::slice::from_ref(&alias), false, plat.as_ref(), &cache);
    let via_child =
        measure_dirs_bytes_cached(std::slice::from_ref(&child), false, plat.as_ref(), &cache);
    assert_eq!(via_alias, (250, 1));
    assert_eq!(via_child, via_alias);
}

#[test]
fn opencode_mixed_legacy_and_new_mcp_containers_update_without_stale_duplicate() {
    let mixed = r#"{
  // keep this comment
  "mcp": {
    "srv2": { "command": ["uvx", "tool"], "type": "local", "enabled": true }
  },
  "mcpServers": {
    "srv1": { "command": ["npx", "demo"], "type": "local", "enabled": true }
  }
}"#;
    let spec = CanonicalMcpSpec {
        name: "srv1".to_string(),
        transport: CanonicalMcpTransport::Stdio {
            command: "newcmd".to_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
        },
        enabled: true,
    };
    let updated = upsert_mcp(McpDialect::OpenCodeJsonc, mixed, &spec).unwrap();
    assert!(updated.contains("// keep this comment"));
    assert!(
        updated.contains("newcmd"),
        "legacy entry was not updated in place: {updated}"
    );
    assert_eq!(
        updated.matches("\"srv1\"").count(),
        1,
        "mixed-container upsert left stale legacy duplicate: {updated}"
    );
    let parsed = read_mcp_spec(McpDialect::OpenCodeJsonc, &updated, "srv1")
        .unwrap()
        .expect("srv1 must be readable");
    let CanonicalMcpTransport::Stdio { command, .. } = parsed.transport else {
        panic!("expected stdio transport");
    };
    assert_eq!(command, "newcmd");

    let removed = remove_mcp(McpDialect::OpenCodeJsonc, &updated, "srv1").unwrap();
    assert!(read_mcp_spec(McpDialect::OpenCodeJsonc, &removed, "srv1")
        .unwrap()
        .is_none());
    assert!(read_mcp_spec(McpDialect::OpenCodeJsonc, &removed, "srv2")
        .unwrap()
        .is_some());
}
