# Security Policy

**EnvPulse** is a local environment diagnostics and asset management console for AI developers. Strict safety and privacy boundaries are enforced at both the architecture and compiler levels.

---

## Safety & Read-Only Boundaries

1. **Zero Telemetry & Zero Silent Uploads**
   - All environment scanning, `PATH` analysis, MCP / Skill inventory, plugin parsing, diff previews, and snapshot rollbacks run **100% locally** with zero telemetry or background uploads.
   - Enabling **Offline Mode (`--offline`)** guarantees **0 outbound network or WebRTC requests**.
   - Outbound AI requests only occur if the user explicitly configures BYOK in the *AI Emergency Room*; API keys are stored exclusively in the OS credential vault via `keyring` (Windows Credential Manager / Linux Secret Service) and are never written in plaintext to JSON, TOML, or log files.

2. **Protected Credentials & Kernel Configurations**
   - Plugin scanners skip and plugin write / trash guards explicitly reject `cordis.yml` and `.credentials*` / `credential` paths. Model weights, conversation history, and local data directories are marked `protected_asset` in cache rules and locked against deletion in both backend and UI.
   - Egress and endpoint checks use **keyless read-only probing** (determining pass-through, `403` geo-blocks, or Cloudflare WAF solely from HTTP status codes and public error markers), never reading or transmitting local API keys, tokens, or cookies.
   - Rotating local logs (`logs/envpulse.log`, `INFO` and above, 2 MB × 5 files) pass through a redaction pipeline before hitting disk to scrub key prefixes, secret env pairs, proxy credentials, OS usernames, and private IPs.
   - Runtime readiness checks verify credential presence and non-emptiness only—never reading or printing secret values.

3. **Zero Permanent Deletion**
   - Cache and orphan directory cleanup never calls permanent delete APIs: Windows moves items exclusively to the OS Recycle Bin (`trash`), and headless Linux falls back to a local `quarantine/` directory.
   - Controlled configuration writes (`PATH`, MCP, Skills, plugin toggles) strictly follow **`Diff Preview → Typestate SnapshotReceipt → SHA-256 TOCTOU Check → Atomic Rename → Post-Write Verify → Auto Rollback on Failure`**; native `dsh plugin` CLI delegation creates pre-execution snapshots of `package.json` and `cordis.patch.yml` as well.
   - Core workspace crates enforce `unsafe_code = "deny"` (with minimal, `// SAFETY:`-documented exceptions confined to `crates/core/src/platform/windows.rs`).

---

## Supported Versions

| Version | Status |
| ------- | ------ |
| `0.1.x` | Actively supported (security fixes & declarative rule updates) |

---

## Reporting a Vulnerability

If you discover a security vulnerability in EnvPulse (such as secret leakage, snapshot/rollback bypass, TOCTOU check flaws, or path traversal), **please do not open a public Issue with exploit details**.

Report privately via **GitHub Security Advisories**:
- Go to **Security → Advisories → Report a vulnerability** in this repository.

Reports are acknowledged within **48 hours** and coordinated through verification, patching, and disclosure.
