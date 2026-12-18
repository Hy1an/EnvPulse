# Security Policy

EnvPulse is a local-first environment diagnostics tool. Its safety and privacy contracts are executable: see `crates/core/tests/` and `crates/core/tests/architecture_contract_tests.rs`.

## Boundaries

- **Local & offline-capable**: no telemetry or silent upload. Offline mode (`--offline`) performs zero outbound network/WebRTC requests. Optional BYOK requests only go to the user-configured endpoint; API keys live only in the OS keyring.
- **No secret capture**: network/readiness probes never read or transmit API keys, tokens, or cookies; readiness checks only test credential presence/non-emptiness.
- **Safe mutation/deletion**: user-file cleanup uses the OS recycle bin or Linux `quarantine/`; writes go through snapshot, TOCTOU checks, verification and rollback. Protected credential/kernel files are rejected by path guards.
- **No permanent-delete APIs** for user data.

## Supported Versions

`0.1.x` is actively supported with security fixes and declarative rule updates.

## Reporting a Vulnerability

Do not open a public Issue with exploit details. Report privately via **GitHub Security Advisories** (repository → Security → Advisories → Report a vulnerability). Reports are acknowledged within 48 hours.
