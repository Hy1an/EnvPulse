## Summary

<!-- Describe what this PR changes and why. -->

## Related Issue

<!-- Fixes #123 -->

## Checklist

- [ ] Code formatted (`cargo fmt --all -- --check`)
- [ ] Workspace lint clean (`cargo clippy -p envpulse-core -p envpulse-cli --all-targets -- -D warnings`)
- [ ] Core & CLI tests pass (`cargo test -p envpulse-core -p envpulse-cli`)
- [ ] Frontend typecheck & build pass (`pnpm --dir apps/desktop exec tsc --noEmit && pnpm --dir apps/desktop build`)
- [ ] Adheres to [AGENTS.md](../AGENTS.md) safety invariants (no new `unsafe`, snapshot + TOCTOU before writes, no permanent deletion, redaction preserved)
- [ ] Updated [README.md](../README.md) / [README_zh-CN.md](../README_zh-CN.md) / [CHANGELOG.md](../CHANGELOG.md) if user-facing behavior changed
