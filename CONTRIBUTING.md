# Contributing to Green Switch

Thank you for your interest in auditing, testing, or contributing to Green Switch.

## Core Invariants (Non-Negotiable)

All pull requests must preserve these guarantees:
1. **Zero MITM / No Root CA:** Never install certificates or decrypt TLS payloads.
2. **Strict Split-Routing:** Only explicitly profiled doors use the temporary `198.18.0.0/15` `utun` interface.
3. **Zero Telemetry / Zero Persistent Traffic Logs:** No analytics, no external URLs in UI assets (`apps/yesil-anahtar/ui/`), no traffic history written to disk.
4. **Minimal Root Helper:** Keep the privileged helper minimal; never run user-home recursive deletion or UI logic as root.
5. **Strict Rust Hygiene:** Workspace lints forbid `unwrap()`, `expect()`, `panic!()`, `todo!()`, and `unimplemented!()`. Keep `unsafe` strictly inside the 5 audited Darwin/POSIX FFI files with explicit `// SAFETY:` comments on every block.
6. **Minimal Dependencies:** Justify any new crate dependency and ensure it carries a permissive SPDX license (no GPL/LGPL/AGPL/SSPL/BUSL).

## Local Development & Verification

Ensure you are on macOS Apple Silicon (`aarch64-apple-darwin`) with the toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml):

```zsh
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

For every bug fix or security hardening change:
1. Write a failing regression test first that demonstrates the issue.
2. Implement the smallest safe fix.
3. Verify `fmt`, `clippy`, and `test` all pass with zero warnings.
4. Update relevant documentation (`docs/security-audit.md`, `CHANGELOG.md`, etc.).

## Questions & Community Discussions

- Use [Bug Report](.github/ISSUE_TEMPLATE/bug_report.md) for reproducible bugs.
- Use [Feature Request](.github/ISSUE_TEMPLATE/feature_request.md) for scoped improvements.
- For general questions, ISP behavior reports, or design discussions, enabling and using **GitHub Discussions** on this repository is recommended.
- For security vulnerabilities, see [SECURITY.md](SECURITY.md) instead of opening a public issue.
