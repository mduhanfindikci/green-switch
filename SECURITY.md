# Security & Privacy Policy

Green Switch is designed to enforce user trust through **architectural boundaries**, not just promises.

## Architectural Guarantees

- **No Root CA / No MITM:** Green Switch never installs certificates into the macOS Keychain, never terminates TLS, and cannot inspect encrypted application payloads (passwords, messages, or banking sessions).
- **Memory Safety:** `#![forbid(unsafe_code)]` is enforced across `green-switch-core`, `green-switch-diag`, `green-switch-guard-cli`, `green-switch-engine-cli`, `green-switch-helper`, and `green-switch-app`. The 4 audited Darwin C-ABI modules (`darwin_utun.rs`, `darwin_scstore.rs`, `darwin_power.rs`, `utun_io.rs`) isolate every `unsafe` block with explicit `// SAFETY:` invariants.
- **Zero Disk Traffic Logs:** Diagnostics use a bounded in-memory ring buffer (`InMemoryRingLog`). The privileged helper redirects `stdout`/`stderr` to `/dev/null`.
- **Zero Telemetry & Zero Hidden Relays:** No analytics, crash reporting, device fingerprinting, or unknown third-party VPN/proxy servers exist.
- **No Remote Code or Rule Downloads:** Door profiles (such as Discord) are compiled into the open-source binary and audited at build time.
- **Strict Privilege Separation:** The Tauri v2 UI always runs as an unprivileged user. The minimal root helper (`green-switch-helper`) accepts only fixed typed commands over a local Unix socket after verifying the caller's kernel `peer_cred().uid()`, and automatically restores the network and exits if the UI process terminates.

## Reporting a Vulnerability

If you discover a security or privacy issue, please report it privately via GitHub Security Advisories or contact the repository maintainer directly.
