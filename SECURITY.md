# Security & Privacy Policy

Green Switch is designed to enforce user trust through **architectural boundaries**, not just promises.

## Architectural Guarantees

- **No Root CA / No MITM:** Green Switch never installs certificates into the macOS Keychain, never terminates TLS, and cannot inspect encrypted application payloads (passwords, messages, or banking sessions).
- **Strict Privilege Separation (v0.1.1):**
  - The Tauri v2 UI always runs as an unprivileged user and performs all user-home data cleanup and post-exit WebKit sweeping without root.
  - The minimal privileged helper is installed atomically as `root:wheel` (`0755`) into `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` (never executed as root from a user-writable `.app` bundle).
  - The helper accepts only fixed typed JSON commands over a `0600` (`chown` to authorized UID when root) Unix socket with kernel `peer_cred().uid()` enforcement, read/write timeouts, bounded `take(MAX_IPC_LINE_BYTES + 1)` framing, concurrency caps, and an independent `--parent-pid` watchdog.
  - `UninstallAll` runs exclusively on fixed system paths (`UninstallScope::SystemOnly`) and rejects client-supplied paths or unknown JSON fields.
- **Symlink- & Race-Safe Deletion:** Uninstall and managed `/etc/resolver/*` cleanup traverse every path component via POSIX `openat(..., O_NOFOLLOW | O_DIRECTORY)`, `fstatat(AT_SYMLINK_NOFOLLOW)`, and `unlinkat`, rejecting intermediate directory symlinks and unexpected file types (FIFOs / unauthorized sockets).
- **Memory Safety:** Workspace-wide `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, and `clippy::panic = "deny"`. `#![forbid(unsafe_code)]` is enforced across 6 of 8 crates; `unsafe` is strictly isolated to 5 documented Darwin/POSIX C-ABI files (`darwin_utun.rs`, `darwin_scstore.rs`, `darwin_power.rs`, `safe_fs.rs`, `utun_io.rs`) with explicit `// SAFETY:` comments on every block.
- **Zero Disk Traffic Logs & Zero Telemetry:** Diagnostics use an in-memory ring buffer (`InMemoryRingLog`). WebView CSP enforces `connect-src 'none'`. No analytics, crash reporting, device identifiers, or unknown third-party relays exist.
- **No Remote Code or Rule Downloads:** Door profiles are compiled into the open-source binary and audited at build time.

## Known Trust Boundary & Technical Debt (Unsigned Distribution)

Without an Apple Developer ID certificate:
- Release ZIPs are ad-hoc signed only and not Apple notarized. Users should verify `SHA256SUMS.txt` before opening and never disable Gatekeeper globally.
- During helper installation, SHA-256 verification on the root-owned staging copy proves **copy integrity**, **not publisher identity**. A local attacker who already controls the user's account could alter the user-writable `.app` before elevation (TOCTOU boundary).
- Migrating to macOS `SMAppService` (macOS 13+) with Developer ID code signing and Hardened Runtime is tracked as technical debt once an Apple Developer ID membership is available.

## Reporting a Vulnerability

If you discover a security or privacy issue, please report it privately via GitHub Security Advisories on [mduhanfindikci/green-switch](https://github.com/mduhanfindikci/green-switch) rather than opening a public issue.
