# Security, Privacy & Code Audit Report

This document summarizes how Green Switch enforces its six immutable security and privacy rules in code and how anyone can independently audit them on macOS Apple Silicon.

## 1. Zero Content Inspection (No MITM / No Root CA)

- `green-switch-core` loads macOS system roots read-only via `rustls-native-certs`; zero `SecTrustSettings` / `security add-trusted-cert` calls exist anywhere in the repository.
- `green-switch-engine/src/tcp_outbound.rs` never decrypts TLS; it reframes only the initial `0x16` plaintext TLS handshake record into two RFC 8446-compliant records and forwards all subsequent encrypted bytes verbatim.
- `SecurityInvariants::validate()` enforces `allow_root_ca_or_mitm == false`, `strict_split_only == true`, `allow_external_relay == false`, and `persist_traffic_logs == false` at runtime.

## 2. Strict Split-Routing

- Only non-public RFC 2544 `198.18.0.0/15` is routed to `utun`.
- `SCDynamicStoreAddTemporaryValue` scopes Split-DNS strictly to the 9 Discord domains via `SupplementalMatchDomains`.
- `FakeIpTable::is_domain_allowed()` checks exact dot boundaries (rejecting suffix spoofing like `notdiscord.com`) and returns `REFUSED` for non-profile queries.
- System Global DNS and System Proxy settings are never modified.

## 3. Zero Telemetry & Zero Persistent Disk Logs

- WebView CSP in `tauri.conf.json` enforces `connect-src 'none'`.
- `apps/yesil-anahtar/ui/` contains `0` external URLs (`http://` / `https://`) and `0` third-party scripts or CDNs.
- Diagnostics write exclusively to the bounded in-memory `InMemoryRingLog` (256 entries); helper `stdin`/`stdout`/`stderr` are bound to `/dev/null`.

## 4. Atomic Backup & Guaranteed Crash / Sleep / Reboot Recovery

- `AtomicSnapshotStore` writes `baseline.json` via `temp -> fsync -> atomic rename -> dir fsync` with a `ring` SHA-256 integrity envelope.
- `utun` lifetime is bound to `OwnedFd` (`FD_CLOEXEC`) and Split-DNS lifetime is bound to `SCDynamicStoreAddTemporaryValue` RAM sessions — both disappear automatically on `panic`, `SIGKILL`, or reboot.
- `PowerNetworkWatcher` acknowledges macOS `IOKit` sleep (`IOAllowPowerChange`) immediately and self-heals on wake or Wi-Fi/Ethernet changes.
- `green-switch-helper` watches `--parent-pid` and restores the network automatically within 2 seconds if the UI crashes.

## 5. Zero-Residue Uninstall

- `is_allowed_uninstall_path()` strictly allowlists `com.greenswitch.app` (and legacy `tr.yesilanahtar`) file names, rejecting `..` path traversal, symlinks, and system directories.
- Both helper-side `post_exit_wait_pid` and headless `--post-exit-sweep` run **after** `WKWebView` exits so WebKit shutdown caches (`Caches`, `WebKit`, `Application Support`, `HTTPStorages`, `Saved Application State`) are completely removed (`ZeroResidueProof`: `0` files, `0` daemons, `0` DNS entries, `0` routes).

## 6. Memory Safety (`unsafe` Boundary) & Dependency Audit

- Workspace-wide `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`.
- `#![forbid(unsafe_code)]` across 6 of 8 crates; `unsafe` is strictly confined to 4 documented Darwin C-ABI files:
  1. `crates/green-switch-netguard/src/darwin_utun.rs`
  2. `crates/green-switch-netguard/src/darwin_scstore.rs`
  3. `crates/green-switch-netguard/src/darwin_power.rs`
  4. `crates/green-switch-engine/src/utun_io.rs`
- All **287** macOS Apple Silicon crates carry permissive SPDX licenses ([THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md)).

### Independent Verification Commands

```zsh
# 1. Strict lints & all unit tests
cargo clippy --all-targets -- -D warnings && cargo test

# 2. Verify unsafe code boundaries (only 4 Darwin FFI files)
grep -rn "unsafe " crates/ apps/yesil-anahtar/src-tauri/src/

# 3. Verify zero external URLs in UI assets
grep -rnE "https?://" apps/yesil-anahtar/ui/ || echo "0 external URLs (CLEAN)"

# 4. Audit SPDX licenses offline
cargo metadata --offline --filter-platform aarch64-apple-darwin --format-version 1
```
