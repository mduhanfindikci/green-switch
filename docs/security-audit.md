# Security, Privacy & Code Audit Report (v0.1.1)

This document summarizes how Green Switch enforces its security and privacy invariants, documents known trust boundaries and technical debt honestly, and labels **every single claim** with its verification status:

- **`[testle doğrulandı]`** — Verified by passing automated unit/integration tests in this repository.
- **`[kodla doğrulandı]`** — Verified by direct static code inspection (no live host/kernel integration test run yet).
- **`[kısmen]`** — Partially enforced or subject to an explicitly documented caveat/boundary.
- **`[doğrulanmadı]`** — Not independently verified in this build (requires live macOS host, external tool, or manual test).
- **`[ertelendi]`** — Deferred technical debt tracked for a future release.

---

## 1. Zero Content Inspection (No MITM / No Root CA)

- **`[kodla doğrulandı]`** `green-switch-core` loads macOS system roots read-only via `rustls-native-certs`; zero `SecTrustSettings` or `security add-trusted-cert` calls exist anywhere in the repository.
- **`[testle doğrulandı]`** `green-switch-engine/src/tcp_outbound.rs` never decrypts TLS; it reframes only the initial plaintext `0x16` TLS ClientHello record into two RFC 8446-compliant records and forwards all subsequent encrypted bytes verbatim (`gathers_multi_segment_post_quantum_client_hello_before_rfc8446_splitting`, `tls_record_fragment_produces_two_valid_rfc8446_records`).
- **`[testle doğrulandı]`** `SecurityInvariants::validate()` enforces `allow_root_ca_or_mitm == false`, `strict_split_only == true`, `allow_external_relay == false`, and `persist_traffic_logs == false` (`discord_mvp_passes_all_security_invariants`, `security_invariants_reject_mitm_or_full_tunnel`).

## 2. Strict Split-Routing

- **`[kodla doğrulandı]`** Only non-public RFC 2544 `198.18.0.0/15` is routed to `utun` (`darwin_utun.rs`). Live host verification of routing table behavior is tracked in the manual checklist (`[doğrulanmadı]` in automated CI).
- **`[kodla doğrulandı]`** `SCDynamicStoreAddTemporaryValue` scopes Split-DNS strictly to the 9 Discord domains via `SupplementalMatchDomains` (`darwin_scstore.rs`).
- **`[testle doğrulandı]`** `FakeIpTable::is_domain_allowed()` checks exact dot boundaries (rejecting suffix spoofing like `notdiscord.com`), `dns_server` returns `REFUSED` for non-profile queries, and `FakeIpTable::assign_or_update()` + `DohCoalescer::production()` reject all non-public IPv4 addresses (loopback, LAN, link-local, CGNAT, multicast, and RFC 2544 `198.18.0.0/15`) — closing DNS-rebinding SSRF and self-routing loop DoS (`domain_allowlist_matches_exact_and_subdomains_only`, `refuses_non_profile_domains_and_returns_nodata_for_https_and_aaaa`, `rejects_non_public_lan_loopback_and_self_loop_fake_ips`, `doh_returning_private_or_loopback_ip_fails_closed_with_servfail`).
- **`[testle doğrulandı]`** Every UDP NAT session calls `socket.connect(real_dst)` so the macOS kernel drops spoofed/unsolicited UDP datagrams from unauthorized peers before userspace (`connected_udp_nat_relays_peer_and_drops_spoofed_unsolicited_sender`), DNS responses verify transaction IDs (`rejects_mismatched_dns_transaction_id`), and `smoltcp` seeds TCP ISNs from OS CSPRNG (`getrandom`).
- **`[kısmen]`** System Global DNS and System Proxy settings are never modified by code (`[kodla doğrulandı]`); verified against a live macOS host only via manual tests (`[doğrulanmadı]` in offline unit tests).

## 3. Zero Telemetry & Zero Persistent Disk Logs

- **`[kodla doğrulandı]`** WebView CSP in `apps/yesil-anahtar/src-tauri/tauri.conf.json` enforces `connect-src 'none'`.
- **`[kodla doğrulandı]`** `apps/yesil-anahtar/ui/` contains `0` external URLs (`http://` / `https://`) and `0` third-party scripts or CDNs.
- **`[testle doğrulandı]`** Diagnostics write exclusively to the bounded in-memory `InMemoryRingLog` (256 entries) (`ring_log_bounds_capacity_and_evicts_oldest`); helper `stdin`/`stdout`/`stderr` are bound to `/dev/null` (`[kodla doğrulandı]`).

## 4. Privilege Separation, Helper Installation & IPC Hardening (A1–A3)

- **`[testle doğrulandı]`** **A1 (`UninstallAll` privilege boundary):** `HelperRequest::UninstallAll` no longer accepts `user_home` or `post_exit_wait_pid` (`#[serde(deny_unknown_fields)]` + `HelperRequest::parse_strict`). Root helper executes `UninstallOptions::system_only(...)` exclusively on fixed system paths; user-home cleanup and `--post-exit-sweep` run strictly inside the unprivileged UI process (`uninstall_all_rejects_client_supplied_user_home_and_unknown_fields`, `system_only_and_user_only_scopes_enforce_strict_privilege_boundary`, `validate_user_home_rejects_empty_fake_malformed_symlink_and_other_uid`, `post_exit_sweep_spawn_error_falls_back_cleanly_to_user_only_cleanup`).
- **`[testle doğrulandı]`** **A2 (IPC hardening):** `green-switch-helper` enforces per-client read/write timeouts, `take(MAX_IPC_LINE_BYTES + 1)` rejecting oversized or unterminated payloads without parsing truncated prefixes, strict JSON + unknown-command/extra-field rejection, bounded concurrent client slots (`Semaphore`), `--parent-pid` watchdog independent of client I/O, kernel `peer_cred().uid()` check, and `0o600` socket permissions (plus `chown(allowed_uid)` when running as root). All 8 adversarial IPC tests plus bounded client response validation pass.
- **`[kısmen]`** **A3 (Privileged helper installation & execution):** Root helper is installed atomically as `root:wheel` (`0755`) into `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` via a root-owned `0700` staging directory (`mktemp -d`), SHA-256 copy verification, and same-filesystem `mv -f`; it is NEVER executed as root from `.app/Contents/MacOS/`. Release builds strip `current_dir()` / `target/` dev fallbacks (`[testle doğrulandı]` for source validation, inspection, staging script, and release candidate filtering; live `root:wheel` `chown` on `/Library/PrivilegedHelperTools` requires manual macOS verification `[doğrulanmadı]`).
  - **Honest trust boundary & TOCTOU caveat:** Without an Apple Developer ID certificate, SHA-256 verification on the staged copy proves **copy integrity only — NOT publisher identity**. A local attacker who already controls the standard user account can modify the user-writable `.app` bundle before the UI hashes it (TOCTOU window before elevation). Users must verify the downloaded release ZIP's SHA-256 before opening.
- **`[ertelendi]`** **Technical Debt (`SMAppService`):** Migrating from `osascript` elevated install to macOS `SMAppService` (macOS 13+) with Developer ID code signing, Hardened Runtime, and Apple designated-requirement verification is deferred until an Apple Developer ID membership is available.

## 5. Atomic Backup & Crash / Sleep / Reboot Recovery

- **`[testle doğrulandı]`** `AtomicSnapshotStore` writes `baseline.json` via `create_new(true)` (`O_CREAT | O_EXCL | O_NOFOLLOW`, CSPRNG nonce) `-> fsync -> atomic rename -> dir fsync` with a `ring` SHA-256 integrity envelope and reads with `O_NOFOLLOW` + 1 MiB cap (`atomic_store_writes_verifies_and_cleans_up`, `tampered_backup_fails_sha256_integrity_check`, `atomic_store_rejects_symlink_backup_and_oversized_file`). User `preferences.json` writes atomically with `0o600` + `create_new(true)` (`preferences_file_has_0600_mode_and_rejects_symlink_parent`).
- **`[kısmen]`** `utun` lifetime is bound to `OwnedFd` (`FD_CLOEXEC`) and Split-DNS lifetime is bound to `SCDynamicStoreAddTemporaryValue` RAM sessions (`[kodla doğrulandı]`); real `SIGKILL`, sleep/wake, and reboot recovery require manual host verification (`[doğrulanmadı]` in automated unit tests).
- **`[kısmen]`** `PowerNetworkWatcher` starts/stops cleanly in tests (`[testle doğrulandı]`: `power_and_network_watcher_starts_and_stops_cleanly`), while live macOS sleep/wake (`IOAllowPowerChange`) and Wi-Fi/Ethernet transitions are verified manually (`[doğrulanmadı]` in unit tests).
- **`[testle doğrulandı]`** `green-switch-helper` watches `--parent-pid` independently of client I/O and shuts down + removes its socket if the parent dies (`parent_death_exits_server_independently_of_stuck_client`).

## 6. Zero-Residue Uninstall & `openat`/`O_NOFOLLOW` Deletion (A4)

- **`[testle doğrulandı]`** `is_allowed_uninstall_path()` strictly allowlists `com.greenswitch.app` (and legacy `tr.yesilanahtar`) basenames, rejecting `..`/`.` traversal and system roots (`path_allowlist_blocks_traversal_and_system_paths`).
- **`[testle doğrulandı]`** **A4 (`safe_fs`):** All uninstall deletions and managed `/etc/resolver/*` cleanups traverse every intermediate path component from the verified anchor via `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` and unlink bottom-up via `fstatat(AT_SYMLINK_NOFOLLOW)` + `unlinkat`. Intermediate directory symlinks, leaf symlinks (unlinking only the link), unexpected file types (FIFO / unauthorized socket), and concurrent `ENOENT` races are verified by unit tests (`intermediate_dir_symlink_is_rejected_without_touching_victim`, `leaf_symlink_removes_only_link_and_preserves_target_dir`, `unexpected_fifo_and_socket_types_are_rejected_unless_socket_allowed`, `concurrent_race_with_disappearing_files_completes_cleanly`, `resolver_cleanup_ignores_symlinks_and_fifo_and_deletes_only_managed_files`).
- **`[kısmen]`** Headless unprivileged `--post-exit-sweep` with in-process fallback handles `WKWebView` exit artifacts (`[testle doğrulandı]` for fallback logic; live macOS `WKWebView` exit sweep requires manual verification `[doğrulanmadı]`).

## 7. Memory Safety (`unsafe` Boundary) & Dependency Audit

- **`[kodla doğrulandı]`** Workspace-wide `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"`; zero `unwrap`/`expect`/`panic!` occurrences in source.
- **`[kodla doğrulandı]`** `#![forbid(unsafe_code)]` across 6 of 8 crates; `unsafe` is strictly confined to 5 documented Darwin/POSIX C-ABI files (every `unsafe` block carries an explicit `// SAFETY:` justification):
  1. `crates/green-switch-netguard/src/darwin_utun.rs`
  2. `crates/green-switch-netguard/src/darwin_scstore.rs`
  3. `crates/green-switch-netguard/src/darwin_power.rs`
  4. `crates/green-switch-netguard/src/safe_fs.rs` (POSIX `openat`/`fstatat`/`unlinkat`/`fdopendir`/`readdir` with `O_NOFOLLOW`)
  5. `crates/green-switch-engine/src/utun_io.rs`
- **`[testle doğrulandı]`** SPDX licenses are documented in [THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md) (`274` macOS arm64 third-party crates, `0` copyleft/proprietary); `cargo audit` passed with **0 vulnerabilities** in GitHub Actions CI (`#51702417667`, after upgrading `hickory-proto` `0.24.4 → 0.26.4`).

### Independent Verification Commands

```zsh
# 1. Strict formatting, lints & all unit tests
cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo test

# 2. Verify unsafe code boundaries (only 5 documented Darwin/POSIX FFI files)
grep -rn "unsafe " crates/ apps/yesil-anahtar/src-tauri/src/

# 3. Verify zero external URLs in UI assets
grep -rnE "https?://" apps/yesil-anahtar/ui/ || echo "0 external URLs (CLEAN)"

# 4. Audit SPDX licenses offline
cargo metadata --offline --filter-platform aarch64-apple-darwin --format-version 1
```
