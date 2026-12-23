# Green Switch

An open-source, **zero-MITM**, **strict split-routing** local unlocker for **macOS Apple Silicon (`aarch64-apple-darwin`)**, built with Rust and Tauri v2 — featuring native **English & Turkish** UI support.

> **Philosophy:** Green Switch is **not** a heavy full-tunnel VPN. It only unlocks the specific doors you enable (starting with **Discord — Text & Voice**). Banking, government portals, games, and everyday browsing stay untouched on your direct ISP connection with zero latency or throughput overhead.

## Non-Negotiable Security & Privacy Guarantees

1. **Zero Content Inspection (No MITM / No Root CA):** Never installs a custom Root CA certificate and never decrypts HTTPS/TLS traffic. Passwords, banking sessions, and private messages are architecturally impossible to read.
2. **Strict Split-Routing (`198.18.0.0/15` RFC 2544):** Only domains belonging to active door profiles (MVP: Discord) are routed via an ephemeral `utun` interface. Everything else flows directly through your physical Wi-Fi/Ethernet interface (`en0`/`en1`).
3. **Zero Telemetry & Zero Disk Logs:** No analytics, device IDs, or browsing history are collected or sent anywhere. Diagnostics stay strictly in an in-memory ring buffer (`0` bytes written to disk), and the WebView enforces `connect-src 'none'`.
4. **Atomic Network Backup & Guaranteed Recovery:** Before touching any setting, the baseline network state is saved atomically with SHA-256 verification. On quit, crash (`panic`/`SIGKILL`), sleep/wake, or reboot, macOS kernel `utun` teardown and `SCDynamicStoreAddTemporaryValue` automatically restore your original network.
5. **Zero-Residue One-Click Uninstall:** Built-in **"Remove App and All Traces"** cleans active tunnels, preferences, caches, WebKit storage, and helper artifacts — verified by `ZeroResidueProof` (`0` files, `0` daemons, `0` DNS entries, `0` routes).
6. **100% Open-Source Transparency:** All **287** Apple Silicon Rust dependencies carry permissive SPDX licenses ([THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)). Zero `npm`/`node_modules` packages and zero closed-source third-party binaries.

## Project Architecture & Roadmap

- [x] **Stage 1 — Architecture & Door Schema:** [docs/architecture.md](docs/architecture.md)
- [x] **Stage 2 — Read-Only Layered Diagnostics (`green-switch-diag`):** Isolated Baseline, DNS (System vs Plain UDP/53 vs Direct DoH), TCP/TLS SNI + RFC 8446 fragmentation, and UDP/STUN probes with zero system changes.
- [x] **Stage 3 — Atomic Backup, Crash/Sleep Recovery & Zero-Residue Uninstall (`green-switch-netguard`):** Verified on Apple Silicon macOS with `SIGKILL` (`kill -9`) and sleep/wake tests.
- [x] **Stage 4 — Core Split-Routing Engine (`green-switch-engine`):** In-tunnel Split-DNS (`198.18.0.2:53`), RFC 2544 Fake-IP pool, `kqueue` batched `utun` I/O, `smoltcp` (`0BSD`) TCP/IP stack, RFC 8446 2-byte TLS record fragmentation (including Post-Quantum ML-KEM ClientHello gathering), and UDP NAT.
- [x] **Stage 5 — Minimal Menubar UI (`GreenSwitch.app`):** Pure Rust + Tauri v2 (zero Node.js), privilege-separated minimal helper (`green-switch-helper`) with kernel `peer_cred().uid()` enforcement, permissionless app presence detection, and live **TR / EN** language switching.
- [x] **Stage 6 — Security Audit, Release Packaging & CI:** [docs/security-audit.md](docs/security-audit.md), [docs/distribution.md](docs/distribution.md), automated Apple Silicon GitHub Actions CI, and reproducible `4.0 MB` `GreenSwitch.app` packaging.

## Quick Start (Build from Source — No Node.js Required)

Requires only Rust (`aarch64-apple-darwin`) on macOS 13+:

```zsh
git clone https://github.com/mduhanfindikci/green-switch.git
cd green-switch
./scripts/package-macos-arm64.sh
open dist/GreenSwitch.app
```

### CLI Tools

Run the read-only network diagnostic tool (no `sudo`, zero disk writes):

```zsh
cargo run -p green-switch-diag -- --trace
```

Verify zero residue on your Mac:

```zsh
cargo run -p green-switch-guard-cli -- verify-zero-residue
```

## Documentation

- [Architecture & Transport Comparison](docs/architecture.md)
- [Security & Privacy Audit Report](docs/security-audit.md)
- [Build, Signing & Distribution Guide](docs/distribution.md)
- [Security Policy](SECURITY.md)
- [Third-Party SPDX Licenses](THIRD_PARTY_LICENSES.md)

## License

Released under the [MIT License](LICENSE).
