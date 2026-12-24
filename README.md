# Green Switch

An open-source, **zero-MITM**, **strict split-routing** local unlocker for **macOS Apple Silicon (`aarch64-apple-darwin`)**, built with Rust and Tauri v2 — with native **English & Turkish** UI support.

> [Türkçe README (README.tr.md)](README.tr.md) · [Releases](https://github.com/mduhanfindikci/green-switch/releases) · [Star on GitHub](https://github.com/mduhanfindikci/green-switch)

## Releases

Download pre-built Apple Silicon `.zip` archives and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/mduhanfindikci/green-switch/releases), or build directly from source below.

## Screenshot

> *[Screenshot placeholder — add verified `GreenSwitch.app` Light & Dark Mode menubar captures here after running the v0.1.1 manual verification checklist.]*

## 3-Step Installation (macOS Apple Silicon, macOS 13+)

1. **Download:** Download `GreenSwitch-0.1.1-aarch64-apple-darwin.zip` and `SHA256SUMS.txt` from [Releases](https://github.com/mduhanfindikci/green-switch/releases) into the same folder.
2. **Verify SHA-256:** Run the checksum command below before extracting or opening anything.
3. **Open and Approve:** Unzip, move `GreenSwitch.app` to `/Applications`, open it, approve this single app in macOS Privacy & Security, and toggle **Discord**.

### SHA-256 Verification Command

```zsh
shasum -a 256 -c SHA256SUMS.txt
```

Confirm that `GreenSwitch-0.1.1-aarch64-apple-darwin.zip: OK` is printed before continuing.

### Unsigned / Unnotarized App Warning

Because Green Switch is maintained by an individual developer without a paid Apple Developer ID certificate, release builds are **ad-hoc signed only** and are **not Apple notarized**. On first launch, macOS Gatekeeper will warn that the developer cannot be verified.

- **NEVER disable Gatekeeper globally** (do not run `spctl --master-disable`).
- After verifying the SHA-256 checksum above, allow **only this app** under **System Settings → Privacy & Security → Open Anyway**, or compile directly from source yourself.

### Why Does Green Switch Ask for Your Administrator Password?

macOS restricts creating virtual network interfaces (`utun`), adding scoped `SCDynamicStore` Split-DNS entries, and installing/removing root helpers under `/Library/PrivilegedHelperTools/` to root privileges.

- The UI always runs **without** root privileges.
- Only the minimal helper binary installed at `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` (`root:wheel`, `0755`) runs elevated, exclusively to manage the temporary `198.18.0.0/15` split-routing interface and clean fixed system paths during uninstall.
- It **never** reads your personal files, **never** installs a Root CA, and **never** decrypts TLS/HTTPS traffic. All user-folder cleanup runs unprivileged inside the UI process.

---

## Security & Privacy Guarantees

1. **Zero Content Inspection (No MITM / No Root CA):** Never installs a custom Root CA and never decrypts HTTPS/TLS traffic. Only the initial plaintext TLS `ClientHello` record for Discord is reframed per RFC 8446.
2. **Strict Split-Routing (`198.18.0.0/15`):** Only active door domains (Discord) use the ephemeral `utun` interface. Banking, government sites, games, and all other traffic stay untouched on your direct Wi-Fi/Ethernet interface.
3. **Zero Telemetry & Zero Persistent Traffic Logs:** No analytics, crash reporters, or disk traffic logs. WebView CSP enforces `connect-src 'none'` (`0` external URLs in UI assets).
4. **Atomic Backup & Crash / Sleep / Reboot Recovery:** Baseline network state is saved atomically with SHA-256 verification before any change. `utun` and `SCDynamicStoreAddTemporaryValue` entries are tied to kernel/session lifetime and clear automatically on crash or reboot.
5. **Zero-Residue One-Click Uninstall:** Built-in **"Remove App and All Traces"** restores network settings first, cleans fixed system helper paths with root and user-home files unprivileged, using `openat`/`O_NOFOLLOW` per-component traversal.
6. **100% Open-Source Dependencies:** All **287** macOS Apple Silicon Rust crates use permissive SPDX licenses ([THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)), with zero `npm`/`node_modules` packages.

---

## Build from Source (No Node.js Required)

Requires Rust (pinned via [rust-toolchain.toml](rust-toolchain.toml)) on macOS 13+ Apple Silicon:

```zsh
git clone https://github.com/mduhanfindikci/green-switch.git
cd green-switch
./scripts/package-macos-arm64.sh
open dist/GreenSwitch.app
```

### Read-Only Diagnostic & Verification CLIs

```zsh
# Run read-only layered network diagnostics (no sudo, 0 bytes written to disk)
cargo run -p green-switch-diag -- --trace

# Verify zero residual files, daemons, DNS entries, or routes
cargo run -p green-switch-guard-cli -- verify-zero-residue
```

---

## Community & Support

- Found a bug or have an idea? Open an issue using the [Bug Report](.github/ISSUE_TEMPLATE/bug_report.md) or [Feature Request](.github/ISSUE_TEMPLATE/feature_request.md) template.
- For general Q&A, ISP reports, and community feedback, enabling **GitHub Discussions** in repository settings is recommended so questions stay organized separately from bug issues.
- If you find Green Switch useful, you can support visibility by starring the repository on [GitHub](https://github.com/mduhanfindikci/green-switch).

## Documentation

- [Turkish README (Türkçe)](README.tr.md)
- [Architecture & Transport Comparison](docs/architecture.md)
- [Security & Privacy Audit Report](docs/security-audit.md)
- [Privacy Policy](docs/privacy.md)
- [Troubleshooting, Uninstall & FAQ](docs/troubleshooting-faq.md)
- [Build, Signing & Distribution Guide](docs/distribution.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Third-Party SPDX Licenses](THIRD_PARTY_LICENSES.md)

## License

Released under the [MIT License](LICENSE).
