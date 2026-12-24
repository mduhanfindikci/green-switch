# Build, Signing & Distribution Guide (macOS Apple Silicon)

Green Switch is designed so individual developers and privacy-conscious users can build, audit, and run it on Apple Silicon Macs without requiring a paid Apple Developer Program (\$99/year) membership.

> **Honest Build Note:** Clean-room bit-for-bit reproducibility across distinct macOS hosts has **not** been independently verified, so Green Switch does not claim reproducible builds. Always verify published `SHA256SUMS.txt` files or compile directly from source.

---

## Option A — Build from Source (Recommended, Free)

Requires only Rust (pinned in [rust-toolchain.toml](../rust-toolchain.toml)) on macOS 13+ Apple Silicon (no Node.js or Xcode project required):

```zsh
git clone https://github.com/mduhanfindikci/green-switch.git
cd green-switch
./scripts/package-macos-arm64.sh
```

The script automatically:
1. Verifies version consistency across `Cargo.toml`, `tauri.conf.json`, and the packaging script,
2. Runs `cargo fmt -- --check` and `cargo clippy --all-targets -- -D warnings`,
3. Compiles optimized Apple Silicon Release binaries (`opt-level = 3`, Thin LTO, stripped symbols),
4. Packages self-contained **`dist/GreenSwitch.app`** (`green-switch`, `green-switch-helper`, `icon.icns`, `LICENSE`, `THIRD_PARTY_LICENSES.md`),
5. Applies and verifies a local ad-hoc signature (`codesign --verify --deep --strict`),
6. Creates **`dist/GreenSwitch-0.1.1-aarch64-apple-darwin.zip`** and **`dist/SHA256SUMS.txt`**, and verifies the checksums immediately.

To install locally:

```zsh
cp -R dist/GreenSwitch.app /Applications/
open /Applications/GreenSwitch.app
```

---

## Option B — Sharing Ad-Hoc Signed GitHub Releases & SHA-256 Verification

When distributing `.zip` releases without a paid Apple Developer ID certificate, macOS Gatekeeper displays an *"unidentified developer"* warning on first launch. Users should **never** disable Gatekeeper globally (`spctl --master-disable`).

Recommended safe verification flow:

1. **Verify the SHA-256 checksum first:**
   ```zsh
   shasum -a 256 -c SHA256SUMS.txt
   ```
2. Extract and move `GreenSwitch.app` into `/Applications`.
3. On first open, approve **only this app** under **System Settings → Privacy & Security → Open Anyway** (or build directly from source via Option A).

---

## Option C — Apple Developer ID Signing, Notarization & `SMAppService` (Future Path)

Whenever an Apple Developer ID certificate is available:

```zsh
# 1. Build and sign with Hardened Runtime + secure timestamp
APPLE_SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
  ./scripts/package-macos-arm64.sh

# 2. Submit to Apple Notary Service
xcrun notarytool submit dist/GreenSwitch-0.1.1-aarch64-apple-darwin.zip \
  --keychain-profile "green-switch-notary" \
  --wait

# 3. Staple notarization ticket and verify Gatekeeper assessment
xcrun stapler staple dist/GreenSwitch.app
spctl --assess --type execute --verbose=4 dist/GreenSwitch.app
```

At that point, the elevated helper launch mechanism can also migrate from `osascript` + `/Library/PrivilegedHelperTools` atomic installation to macOS `SMAppService` with designated-requirement signature validation (tracked as technical debt).
