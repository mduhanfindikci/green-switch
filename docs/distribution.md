# Build, Signing & Distribution Guide (macOS Apple Silicon)

Green Switch is designed so individual developers and privacy-conscious users can build, audit, and run it on Apple Silicon Macs without requiring a paid Apple Developer Program (\$99/year) membership.

---

## Option A — Reproducible Build from Source (Recommended, Free)

Requires only Rust (`aarch64-apple-darwin`) on macOS 13+ (no Node.js or Xcode project required):

```zsh
git clone https://github.com/mduhanfindikci/green-switch.git
cd green-switch
./scripts/package-macos-arm64.sh
```

The script automatically:
1. Runs `cargo clippy --all-targets -- -D warnings`,
2. Compiles optimized Apple Silicon Release binaries (`opt-level = 3`, Thin LTO, stripped symbols),
3. Packages self-contained **`dist/GreenSwitch.app`** (`green-switch`, `green-switch-helper`, `icon.icns`, `LICENSE`, `THIRD_PARTY_LICENSES.md`),
4. Applies and verifies a local ad-hoc signature (`codesign --verify --deep --strict`),
5. Creates **`dist/GreenSwitch-0.1.0-aarch64-apple-darwin.zip`** (~4 MB) and **`dist/SHA256SUMS.txt`**.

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

## Option C — Apple Developer ID Signing & Notarization (Optional Future Path)

Whenever you decide to add an Apple Developer ID certificate, no architectural or code changes are required:

```zsh
# 1. Build and sign with Hardened Runtime + secure timestamp
APPLE_SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
  ./scripts/package-macos-arm64.sh

# 2. Submit to Apple Notary Service
xcrun notarytool submit dist/GreenSwitch-0.1.0-aarch64-apple-darwin.zip \
  --keychain-profile "green-switch-notary" \
  --wait

# 3. Staple notarization ticket and verify Gatekeeper assessment
xcrun stapler staple dist/GreenSwitch.app
spctl --assess --type execute --verbose=4 dist/GreenSwitch.app
```
