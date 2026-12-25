#!/usr/bin/env bash
set -euo pipefail

# Green Switch — Apple Silicon (aarch64-apple-darwin) Release Packaging & SHA-256 Script
#
# Local unsigned / ad-hoc build (free, no Apple Developer Program required):
#   ./scripts/package-macos-arm64.sh
#
# Optional Apple Developer ID signing (if you hold a Developer ID certificate):
#   APPLE_SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)" ./scripts/package-macos-arm64.sh

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="0.1.1"
TARGET="aarch64-apple-darwin"
DIST_DIR="$ROOT_DIR/dist"
APP_BUNDLE="$DIST_DIR/GreenSwitch.app"
ZIP_PATH="$DIST_DIR/GreenSwitch-${VERSION}-${TARGET}.zip"
SHA_FILE="$DIST_DIR/SHA256SUMS.txt"

# Fail immediately if Cargo.toml or tauri.conf.json version diverges from this script.
CARGO_VERSION="$(awk -F'"' '/^version = "/ { print $2; exit }' "$ROOT_DIR/Cargo.toml")"
TAURI_VERSION="$(awk -F'"' '/"version": "/ { print $4; exit }' "$ROOT_DIR/apps/yesil-anahtar/src-tauri/tauri.conf.json")"
if [[ "$CARGO_VERSION" != "$VERSION" || "$TAURI_VERSION" != "$VERSION" ]]; then
  echo "ERROR: Version mismatch! script=${VERSION} Cargo.toml=${CARGO_VERSION} tauri.conf.json=${TAURI_VERSION}" >&2
  exit 1
fi

CARGO_FLAGS=()
if [[ "${CARGO_OFFLINE:-0}" == "1" ]]; then
  CARGO_FLAGS+=(--offline)
fi

echo "==> [1/6] Running strict rustfmt & Clippy security gate..."
cargo fmt -- --check
cargo clippy ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} --all-targets -- -D warnings

echo "==> [2/6] Building Apple Silicon (${TARGET}) Release binaries (v${VERSION})..."
cargo build ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"} --release --target "$TARGET" \
  -p green-switch-app \
  -p green-switch-helper \
  -p green-switch-diag \
  -p green-switch-guard-cli

RELEASE_BIN_DIR="$ROOT_DIR/target/${TARGET}/release"

echo "==> [3/6] Assembling self-contained GreenSwitch.app bundle..."
rm -rf "$DIST_DIR/YesilAnahtar.app" "$DIST_DIR"/YesilAnahtar-*.zip "$APP_BUNDLE" "$ZIP_PATH" "$SHA_FILE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$RELEASE_BIN_DIR/green-switch" "$APP_BUNDLE/Contents/MacOS/green-switch"
cp "$RELEASE_BIN_DIR/green-switch-helper" "$APP_BUNDLE/Contents/MacOS/green-switch-helper"
chmod 755 "$APP_BUNDLE/Contents/MacOS/green-switch" "$APP_BUNDLE/Contents/MacOS/green-switch-helper"

cp "$ROOT_DIR/apps/yesil-anahtar/src-tauri/icons/icon.icns" "$APP_BUNDLE/Contents/Resources/icon.icns"
cp "$ROOT_DIR/LICENSE" "$APP_BUNDLE/Contents/Resources/LICENSE"
cp "$ROOT_DIR/THIRD_PARTY_LICENSES.md" "$APP_BUNDLE/Contents/Resources/THIRD_PARTY_LICENSES.md"

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>Green Switch</string>
  <key>CFBundleExecutable</key>
  <string>green-switch</string>
  <key>CFBundleIconFile</key>
  <string>icon</string>
  <key>CFBundleIdentifier</key>
  <string>com.greenswitch.app</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Green Switch</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.utilities</string>
  <key>LSArchitecturePriority</key>
  <array>
    <string>arm64</string>
  </array>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSHumanReadableCopyright</key>
  <string>Copyright (c) 2026 Muhammet Duhan Fındıkcı (MIT License)</string>
</dict>
</plist>
EOF

plutil -lint "$APP_BUNDLE/Contents/Info.plist"

echo "==> [4/6] Applying code signature..."
SIGNING_STATUS="ad-hoc signed (NOT Developer ID signed, NOT Apple notarized)"
if [[ -n "${APPLE_SIGNING_IDENTITY:-}" ]]; then
  echo "    Signing with Developer ID: $APPLE_SIGNING_IDENTITY"
  SIGNING_STATUS="Developer ID signed ($APPLE_SIGNING_IDENTITY)"
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" \
    "$APP_BUNDLE/Contents/MacOS/green-switch-helper"
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" \
    "$APP_BUNDLE/Contents/MacOS/green-switch"
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" \
    "$APP_BUNDLE"
else
  echo "    Applying local ad-hoc signature (codesign --sign -) — unsigned/unnotarized distribution..."
  codesign --force --deep --sign - "$APP_BUNDLE"
fi

codesign --verify --deep --strict "$APP_BUNDLE"

echo "==> [5/6] Creating distribution archive (.zip)..."
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

echo "==> [6/6] Generating & verifying SHA-256 checksums..."
{
  (cd "$DIST_DIR" && shasum -a 256 "$(basename "$ZIP_PATH")")
  (cd "$DIST_DIR" && shasum -a 256 "GreenSwitch.app/Contents/MacOS/green-switch")
  (cd "$DIST_DIR" && shasum -a 256 "GreenSwitch.app/Contents/MacOS/green-switch-helper")
} > "$SHA_FILE"

(cd "$DIST_DIR" && shasum -a 256 -c "$(basename "$SHA_FILE")")

echo ""
echo "================================================================"
echo "  PACKAGING COMPLETE (v${VERSION})"
echo "================================================================"
echo "App Bundle : $APP_BUNDLE"
echo "Archive    : $ZIP_PATH"
echo "Checksums  : $SHA_FILE"
echo "Signing    : $SIGNING_STATUS"
echo ""
cat "$SHA_FILE"
