#!/usr/bin/env bash
set -euo pipefail

# Yeşil Anahtar — Apple Silicon (aarch64-apple-darwin) Release Paketleme ve SHA-256 Betiği
#
# Kullanım (ücretsiz yerel / ad-hoc derleme):
#   ./scripts/package-macos-arm64.sh
#
# İleride Apple Developer ID sertifikası alındığında:
#   APPLE_SIGNING_IDENTITY="Developer ID Application: Ad Soyad (TEAMID)" ./scripts/package-macos-arm64.sh

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="0.1.0"
TARGET="aarch64-apple-darwin"
DIST_DIR="$ROOT_DIR/dist"
APP_BUNDLE="$DIST_DIR/YesilAnahtar.app"
ZIP_PATH="$DIST_DIR/YesilAnahtar-${VERSION}-${TARGET}.zip"
SHA_FILE="$DIST_DIR/SHA256SUMS.txt"

CARGO_FLAGS=()
if [[ "${CARGO_OFFLINE:-0}" == "1" ]]; then
  CARGO_FLAGS+=(--offline)
fi

echo "==> [1/6] Katı Clippy güvenlik/kalite denetimi çalıştırılıyor..."
cargo clippy "${CARGO_FLAGS[@]}" --all-targets -- -D warnings

echo "==> [2/6] Apple Silicon (${TARGET}) Release derlemesi başlatılıyor..."
cargo build "${CARGO_FLAGS[@]}" --release --target "$TARGET" \
  -p green-switch-app \
  -p green-switch-helper \
  -p green-switch-diag \
  -p green-switch-guard-cli

RELEASE_BIN_DIR="$ROOT_DIR/target/${TARGET}/release"

echo "==> [3/6] Bağımsız YesilAnahtar.app paketi oluşturuluyor..."
rm -rf "$APP_BUNDLE" "$ZIP_PATH" "$SHA_FILE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$RELEASE_BIN_DIR/yesil-anahtar" "$APP_BUNDLE/Contents/MacOS/yesil-anahtar"
cp "$RELEASE_BIN_DIR/green-switch-helper" "$APP_BUNDLE/Contents/MacOS/green-switch-helper"
chmod 755 "$APP_BUNDLE/Contents/MacOS/yesil-anahtar" "$APP_BUNDLE/Contents/MacOS/green-switch-helper"

cp "$ROOT_DIR/apps/yesil-anahtar/src-tauri/icons/icon.icns" "$APP_BUNDLE/Contents/Resources/icon.icns"
cp "$ROOT_DIR/LICENSE" "$APP_BUNDLE/Contents/Resources/LICENSE"
cp "$ROOT_DIR/THIRD_PARTY_LICENSES.md" "$APP_BUNDLE/Contents/Resources/THIRD_PARTY_LICENSES.md"

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>tr</string>
  <key>CFBundleDisplayName</key>
  <string>Yeşil Anahtar</string>
  <key>CFBundleExecutable</key>
  <string>yesil-anahtar</string>
  <key>CFBundleIconFile</key>
  <string>icon</string>
  <key>CFBundleIdentifier</key>
  <string>tr.yesilanahtar</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Yeşil Anahtar</string>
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

echo "==> [4/6] Kod imzalama uygulanıyor..."
if [[ -n "${APPLE_SIGNING_IDENTITY:-}" ]]; then
  echo "    Developer ID imzası kullanılıyor: $APPLE_SIGNING_IDENTITY"
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" \
    "$APP_BUNDLE/Contents/MacOS/green-switch-helper"
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" \
    "$APP_BUNDLE/Contents/MacOS/yesil-anahtar"
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" \
    "$APP_BUNDLE"
else
  echo "    Ücretsiz yerel ad-hoc imza (codesign --sign -) uygulanıyor..."
  codesign --force --deep --sign - "$APP_BUNDLE"
fi

codesign --verify --deep --strict "$APP_BUNDLE"

echo "==> [5/6] Dağıtım arşivi (.zip) oluşturuluyor..."
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

echo "==> [6/6] SHA-256 doğrulama özetleri üretiliyor..."
{
  shasum -a 256 "$ZIP_PATH" | sed "s|$DIST_DIR/||"
  shasum -a 256 "$APP_BUNDLE/Contents/MacOS/yesil-anahtar" | sed "s|$DIST_DIR/||"
  shasum -a 256 "$APP_BUNDLE/Contents/MacOS/green-switch-helper" | sed "s|$DIST_DIR/||"
  shasum -a 256 "$RELEASE_BIN_DIR/green-switch-diag" | sed "s|$RELEASE_BIN_DIR/|cli/|"
  shasum -a 256 "$RELEASE_BIN_DIR/green-switch-guard" | sed "s|$RELEASE_BIN_DIR/|cli/|"
} > "$SHA_FILE"

echo ""
echo "================================================================"
echo "  PAKETLEME TAMAMLANDI"
echo "================================================================"
echo "Uygulama Paketi : $APP_BUNDLE"
echo "Arşiv (.zip)    : $ZIP_PATH"
echo "SHA-256 Listesi : $SHA_FILE"
echo ""
cat "$SHA_FILE"
