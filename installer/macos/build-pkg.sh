#!/usr/bin/env bash
set -euo pipefail

# Build a macOS Universal (Apple Silicon + Intel) .app bundle and signed/unsigned .pkg installer.
#
# Usage:
#   ./installer/macos/build-pkg.sh [--version 0.2.0] [--output-dir target/installer]
#                                  [--arm64-bin path] [--x86_64-bin path]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

VERSION=""
OUTPUT_DIR="$REPO_ROOT/target/installer"
ARM64_BIN=""
X86_64_BIN=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
        --arm64-bin) ARM64_BIN="$2"; shift 2 ;;
        --x86_64-bin) X86_64_BIN="$2"; shift 2 ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done

if [[ -z "$VERSION" ]]; then
    VERSION="$(sed -nE 's/^[[:space:]]*version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$REPO_ROOT/Cargo.toml" | head -n1)"
fi
VERSION="${VERSION#v}"
if [[ -z "$VERSION" ]]; then
    echo "Unable to determine application version." >&2
    exit 1
fi

echo "==> Building Certify Decoder v${VERSION} macOS Universal Installer"

if [[ -z "$ARM64_BIN" ]]; then
    echo "==> Compiling aarch64-apple-darwin..."
    rustup target add aarch64-apple-darwin
    (cd "$REPO_ROOT" && CERTIFY_APP_VERSION="$VERSION" cargo build --release --locked --target aarch64-apple-darwin)
    ARM64_BIN="$REPO_ROOT/target/aarch64-apple-darwin/release/certify-decoder"
fi

if [[ -z "$X86_64_BIN" ]]; then
    echo "==> Compiling x86_64-apple-darwin..."
    rustup target add x86_64-apple-darwin
    (cd "$REPO_ROOT" && CERTIFY_APP_VERSION="$VERSION" cargo build --release --locked --target x86_64-apple-darwin)
    X86_64_BIN="$REPO_ROOT/target/x86_64-apple-darwin/release/certify-decoder"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

APP_DIR="$WORK_DIR/Certify Decoder.app"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

echo "==> Creating universal binary via lipo..."
lipo -create "$ARM64_BIN" "$X86_64_BIN" -output "$APP_DIR/Contents/MacOS/certify-decoder"
chmod +x "$APP_DIR/Contents/MacOS/certify-decoder"
lipo -info "$APP_DIR/Contents/MacOS/certify-decoder"

echo "==> Generating AppIcon.icns..."
ICON_PNG="$REPO_ROOT/assets/certify-decoder-1024.png"
ICONSET_DIR="$WORK_DIR/AppIcon.iconset"
mkdir -p "$ICONSET_DIR"
for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" "$ICON_PNG" --out "$ICONSET_DIR/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "$sz2" "$sz2" "$ICON_PNG" --out "$ICONSET_DIR/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET_DIR" -o "$APP_DIR/Contents/Resources/AppIcon.icns"

echo "==> Writing Info.plist..."
sed "s/__VERSION__/${VERSION}/g" "$SCRIPT_DIR/Info.plist.template" > "$APP_DIR/Contents/Info.plist"
printf 'APPL????' > "$APP_DIR/Contents/PkgInfo"

if [[ -n "${MACOS_SIGN_IDENTITY:-}" ]]; then
    echo "==> Signing app bundle with Developer ID: $MACOS_SIGN_IDENTITY"
    codesign --force --deep --options runtime --timestamp --sign "$MACOS_SIGN_IDENTITY" "$APP_DIR"
else
    echo "==> Ad-hoc signing app bundle..."
    codesign --force --deep --sign - "$APP_DIR"
fi

PKG_STAGE="$WORK_DIR/pkg"
RES_DIR="$WORK_DIR/resources"
mkdir -p "$PKG_STAGE" "$RES_DIR" "$OUTPUT_DIR"
cp "$REPO_ROOT/LICENSE" "$RES_DIR/LICENSE"

COMPONENT_PKG="$PKG_STAGE/CertifyDecoderComponent.pkg"
echo "==> Building component package..."
pkgbuild \
    --component "$APP_DIR" \
    --install-location "/Applications" \
    --identifier "com.webprofusion.certify-decoder" \
    --version "$VERSION" \
    "$COMPONENT_PKG"

DIST_XML="$WORK_DIR/distribution.xml"
sed "s/__VERSION__/${VERSION}/g" "$SCRIPT_DIR/distribution.xml.template" > "$DIST_XML"

FINAL_PKG="$OUTPUT_DIR/CertifyDecoder-${VERSION}-macos-universal.pkg"
echo "==> Building universal product archive: $FINAL_PKG"
if [[ -n "${MACOS_INSTALLER_SIGN_IDENTITY:-}" ]]; then
    productbuild \
        --distribution "$DIST_XML" \
        --package-path "$PKG_STAGE" \
        --resources "$RES_DIR" \
        --sign "$MACOS_INSTALLER_SIGN_IDENTITY" \
        "$FINAL_PKG"
else
    productbuild \
        --distribution "$DIST_XML" \
        --package-path "$PKG_STAGE" \
        --resources "$RES_DIR" \
        "$FINAL_PKG"
fi

echo "==> Done: $FINAL_PKG"
ls -lh "$FINAL_PKG"
