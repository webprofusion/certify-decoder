#!/usr/bin/env bash
set -euo pipefail

# Build and package Certify Decoder for Linux x86_64 (.deb and .tar.gz).
#
# Usage:
#   ./installer/linux/build-linux.sh [--version 0.2.0] [--output-dir target/installer] [--bin path]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

VERSION=""
OUTPUT_DIR="$REPO_ROOT/target/installer"
BIN_PATH=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
        --bin) BIN_PATH="$2"; shift 2 ;;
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

if [[ -z "$BIN_PATH" ]]; then
    echo "==> Building Certify Decoder v${VERSION} (linux x86_64 release)..."
    (cd "$REPO_ROOT" && CERTIFY_APP_VERSION="$VERSION" cargo build --release --locked --target x86_64-unknown-linux-gnu)
    BIN_PATH="$REPO_ROOT/target/x86_64-unknown-linux-gnu/release/certify-decoder"
fi

if [[ ! -f "$BIN_PATH" ]]; then
    echo "Linux binary not found at $BIN_PATH" >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

# 1. Portable .tar.gz archive
TAR_STAGE="$WORK_DIR/certify-decoder-${VERSION}-linux-x64"
mkdir -p "$TAR_STAGE"
cp "$BIN_PATH" "$TAR_STAGE/certify-decoder"
chmod +x "$TAR_STAGE/certify-decoder"
cp "$SCRIPT_DIR/certify-decoder.desktop" "$TAR_STAGE/certify-decoder.desktop"
cp "$REPO_ROOT/assets/certify-decoder-1024.png" "$TAR_STAGE/certify-decoder.png"
cp "$REPO_ROOT/LICENSE" "$TAR_STAGE/LICENSE"
cp "$REPO_ROOT/README.md" "$TAR_STAGE/README.md"

TAR_OUT="$OUTPUT_DIR/certify-decoder-${VERSION}-linux-x64.tar.gz"
tar -C "$WORK_DIR" -czf "$TAR_OUT" "certify-decoder-${VERSION}-linux-x64"
echo "==> Created tarball: $TAR_OUT"

# 2. Debian / Ubuntu .deb package (if dpkg-deb is available)
if command -v dpkg-deb >/dev/null 2>&1; then
    DEB_VERSION="${VERSION//-/\~}"
    DEB_ROOT="$WORK_DIR/deb"
    mkdir -p \
        "$DEB_ROOT/DEBIAN" \
        "$DEB_ROOT/usr/bin" \
        "$DEB_ROOT/usr/share/applications" \
        "$DEB_ROOT/usr/share/icons/hicolor/1024x1024/apps" \
        "$DEB_ROOT/usr/share/doc/certify-decoder"

    cp "$BIN_PATH" "$DEB_ROOT/usr/bin/certify-decoder"
    chmod 0755 "$DEB_ROOT/usr/bin/certify-decoder"
    cp "$SCRIPT_DIR/certify-decoder.desktop" "$DEB_ROOT/usr/share/applications/certify-decoder.desktop"
    chmod 0644 "$DEB_ROOT/usr/share/applications/certify-decoder.desktop"
    cp "$REPO_ROOT/assets/certify-decoder-1024.png" "$DEB_ROOT/usr/share/icons/hicolor/1024x1024/apps/certify-decoder.png"
    chmod 0644 "$DEB_ROOT/usr/share/icons/hicolor/1024x1024/apps/certify-decoder.png"
    cp "$REPO_ROOT/LICENSE" "$DEB_ROOT/usr/share/doc/certify-decoder/copyright"
    chmod 0644 "$DEB_ROOT/usr/share/doc/certify-decoder/copyright"

    INSTALLED_KB="$(du -sk "$DEB_ROOT/usr" | cut -f1)"
    cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: certify-decoder
Version: ${DEB_VERSION}
Section: utils
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_KB}
Maintainer: Webprofusion Pty Ltd <support@webprofusion.com>
Homepage: https://github.com/webprofusion/certify-decoder
Depends: libc6, libgcc-s1, libxkbcommon0
Recommends: libvulkan1
Description: Native Rust PKI certificate, key, and PFX decoder
 GPU-rendered desktop inspector for PEM, CRT, CER, DER, PFX/PKCS#12,
 CSR, CRL, PKCS#7/CMS, and OpenSSH files with pure-Rust cryptographic
 chain verification and ASN.1 tree inspection.
EOF

    cat > "$DEB_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
EOF
    chmod 0755 "$DEB_ROOT/DEBIAN/postinst"

    DEB_OUT="$OUTPUT_DIR/certify-decoder_${VERSION}_amd64.deb"
    dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DEB_OUT"
    echo "==> Created Debian package: $DEB_OUT"
fi

ls -lh "$OUTPUT_DIR"
