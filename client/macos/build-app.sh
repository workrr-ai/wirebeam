#!/bin/sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CLIENT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$(mktemp -d)"
trap 'rm -rf "$OUT_DIR"' EXIT
APP_DIR="$OUT_DIR/Wirebeam.app"
DMG_STAGE="$OUT_DIR/dmg-stage"

IS_DEV=0
ARCH="aarch64"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dev) IS_DEV=1 ;;
    --arch) ARCH="${2:-aarch64}"; shift ;;
    --arch=*) ARCH="${1#--arch=}" ;;
  esac
  shift
done
if [ "${WIREBEAM_CHANNEL:-}" = "dev" ]; then
  IS_DEV=1
fi

case "$ARCH" in
  arm64|aarch64)
    RUST_TARGET="aarch64-apple-darwin"
    SWIFT_TARGET="arm64-apple-macos14.0"
    ;;
  x86_64|amd64)
    RUST_TARGET="x86_64-apple-darwin"
    SWIFT_TARGET="x86_64-apple-macos14.0"
    ;;
  *)
    echo "Unsupported macOS arch: $ARCH (expected arm64 or x86_64)" >&2
    exit 1
    ;;
esac

if [ "$IS_DEV" -eq 1 ]; then
  PREFIX="dev-"
  SWIFT_FLAGS="-D WIREBEAM_DEV"
  VOL_NAME="Wirebeam Dev"
else
  PREFIX=""
  SWIFT_FLAGS=""
  VOL_NAME="Wirebeam"
fi

echo "1) Building Rust release binaries (channel: ${PREFIX:-prod}, target: ${RUST_TARGET})..."
cargo build --release --manifest-path "$CLIENT_DIR/Cargo.toml" --target "$RUST_TARGET" --bin wirebeam --bin wirebeam-daemon

echo "2) Assembling Wirebeam.app bundle..."
rm -rf "$APP_DIR" "$DMG_STAGE"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cp "$SCRIPT_DIR/Info.plist" "$APP_DIR/Contents/Info.plist"
cp "$SCRIPT_DIR/AppIcon.icns" "$APP_DIR/Contents/Resources/AppIcon.icns"
BUILD_ID="$(git -C "$CLIENT_DIR/.." rev-parse --short HEAD 2>/dev/null || date -u +%Y%m%d%H%M)"
APP_VERSION="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ { print $2; exit }' "$CLIENT_DIR/Cargo.toml")"
if [ -n "$APP_VERSION" ]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $APP_VERSION" "$APP_DIR/Contents/Info.plist"
fi
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $BUILD_ID" "$APP_DIR/Contents/Info.plist"
if [ -n "${WIREBEAM_RELEASE_PUBKEY:-}" ]; then
  /usr/libexec/PlistBuddy -c "Add :WirebeamReleasePubkey string $WIREBEAM_RELEASE_PUBKEY" "$APP_DIR/Contents/Info.plist" 2>/dev/null \
    || /usr/libexec/PlistBuddy -c "Set :WirebeamReleasePubkey $WIREBEAM_RELEASE_PUBKEY" "$APP_DIR/Contents/Info.plist"
fi
# Rename CLI inside bundle to `wirebeam-cli` to avoid case-insensitive APFS collision with `Wirebeam` GUI binary.
cp "$CLIENT_DIR/target/$RUST_TARGET/release/wirebeam" "$APP_DIR/Contents/MacOS/wirebeam-cli"
cp "$CLIENT_DIR/target/$RUST_TARGET/release/wirebeam-daemon" "$APP_DIR/Contents/MacOS/wirebeam-daemon"

echo "3) Compiling native Swift menu bar app (${SWIFT_TARGET})..."
# shellcheck disable=SC2086
swiftc -O -target "$SWIFT_TARGET" $SWIFT_FLAGS \
  -framework AppKit \
  -framework SwiftUI \
  -framework CryptoKit \
  "$SCRIPT_DIR/Sources/main.swift" \
  -o "$APP_DIR/Contents/MacOS/Wirebeam"

chmod +x "$APP_DIR/Contents/MacOS/Wirebeam" "$APP_DIR/Contents/MacOS/wirebeam-cli" "$APP_DIR/Contents/MacOS/wirebeam-daemon"

test -x "$APP_DIR/Contents/MacOS/Wirebeam"
test -x "$APP_DIR/Contents/MacOS/wirebeam-cli"
test -x "$APP_DIR/Contents/MacOS/wirebeam-daemon"
ls -la "$APP_DIR/Contents/MacOS/"

echo "4) Ad-hoc signing Wirebeam.app..."
codesign --force --deep --sign - "$APP_DIR"

echo "5) Packaging tarball and DMG..."
mkdir -p "$DMG_STAGE"
cp -R "$APP_DIR" "$DMG_STAGE/Wirebeam.app"
ln -s /Applications "$DMG_STAGE/Applications"

TAR_PATH="/tmp/${PREFIX}wirebeam-${RUST_TARGET}.tar.gz"
SHA_PATH="/tmp/${PREFIX}wirebeam-${RUST_TARGET}.sha256"
DMG_PATH="/tmp/${PREFIX}Wirebeam-${RUST_TARGET}.dmg"

tar -czf "$TAR_PATH" \
  -C "$OUT_DIR" Wirebeam.app \
  -C "$CLIENT_DIR/target/$RUST_TARGET/release" wirebeam wirebeam-daemon
shasum -a 256 "$TAR_PATH" > "$SHA_PATH"

rm -f "$DMG_PATH"
hdiutil create -volname "$VOL_NAME" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH"

ls -lh "$TAR_PATH" "$DMG_PATH"
