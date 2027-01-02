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
ARTIFACTS_DIR="${WIREBEAM_OUT_DIR:-}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dev) IS_DEV=1 ;;
    --arch) ARCH="${2:-aarch64}"; shift ;;
    --arch=*) ARCH="${1#--arch=}" ;;
    --out-dir) ARTIFACTS_DIR="${2:-}"; shift ;;
    --out-dir=*) ARTIFACTS_DIR="${1#--out-dir=}" ;;
  esac
  shift
done
if [ "${WIREBEAM_CHANNEL:-}" = "dev" ]; then
  IS_DEV=1
fi

if [ "${RELEASE_BUILD:-0}" = "1" ]; then
  if [ -z "${WIREBEAM_RELEASE_PUBKEY:-}" ]; then
    echo "RELEASE_BUILD=1 requires WIREBEAM_RELEASE_PUBKEY to be set." >&2
    exit 1
  fi
  if [ -z "${CODESIGN_IDENTITY:-}" ]; then
    echo "RELEASE_BUILD=1 requires CODESIGN_IDENTITY to be set." >&2
    exit 1
  fi
fi

if [ -n "$ARTIFACTS_DIR" ]; then
  mkdir -p "$ARTIFACTS_DIR"
else
  ARTIFACTS_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wirebeam-artifacts.XXXXXX")"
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
  BUNDLE_ID="io.wirebeam.app.dev"
  BUNDLE_NAME="Wirebeam Dev"
else
  PREFIX=""
  SWIFT_FLAGS=""
  VOL_NAME="Wirebeam"
  BUNDLE_ID="io.wirebeam.app"
  BUNDLE_NAME="Wirebeam"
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
/usr/libexec/PlistBuddy -c "Set :CFBundleIdentifier $BUNDLE_ID" "$APP_DIR/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleName $BUNDLE_NAME" "$APP_DIR/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleDisplayName $BUNDLE_NAME" "$APP_DIR/Contents/Info.plist"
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
  -framework Security \
  "$SCRIPT_DIR/Sources/main.swift" \
  -o "$APP_DIR/Contents/MacOS/Wirebeam"

chmod +x "$APP_DIR/Contents/MacOS/Wirebeam" "$APP_DIR/Contents/MacOS/wirebeam-cli" "$APP_DIR/Contents/MacOS/wirebeam-daemon"

test -x "$APP_DIR/Contents/MacOS/Wirebeam"
test -x "$APP_DIR/Contents/MacOS/wirebeam-cli"
test -x "$APP_DIR/Contents/MacOS/wirebeam-daemon"
ls -la "$APP_DIR/Contents/MacOS/"

echo "4) Signing Wirebeam.app..."
if [ -n "${CODESIGN_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$APP_DIR/Contents/MacOS/wirebeam-cli"
  codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$APP_DIR/Contents/MacOS/wirebeam-daemon"
  codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$APP_DIR/Contents/MacOS/Wirebeam"
  codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$APP_DIR"
  codesign --verify --strict --deep "$APP_DIR"
else
  codesign --force --sign - "$APP_DIR/Contents/MacOS/wirebeam-cli"
  codesign --force --sign - "$APP_DIR/Contents/MacOS/wirebeam-daemon"
  codesign --force --sign - "$APP_DIR/Contents/MacOS/Wirebeam"
  codesign --force --sign - "$APP_DIR"
fi

submit_notary() {
  _target="$1"
  if [ -n "${NOTARY_KEYCHAIN_PROFILE:-}" ]; then
    xcrun notarytool submit "$_target" --keychain-profile "$NOTARY_KEYCHAIN_PROFILE" --wait
  elif [ -n "${NOTARY_KEY_PATH:-}" ] && [ -n "${NOTARY_KEY_ID:-}" ] && [ -n "${NOTARY_ISSUER_ID:-}" ]; then
    xcrun notarytool submit "$_target" \
      --key "$NOTARY_KEY_PATH" \
      --key-id "$NOTARY_KEY_ID" \
      --issuer "$NOTARY_ISSUER_ID" \
      --wait
  elif [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_PASSWORD:-}" ]; then
    xcrun notarytool submit "$_target" \
      --apple-id "$APPLE_ID" \
      --team-id "$APPLE_TEAM_ID" \
      --password "$APPLE_APP_PASSWORD" \
      --wait
  else
    return 1
  fi
}

SHOULD_NOTARIZE=0
if [ -n "${CODESIGN_IDENTITY:-}" ]; then
  if [ -n "${NOTARY_KEYCHAIN_PROFILE:-}" ] \
    || { [ -n "${NOTARY_KEY_PATH:-}" ] && [ -n "${NOTARY_KEY_ID:-}" ] && [ -n "${NOTARY_ISSUER_ID:-}" ]; } \
    || { [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_PASSWORD:-}" ]; }; then
    SHOULD_NOTARIZE=1
  fi
fi

if [ "$SHOULD_NOTARIZE" -eq 1 ]; then
  echo "4b) Notarizing and stapling Wirebeam.app..."
  APP_ZIP="$OUT_DIR/Wirebeam.zip"
  ditto -c -k --keepParent "$APP_DIR" "$APP_ZIP"
  submit_notary "$APP_ZIP"
  xcrun stapler staple "$APP_DIR"
fi

echo "5) Packaging tarball and DMG into $ARTIFACTS_DIR..."
mkdir -p "$DMG_STAGE"
cp -R "$APP_DIR" "$DMG_STAGE/Wirebeam.app"
ln -s /Applications "$DMG_STAGE/Applications"

CLI_STAGE="$OUT_DIR/cli-stage"
mkdir -p "$CLI_STAGE"
cp "$CLIENT_DIR/target/$RUST_TARGET/release/wirebeam" "$CLI_STAGE/wirebeam"
cp "$CLIENT_DIR/target/$RUST_TARGET/release/wirebeam-daemon" "$CLI_STAGE/wirebeam-daemon"
chmod +x "$CLI_STAGE/wirebeam" "$CLI_STAGE/wirebeam-daemon"
if [ -n "${CODESIGN_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$CLI_STAGE/wirebeam"
  codesign --force --options runtime --timestamp --sign "$CODESIGN_IDENTITY" "$CLI_STAGE/wirebeam-daemon"
  codesign --verify --strict "$CLI_STAGE/wirebeam" "$CLI_STAGE/wirebeam-daemon"
else
  codesign --force --sign - "$CLI_STAGE/wirebeam"
  codesign --force --sign - "$CLI_STAGE/wirebeam-daemon"
fi

TAR_PATH="$ARTIFACTS_DIR/${PREFIX}wirebeam-${RUST_TARGET}.tar.gz"
SHA_PATH="$ARTIFACTS_DIR/${PREFIX}wirebeam-${RUST_TARGET}.sha256"
DMG_PATH="$ARTIFACTS_DIR/${PREFIX}Wirebeam-${RUST_TARGET}.dmg"

tar -czf "$TAR_PATH" \
  -C "$OUT_DIR" Wirebeam.app \
  -C "$CLI_STAGE" wirebeam wirebeam-daemon
shasum -a 256 "$TAR_PATH" > "$SHA_PATH"

TMP_DMG="$OUT_DIR/${PREFIX}Wirebeam-${RUST_TARGET}.dmg"
hdiutil create -volname "$VOL_NAME" -srcfolder "$DMG_STAGE" -format UDZO "$TMP_DMG"
mv -f "$TMP_DMG" "$DMG_PATH"

if [ "$SHOULD_NOTARIZE" -eq 1 ]; then
  echo "5b) Notarizing and stapling DMG..."
  submit_notary "$DMG_PATH"
  xcrun stapler staple "$DMG_PATH"
fi

ls -lh "$TAR_PATH" "$SHA_PATH" "$DMG_PATH"
