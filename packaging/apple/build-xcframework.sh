#!/bin/sh
set -eu

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CLIENT_DIR="$REPO_ROOT/client"
INCLUDE_DIR="$CLIENT_DIR/crates/wirebeam-ffi/include"
OUT_DIR="$SCRIPT_DIR/build"
XCFRAMEWORK_PATH="$OUT_DIR/WirebeamFFI.xcframework"

TARGETS="aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin x86_64-apple-darwin"

echo "1) Installing Rust Apple targets (if missing)..."
for t in $TARGETS; do
  rustup target add "$t"
done

echo "2) Building libwirebeam_ffi.a for Apple targets..."
for t in $TARGETS; do
  cargo build --release --manifest-path "$CLIENT_DIR/Cargo.toml" -p wirebeam-ffi --target "$t"
done

echo "3) Creating universal macOS static library..."
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/macos-universal"
lipo -create \
  "$CLIENT_DIR/target/aarch64-apple-darwin/release/libwirebeam_ffi.a" \
  "$CLIENT_DIR/target/x86_64-apple-darwin/release/libwirebeam_ffi.a" \
  -output "$OUT_DIR/macos-universal/libwirebeam_ffi.a"

echo "4) Packaging WirebeamFFI.xcframework..."
xcodebuild -create-xcframework \
  -library "$CLIENT_DIR/target/aarch64-apple-ios/release/libwirebeam_ffi.a" \
  -headers "$INCLUDE_DIR" \
  -library "$CLIENT_DIR/target/aarch64-apple-ios-sim/release/libwirebeam_ffi.a" \
  -headers "$INCLUDE_DIR" \
  -library "$OUT_DIR/macos-universal/libwirebeam_ffi.a" \
  -headers "$INCLUDE_DIR" \
  -output "$XCFRAMEWORK_PATH"

echo "Done: $XCFRAMEWORK_PATH"
