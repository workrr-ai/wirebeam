#!/bin/sh
set -eu

export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CLIENT_DIR="$REPO_ROOT/client"
OUT_DIR="$REPO_ROOT/mobile/android/app/src/main/jniLibs"

export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_ROOT:-}}}"
if [ -z "${ANDROID_HOME:-}" ] && [ -d "$HOME/Library/Android/sdk" ]; then
  export ANDROID_HOME="$HOME/Library/Android/sdk"
fi
if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/ndk" ]; then
  LATEST_NDK="$(ls -1d "$ANDROID_HOME/ndk/"* 2>/dev/null | sort -V | tail -n 1 || true)"
  if [ -n "$LATEST_NDK" ]; then
    export ANDROID_NDK_HOME="$LATEST_NDK"
  fi
fi

if [ -z "${ANDROID_NDK_HOME:-}" ] || [ ! -d "$ANDROID_NDK_HOME" ]; then
  echo "Error: valid Android NDK directory not found." >&2
  echo "  ANDROID_HOME=${ANDROID_HOME:-<unset>}" >&2
  echo "  ANDROID_NDK_HOME=${ANDROID_NDK_HOME:-<unset>}" >&2
  echo "  ANDROID_NDK_LATEST_HOME=${ANDROID_NDK_LATEST_HOME:-<unset>}" >&2
  echo "  ANDROID_NDK_ROOT=${ANDROID_NDK_ROOT:-<unset>}" >&2
  exit 1
fi

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "Installing cargo-ndk..."
  cargo install cargo-ndk --version 4.1.2 --locked
fi

echo "1) Installing Android Rust targets..."
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android

echo "2) Building libwirebeam_ffi.so for arm64-v8a, armeabi-v7a, x86_64 (NDK: ${ANDROID_NDK_HOME:-unset})..."
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

(
  cd "$CLIENT_DIR"
  cargo ndk \
    -t arm64-v8a \
    -t armeabi-v7a \
    -t x86_64 \
    -o "$OUT_DIR" \
    build --release -p wirebeam-ffi
)

echo "Done: $OUT_DIR"
