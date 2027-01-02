#!/bin/sh
set -eu

JOIN_TOKEN="${1:-}"
BASE_URL="${WIREBEAM_DOWNLOAD_URL:-https://wirebeam.io/releases}"

validate_url() {
  _url="$1"
  _name="$2"
  case "$_url" in
    https://*) return 0 ;;
    http://localhost|http://localhost[:/]*|http://127.0.0.1|http://127.0.0.1[:/]*|http://\[::1\]|http://\[::1\][:/]*) return 0 ;;
    http://*)
      if [ "${WIREBEAM_ALLOW_HTTP:-0}" = "1" ]; then
        return 0
      fi
      echo "Error: ${_name} must use https:// (got ${_url}). Set WIREBEAM_ALLOW_HTTP=1 to override." >&2
      exit 1
      ;;
    *)
      echo "Error: ${_name} must use https:// (got ${_url})." >&2
      exit 1
      ;;
  esac
}

validate_url "$BASE_URL" "WIREBEAM_DOWNLOAD_URL"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  arm64|aarch64) ARCH="aarch64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

case "$OS" in
  darwin) TARGET="${ARCH}-apple-darwin" ;;
  linux) TARGET="${ARCH}-unknown-linux-gnu" ;;
  *) echo "Unsupported OS: $OS (see https://wirebeam.io/docs)" >&2; exit 1 ;;
esac

INSTALL_DIR="${WIREBEAM_INSTALL_DIR:-/usr/local/bin}"
ARCHIVE="wirebeam-${TARGET}.tar.gz"
SHA_FILE="wirebeam-${TARGET}.sha256"
URL="${BASE_URL}/${ARCHIVE}"
SHA_URL="${BASE_URL}/${SHA_FILE}"

echo "Installing Wirebeam for ${TARGET}..."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if ! curl -fsSL "$URL" -o "$TMP/wirebeam.tar.gz"; then
  echo "No prebuilt archive available yet for ${TARGET} at ${URL}." >&2
  exit 1
fi
if ! curl -fsSL "$SHA_URL" -o "$TMP/wirebeam.sha256"; then
  echo "Failed to download checksum file ${SHA_URL}; aborting for safety." >&2
  exit 1
fi
EXPECTED_HASH="$(awk '{print $1}' "$TMP/wirebeam.sha256" | tr '[:upper:]' '[:lower:]')"
if [ "${#EXPECTED_HASH}" -ne 64 ]; then
  echo "Invalid SHA-256 checksum format in ${SHA_URL}; aborting." >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_HASH="$(sha256sum "$TMP/wirebeam.tar.gz" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
else
  ACTUAL_HASH="$(shasum -a 256 "$TMP/wirebeam.tar.gz" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
fi
if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
  echo "SHA-256 checksum mismatch! Expected ${EXPECTED_HASH}, got ${ACTUAL_HASH}." >&2
  exit 1
fi
echo "SHA-256 checksum verified."
tar -xzf "$TMP/wirebeam.tar.gz" -C "$TMP"

if [ -d "$INSTALL_DIR" ] && [ -w "$INSTALL_DIR" ]; then
  install -m 0755 "$TMP/wirebeam" "$INSTALL_DIR/wirebeam"
  install -m 0755 "$TMP/wirebeam-daemon" "$INSTALL_DIR/wirebeam-daemon"
elif [ ! -d "$INSTALL_DIR" ] && mkdir -p "$INSTALL_DIR" 2>/dev/null; then
  install -m 0755 "$TMP/wirebeam" "$INSTALL_DIR/wirebeam"
  install -m 0755 "$TMP/wirebeam-daemon" "$INSTALL_DIR/wirebeam-daemon"
else
  sudo mkdir -p "$INSTALL_DIR"
  sudo install -m 0755 "$TMP/wirebeam" "$INSTALL_DIR/wirebeam"
  sudo install -m 0755 "$TMP/wirebeam-daemon" "$INSTALL_DIR/wirebeam-daemon"
fi

if [ "$OS" = "darwin" ] && [ -d "$TMP/Wirebeam.app" ]; then
  APPS_DIR="${WIREBEAM_APPS_DIR:-/Applications}"
  pkill -x Wirebeam 2>/dev/null || true
  rm -rf "$APPS_DIR/Wirebeam.app" 2>/dev/null || sudo rm -rf "$APPS_DIR/Wirebeam.app"
  cp -R "$TMP/Wirebeam.app" "$APPS_DIR/Wirebeam.app" 2>/dev/null || sudo cp -R "$TMP/Wirebeam.app" "$APPS_DIR/Wirebeam.app"
  echo "Installed Wirebeam.app to ${APPS_DIR}/Wirebeam.app."

  # Install privileged LaunchDaemon on macOS (same model as Tailscale standalone)
  DAEMON_BIN="${APPS_DIR}/Wirebeam.app/Contents/MacOS/wirebeam-daemon"
  if [ ! -x "$DAEMON_BIN" ]; then
    DAEMON_BIN="${INSTALL_DIR}/wirebeam-daemon"
  fi
  PLIST_PATH="/Library/LaunchDaemons/io.wirebeam.daemon.plist"
  CFG_DIR="$HOME/.config/wirebeam"
  mkdir -p "$CFG_DIR"
  RUN_SUDO=""
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    RUN_SUDO="sudo"
  fi
  $RUN_SUDO chown -R root:wheel "$APPS_DIR/Wirebeam.app" 2>/dev/null || true
  $RUN_SUDO chown root:wheel "$INSTALL_DIR/wirebeam-daemon" 2>/dev/null || true
  $RUN_SUDO mkdir -p /var/run/wirebeam
  $RUN_SUDO chown root:wheel /var/run/wirebeam
  $RUN_SUDO chmod 755 /var/run/wirebeam
  $RUN_SUDO pkill -x wirebeam-daemon 2>/dev/null || true
  $RUN_SUDO rm -f /var/run/wirebeam/daemon.sock /tmp/wirebeam-daemon.sock
  cat << PLIST | $RUN_SUDO tee "$PLIST_PATH" >/dev/null
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key><string>io.wirebeam.daemon</string>
    <key>ProgramArguments</key><array><string>${DAEMON_BIN}</string></array>
    <key>EnvironmentVariables</key>
    <dict>
      <key>WIREBEAM_CONFIG_DIR</key><string>${CFG_DIR}</string>
      <key>WIREBEAM_SOCKET</key><string>/var/run/wirebeam/daemon.sock</string>
    </dict>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>StandardOutPath</key><string>/var/log/wirebeam-daemon.log</string>
    <key>StandardErrorPath</key><string>/var/log/wirebeam-daemon.err</string>
  </dict>
</plist>
PLIST
  $RUN_SUDO chown root:wheel "$PLIST_PATH"
  $RUN_SUDO chmod 644 "$PLIST_PATH"
  $RUN_SUDO launchctl bootout system/io.wirebeam.daemon 2>/dev/null || true
  $RUN_SUDO launchctl bootstrap system "$PLIST_PATH" || true
  echo "Enabled and started root io.wirebeam.daemon LaunchDaemon."

  if [ -z "${WIREBEAM_NO_OPEN:-}" ]; then
    open "$APPS_DIR/Wirebeam.app" || true
  fi
fi

# On Linux with systemd, automatically install and start wirebeam-daemon
if [ "$OS" = "linux" ] && command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  RUN_SUDO=""
  if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    RUN_SUDO="sudo"
  fi
  $RUN_SUDO mkdir -p /var/lib/wirebeam
  cat << 'UNIT' | $RUN_SUDO tee /etc/systemd/system/wirebeam-daemon.service >/dev/null
[Unit]
Description=Wirebeam Mesh VPN Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=WIREBEAM_CONFIG_DIR=/var/lib/wirebeam
ExecStart=/usr/local/bin/wirebeam-daemon
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=true
ProtectSystem=strict
RuntimeDirectory=wirebeam
RuntimeDirectoryMode=0755
ReadWritePaths=/var/run/wirebeam /var/lib/wirebeam

[Install]
WantedBy=multi-user.target
UNIT
  $RUN_SUDO systemctl daemon-reload
  $RUN_SUDO systemctl enable --now wirebeam-daemon
  echo "Enabled and started wirebeam-daemon via systemd."
fi

echo "Installed wirebeam and wirebeam-daemon to ${INSTALL_DIR}."

case "$JOIN_TOKEN" in
  wb_join_*)
    echo "Joining network automatically..."
    "$INSTALL_DIR/wirebeam" up --key "$JOIN_TOKEN"
    ;;
  *)
    echo "Next step: run 'wirebeam up' (or 'wirebeam up --key <wb_join_...>')"
    ;;
esac
