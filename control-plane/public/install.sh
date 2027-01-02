#!/bin/sh
set -eu

JOIN_TOKEN="${1:-${WIREBEAM_AUTH_KEY:-}}"
BASE_URL="${WIREBEAM_DOWNLOAD_URL:-https://wirebeam.io/releases}"
BASE_URL="${BASE_URL%/}"

# Embed the base64-encoded raw 32-byte Ed25519 release public key here once published.
# When non-empty (or when WIREBEAM_RELEASE_PUBKEY is provided), Ed25519 verification fails closed.
PINNED_RELEASE_PUBKEY=""
if [ -n "$PINNED_RELEASE_PUBKEY" ]; then
  if [ -n "${WIREBEAM_RELEASE_PUBKEY:-}" ] && [ "${WIREBEAM_ALLOW_CUSTOM_PUBKEY:-0}" != "1" ]; then
    echo "Error: refusing to override pinned release public key without WIREBEAM_ALLOW_CUSTOM_PUBKEY=1." >&2
    exit 1
  fi
  RELEASE_PUBKEY="${WIREBEAM_RELEASE_PUBKEY:-$PINNED_RELEASE_PUBKEY}"
else
  RELEASE_PUBKEY="${WIREBEAM_RELEASE_PUBKEY:-}"
fi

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

curl_secure() {
  _target_url="$1"
  shift
  case "$_target_url" in
    https://*)
      curl --proto '=https' --tlsv1.2 -fsSL "$@" "$_target_url"
      ;;
    *)
      curl -fsSL "$@" "$_target_url"
      ;;
  esac
}

xml_escape() {
  printf '%s' "$1" | sed \
    -e 's/&/\&amp;/g' \
    -e 's/</\&lt;/g' \
    -e 's/>/\&gt;/g' \
    -e 's/"/\&quot;/g' \
    -e "s/'/\&apos;/g"
}

verify_ed25519_sig() {
  _file="$1"
  _sig_url_primary="$2"
  _sig_url_fallback="$3"
  _pubkey_b64="$4"

  if ! command -v openssl >/dev/null 2>&1; then
    echo "Error: openssl is required to verify Ed25519 release signatures." >&2
    exit 1
  fi

  _sig_file="$TMP/release.sig"
  if ! curl_secure "$_sig_url_primary" -o "$_sig_file" 2>/dev/null; then
    if [ -z "$_sig_url_fallback" ] || ! curl_secure "$_sig_url_fallback" -o "$_sig_file" 2>/dev/null; then
      echo "Error: failed to download release signature (${_sig_url_primary}); aborting." >&2
      exit 1
    fi
    _file="$TMP/wirebeam.sha256"
  fi

  # Handle base64-encoded signatures as well as raw 64-byte signatures.
  _sig_len="$(wc -c < "$_sig_file" | tr -d '[:space:]')"
  _sig_bin="$TMP/release.sig.bin"
  if [ "$_sig_len" -eq 64 ]; then
    cp "$_sig_file" "$_sig_bin"
  else
    if ! openssl base64 -d -A -in "$_sig_file" -out "$_sig_bin" 2>/dev/null; then
      if ! tr -d '\r\n' < "$_sig_file" | openssl base64 -d -A -out "$_sig_bin" 2>/dev/null; then
        echo "Error: invalid Ed25519 signature encoding." >&2
        exit 1
      fi
    fi
  fi

  _raw_key="$TMP/release.pub.raw"
  printf '%s' "$_pubkey_b64" | tr -d '\r\n ' | openssl base64 -d -A -out "$_raw_key" 2>/dev/null || {
    echo "Error: invalid base64 WIREBEAM_RELEASE_PUBKEY." >&2
    exit 1
  }
  _key_len="$(wc -c < "$_raw_key" | tr -d '[:space:]')"
  if [ "$_key_len" -ne 32 ]; then
    echo "Error: WIREBEAM_RELEASE_PUBKEY must decode to 32 raw Ed25519 bytes (got ${_key_len})." >&2
    exit 1
  fi

  # Wrap raw 32-byte Ed25519 public key in ASN.1 DER SubjectPublicKeyInfo (RFC 8410).
  _spki_der="$TMP/release.pub.der"
  printf '\060\052\060\005\006\003\053\145\160\003\041\000' > "$_spki_der"
  cat "$_raw_key" >> "$_spki_der"

  if ! openssl pkeyutl -verify -pubin -keyform DER -inkey "$_spki_der" -rawin -in "$_file" -sigfile "$_sig_bin" >/dev/null 2>&1; then
    echo "Error: Ed25519 signature verification failed; aborting installation." >&2
    exit 1
  fi
  echo "Ed25519 signature verified."
}

is_privileged_dir() {
  _dir="$1"
  [ -d "$_dir" ] && [ ! -L "$_dir" ] || return 1
  # Check that the directory is owned by root (uid 0) and not group/other writable.
  _stat="$(ls -ld "$_dir" 2>/dev/null || true)"
  case "$_stat" in
    d????w????*|d???????w?*) return 1 ;;
    d*) ;;
    *) return 1 ;;
  esac
  if [ "$(uname -s)" = "Darwin" ]; then
    _owner_uid="$(stat -f '%u' "$_dir" 2>/dev/null || echo 1)"
  else
    _owner_uid="$(stat -c '%u' "$_dir" 2>/dev/null || echo 1)"
  fi
  [ "$_owner_uid" = "0" ]
}

resolve_invoking_home() {
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    if [ "$(uname -s)" = "Darwin" ] && command -v dscl >/dev/null 2>&1; then
      _h="$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory 2>/dev/null | awk '{$1=""; sub(/^ /, ""); print}')"
      if [ -n "$_h" ]; then
        printf '%s' "$_h"
        return 0
      fi
    elif command -v getent >/dev/null 2>&1; then
      _h="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)"
      if [ -n "$_h" ]; then
        printf '%s' "$_h"
        return 0
      fi
    fi
  fi
  printf '%s' "${HOME:-/var/root}"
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
_nl="$(printf '\n')"
_cr="$(printf '\r')"
case "$INSTALL_DIR" in
  *"$_nl"*|*"$_cr"*)
    echo "Error: invalid control character in WIREBEAM_INSTALL_DIR." >&2
    exit 1
    ;;
esac

ARCHIVE="wirebeam-${TARGET}.tar.gz"
SHA_FILE="wirebeam-${TARGET}.sha256"
URL="${BASE_URL}/${ARCHIVE}"
SHA_URL="${BASE_URL}/${SHA_FILE}"

echo "Installing Wirebeam for ${TARGET}..."
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if ! curl_secure "$URL" -o "$TMP/wirebeam.tar.gz"; then
  echo "No prebuilt archive available yet for ${TARGET} at ${URL}." >&2
  exit 1
fi
if ! curl_secure "$SHA_URL" -o "$TMP/wirebeam.sha256"; then
  echo "Failed to download checksum file ${SHA_URL}; aborting for safety." >&2
  exit 1
fi
EXPECTED_HASH="$(awk '{print $1}' "$TMP/wirebeam.sha256" | tr '[:upper:]' '[:lower:]')"
if [ "${#EXPECTED_HASH}" -ne 64 ]; then
  echo "Invalid SHA-256 checksum format in ${SHA_URL}; aborting." >&2
  exit 1
fi
case "$EXPECTED_HASH" in
  *[!0-9a-f]*)
    echo "Invalid SHA-256 checksum characters in ${SHA_URL}; aborting." >&2
    exit 1
    ;;
esac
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

if [ -n "$RELEASE_PUBKEY" ]; then
  verify_ed25519_sig "$TMP/wirebeam.tar.gz" "${URL}.sig" "${SHA_URL}.sig" "$RELEASE_PUBKEY"
elif [ "${WIREBEAM_REQUIRE_SIGNATURE:-0}" = "1" ]; then
  echo "Error: WIREBEAM_REQUIRE_SIGNATURE=1 requires WIREBEAM_RELEASE_PUBKEY to be configured." >&2
  exit 1
else
  echo "Note: WIREBEAM_RELEASE_PUBKEY not set; relying on HTTPS + SHA-256 verification. Set WIREBEAM_RELEASE_PUBKEY for Ed25519 signature verification."
fi

# Validate archive entries before extracting (reject absolute paths, '..', symlinks, hardlinks, and device nodes).
if ! tar -tvzf "$TMP/wirebeam.tar.gz" > "$TMP/tar.tv"; then
  echo "Error: failed to inspect archive entry types; aborting." >&2
  exit 1
fi
while IFS= read -r _entry; do
  _entry="${_entry#"${_entry%%[![:space:]]*}"}"
  [ -z "$_entry" ] && continue
  case "$_entry" in
    -*|d*) ;;
    *)
      echo "Error: refusing unsafe archive entry type: ${_entry}" >&2
      exit 1
      ;;
  esac
  case "$_entry" in
    *" -> "*|*" link to "*)
      echo "Error: refusing archive link entry: ${_entry}" >&2
      exit 1
      ;;
  esac
done < "$TMP/tar.tv"

if ! tar -tzf "$TMP/wirebeam.tar.gz" > "$TMP/tar.tz"; then
  echo "Error: failed to list archive paths; aborting." >&2
  exit 1
fi
while IFS= read -r _path; do
  [ -z "$_path" ] && continue
  case "$_path" in
    /*|\\*|..|../*|*/..|*/../*|*\\..\\*|..\\*|*\\..)
      echo "Error: refusing unsafe archive path: ${_path}" >&2
      exit 1
      ;;
  esac
done < "$TMP/tar.tz"

tar -xzf "$TMP/wirebeam.tar.gz" -C "$TMP"

RUN_SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  RUN_SUDO="sudo"
fi

if [ -d "$INSTALL_DIR" ] && [ -w "$INSTALL_DIR" ]; then
  install -m 0755 "$TMP/wirebeam" "$INSTALL_DIR/wirebeam"
  install -m 0755 "$TMP/wirebeam-daemon" "$INSTALL_DIR/wirebeam-daemon"
elif [ ! -d "$INSTALL_DIR" ] && mkdir -p "$INSTALL_DIR" 2>/dev/null; then
  install -m 0755 "$TMP/wirebeam" "$INSTALL_DIR/wirebeam"
  install -m 0755 "$TMP/wirebeam-daemon" "$INSTALL_DIR/wirebeam-daemon"
else
  $RUN_SUDO mkdir -p "$INSTALL_DIR"
  $RUN_SUDO install -m 0755 "$TMP/wirebeam" "$INSTALL_DIR/wirebeam"
  $RUN_SUDO install -m 0755 "$TMP/wirebeam-daemon" "$INSTALL_DIR/wirebeam-daemon"
fi

if [ "$OS" = "darwin" ] && [ -d "$TMP/Wirebeam.app" ]; then
  APPS_DIR="${WIREBEAM_APPS_DIR:-/Applications}"
  if [ ! -d "$APPS_DIR" ]; then
    $RUN_SUDO mkdir -p "$APPS_DIR"
    $RUN_SUDO chown root:wheel "$APPS_DIR"
    $RUN_SUDO chmod 0755 "$APPS_DIR"
  fi
  if ! is_privileged_dir "$APPS_DIR"; then
    echo "Error: refusing to install privileged macOS app into user-writable or non-root directory '${APPS_DIR}'." >&2
    exit 1
  fi

  pkill -x Wirebeam 2>/dev/null || true
  $RUN_SUDO rm -rf "$APPS_DIR/Wirebeam.app"
  $RUN_SUDO cp -R "$TMP/Wirebeam.app" "$APPS_DIR/Wirebeam.app"
  $RUN_SUDO chown -R root:wheel "$APPS_DIR/Wirebeam.app"
  $RUN_SUDO chmod -R go-w "$APPS_DIR/Wirebeam.app"
  echo "Installed Wirebeam.app to ${APPS_DIR}/Wirebeam.app."

  # Install privileged LaunchDaemon binary and root-owned config dir under /Library/Application Support/Wirebeam/
  DAEMON_DIR="/Library/Application Support/Wirebeam"
  DAEMON_CFG_DIR="${DAEMON_DIR}/config"
  DAEMON_BIN="${DAEMON_DIR}/wirebeam-daemon"
  $RUN_SUDO install -d -o root -g wheel -m 0755 "$DAEMON_DIR"
  $RUN_SUDO install -d -o root -g wheel -m 0700 "$DAEMON_CFG_DIR"
  if ! is_privileged_dir "$DAEMON_DIR" || ! is_privileged_dir "$DAEMON_CFG_DIR"; then
    echo "Error: privileged daemon directory '${DAEMON_DIR}' is not safely owned by root." >&2
    exit 1
  fi
  $RUN_SUDO install -o root -g wheel -m 0755 "$TMP/wirebeam-daemon" "$DAEMON_BIN"
  if is_privileged_dir "$INSTALL_DIR"; then
    $RUN_SUDO chown root:wheel "$INSTALL_DIR/wirebeam-daemon"
    $RUN_SUDO chmod 0755 "$INSTALL_DIR/wirebeam-daemon"
  fi

  PLIST_PATH="/Library/LaunchDaemons/io.wirebeam.daemon.plist"
  INVOKING_HOME="$(resolve_invoking_home)"
  USER_CFG_DIR="${INVOKING_HOME}/.config/wirebeam"
  # One-time migration from user-owned ~/.config/wirebeam into root-owned 0700 DAEMON_CFG_DIR.
  for _cfg_file in state.json networks.json private.key; do
    _src="${USER_CFG_DIR}/${_cfg_file}"
    _dst="${DAEMON_CFG_DIR}/${_cfg_file}"
    if [ -f "$_src" ] && [ ! -L "$_src" ] && ! $RUN_SUDO test -e "$_dst"; then
      $RUN_SUDO install -o root -g wheel -m 0600 "$_src" "$_dst"
      if [ "$_cfg_file" = "state.json" ] || [ "$_cfg_file" = "networks.json" ]; then
        if command -v osascript >/dev/null 2>&1; then
          _rewritten="$TMP/migrated-${_cfg_file}"
          (umask 077; : > "$_rewritten")
          if WB_CFG_SRC="$_src" WB_CFG_KEY="${DAEMON_CFG_DIR}/private.key" WB_CFG_TYPE="$_cfg_file" \
            /usr/bin/osascript -l JavaScript -e '
              ObjC.import("Foundation");
              const env = $.NSProcessInfo.processInfo.environment;
              const src = ObjC.unwrap(env.objectForKey("WB_CFG_SRC"));
              const keyPath = ObjC.unwrap(env.objectForKey("WB_CFG_KEY"));
              const kind = ObjC.unwrap(env.objectForKey("WB_CFG_TYPE"));
              const raw = $.NSString.stringWithContentsOfFileEncodingError(src, $.NSUTF8StringEncoding, null);
              const obj = JSON.parse(ObjC.unwrap(raw));
              if (kind === "state.json") {
                obj.private_key_path = keyPath;
              } else if (kind === "networks.json") {
                delete obj.user_token;
                if (Array.isArray(obj.networks)) {
                  for (const n of obj.networks) { n.private_key_path = keyPath; }
                }
              }
              JSON.stringify(obj, null, 2);
            ' > "$_rewritten" 2>/dev/null && [ -s "$_rewritten" ]; then
            $RUN_SUDO install -o root -g wheel -m 0600 "$_rewritten" "$_dst"
          fi
          rm -f "$_rewritten"
        fi
      fi
    fi
  done
  $RUN_SUDO install -d -o root -g wheel -m 0755 /var/run/wirebeam
  $RUN_SUDO pkill -x wirebeam-daemon 2>/dev/null || true
  $RUN_SUDO rm -f /var/run/wirebeam/daemon.sock /tmp/wirebeam-daemon.sock

  DAEMON_BIN_XML="$(xml_escape "$DAEMON_BIN")"
  CFG_DIR_XML="$(xml_escape "$DAEMON_CFG_DIR")"
  cat << PLIST > "$TMP/io.wirebeam.daemon.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key><string>io.wirebeam.daemon</string>
    <key>ProgramArguments</key><array><string>${DAEMON_BIN_XML}</string></array>
    <key>EnvironmentVariables</key>
    <dict>
      <key>WIREBEAM_CONFIG_DIR</key><string>${CFG_DIR_XML}</string>
      <key>WIREBEAM_SOCKET</key><string>/var/run/wirebeam/daemon.sock</string>
    </dict>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>StandardOutPath</key><string>/var/log/wirebeam-daemon.log</string>
    <key>StandardErrorPath</key><string>/var/log/wirebeam-daemon.err</string>
  </dict>
</plist>
PLIST
  if command -v plutil >/dev/null 2>&1; then
    plutil -lint "$TMP/io.wirebeam.daemon.plist" >/dev/null
  fi
  $RUN_SUDO install -o root -g wheel -m 0644 "$TMP/io.wirebeam.daemon.plist" "$PLIST_PATH"
  $RUN_SUDO launchctl bootout system/io.wirebeam.daemon 2>/dev/null || true
  $RUN_SUDO launchctl bootstrap system "$PLIST_PATH"
  echo "Enabled and started root io.wirebeam.daemon LaunchDaemon."

  if [ -z "${WIREBEAM_NO_OPEN:-}" ]; then
    open "$APPS_DIR/Wirebeam.app" || true
  fi
fi

# On Linux with systemd, automatically install and start wirebeam-daemon
if [ "$OS" = "linux" ] && command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  case "$INSTALL_DIR" in
    *[[:space:]]*)
      echo "Error: WIREBEAM_INSTALL_DIR must not contain whitespace for systemd ExecStart ('${INSTALL_DIR}')." >&2
      exit 1
      ;;
  esac
  if ! is_privileged_dir "$INSTALL_DIR"; then
    echo "Error: refusing to register systemd unit for user-writable directory '${INSTALL_DIR}'." >&2
    exit 1
  fi
  $RUN_SUDO chown root:root "$INSTALL_DIR/wirebeam-daemon"
  $RUN_SUDO chmod 0755 "$INSTALL_DIR/wirebeam-daemon"

  # Ensure dedicated unprivileged 'wirebeam' system account exists for optional non-root operation.
  if ! id wirebeam >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      $RUN_SUDO useradd --system --no-create-home --shell /usr/sbin/nologin wirebeam 2>/dev/null || true
    elif command -v adduser >/dev/null 2>&1; then
      $RUN_SUDO adduser -S -D -H -s /sbin/nologin wirebeam 2>/dev/null || true
    fi
  fi

  $RUN_SUDO mkdir -p /var/lib/wirebeam
  $RUN_SUDO chmod 0700 /var/lib/wirebeam
  cat << UNIT | $RUN_SUDO tee /etc/systemd/system/wirebeam-daemon.service >/dev/null
[Unit]
Description=Wirebeam Mesh VPN Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# By default this unit runs as root for TUN creation, exit-node iptables NAT, and low-port bindings.
# For optional hardened non-root operation, run `chown -R wirebeam:wirebeam /var/lib/wirebeam`,
# set User=wirebeam / Group=wirebeam, and add CAP_NET_RAW (and CAP_NET_BIND_SERVICE if needed) to AmbientCapabilities.
# See packaging/systemd/wirebeam-daemon.service for details.
Environment=WIREBEAM_CONFIG_DIR=/var/lib/wirebeam
ExecStart=${INSTALL_DIR}/wirebeam-daemon
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictSUIDSGID=true
LockPersonality=true
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
StateDirectory=wirebeam
StateDirectoryMode=0700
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

if [ -n "$JOIN_TOKEN" ]; then
  case "$JOIN_TOKEN" in
    wb_join_*)
      _rest="${JOIN_TOKEN#wb_join_}"
      case "$_rest" in
        ""|*[!A-Za-z0-9._-]*)
          echo "Error: invalid join token characters." >&2
          exit 1
          ;;
      esac
      echo "Joining network automatically..."
      _up_help="$("$INSTALL_DIR/wirebeam" up --help 2>&1 || true)"
      if printf '%s\n' "$_up_help" | grep -q -- '--key-stdin'; then
        printf '%s\n' "$JOIN_TOKEN" | "$INSTALL_DIR/wirebeam" up --key-stdin
      elif printf '%s\n' "$_up_help" | grep -q 'WIREBEAM_JOIN_TOKEN'; then
        WIREBEAM_JOIN_TOKEN="$JOIN_TOKEN" "$INSTALL_DIR/wirebeam" up
      else
        "$INSTALL_DIR/wirebeam" up --key "$JOIN_TOKEN"
      fi
      ;;
    *)
      echo "Error: join token must start with 'wb_join_'." >&2
      exit 1
      ;;
  esac
else
  echo "Next step: run 'wirebeam up' (or 'wirebeam up --key <wb_join_...>')"
fi
