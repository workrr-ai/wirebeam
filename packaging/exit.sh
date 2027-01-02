#!/bin/sh
set -eu

JOIN_TOKEN="${1:-${WIREBEAM_AUTH_KEY:-}}"
BASE_URL="${WIREBEAM_BASE_URL:-https://wirebeam.io}"
BASE_URL="${BASE_URL%/}"
INSTALL_SCRIPT_URL="${WIREBEAM_INSTALL_SCRIPT_URL:-${BASE_URL}/install.sh}"

# Embed the base64-encoded raw 32-byte Ed25519 release public key here once published.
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

validate_url "$BASE_URL" "WIREBEAM_BASE_URL"
validate_url "$INSTALL_SCRIPT_URL" "WIREBEAM_INSTALL_SCRIPT_URL"

if [ "$(uname -s)" != "Linux" ]; then
  echo "Error: Wirebeam exit-node hosting is supported on Linux only." >&2
  exit 1
fi

case "$JOIN_TOKEN" in
  wb_join_*)
    _rest="${JOIN_TOKEN#wb_join_}"
    case "$_rest" in
      ""|*[!A-Za-z0-9._-]*)
        echo "Error: invalid join token characters." >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "Usage: curl --proto '=https' --tlsv1.2 -fsSL ${BASE_URL}/exit.sh | WIREBEAM_AUTH_KEY=<wb_join_...> sudo --preserve-env=WIREBEAM_AUTH_KEY sh" >&2
    exit 1
    ;;
esac

RUN_SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    RUN_SUDO="sudo"
  else
    echo "Error: please run as root or with sudo." >&2
    exit 1
  fi
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

verify_install_script() {
  _script="$1"
  _sig_url="${INSTALL_SCRIPT_URL}.sig"
  _sha_url="${INSTALL_SCRIPT_URL}.sha256"

  if [ -n "$RELEASE_PUBKEY" ]; then
    if ! command -v openssl >/dev/null 2>&1; then
      echo "Error: openssl is required to verify Ed25519 signature for install.sh." >&2
      exit 1
    fi
    if ! curl_secure "$_sig_url" -o "$TMP/install.sh.sig" 2>/dev/null; then
      if [ -z "${WIREBEAM_INSTALL_SCRIPT_URL:-}" ] \
        && curl_secure "${BASE_URL}/releases/install.sh" -o "$TMP/install.sh.release" 2>/dev/null \
        && curl_secure "${BASE_URL}/releases/install.sh.sig" -o "$TMP/install.sh.sig" 2>/dev/null; then
        _script="$TMP/install.sh.release"
        INSTALL_TMP="$_script"
        chmod 0600 "$INSTALL_TMP"
      else
        echo "Error: failed to download signature ${_sig_url}; aborting." >&2
        exit 1
      fi
    fi
    _sig_len="$(wc -c < "$TMP/install.sh.sig" | tr -d '[:space:]')"
    if [ "$_sig_len" -eq 64 ]; then
      cp "$TMP/install.sh.sig" "$TMP/install.sh.sig.bin"
    else
      if ! tr -d '\r\n' < "$TMP/install.sh.sig" | openssl base64 -d -A -out "$TMP/install.sh.sig.bin" 2>/dev/null; then
        echo "Error: invalid Ed25519 signature encoding for install.sh." >&2
        exit 1
      fi
    fi
    printf '%s' "$RELEASE_PUBKEY" | tr -d '\r\n ' | openssl base64 -d -A -out "$TMP/release.pub.raw" 2>/dev/null || {
      echo "Error: invalid base64 WIREBEAM_RELEASE_PUBKEY." >&2
      exit 1
    }
    _key_len="$(wc -c < "$TMP/release.pub.raw" | tr -d '[:space:]')"
    if [ "$_key_len" -ne 32 ]; then
      echo "Error: WIREBEAM_RELEASE_PUBKEY must decode to 32 raw Ed25519 bytes." >&2
      exit 1
    fi
    printf '\060\052\060\005\006\003\053\145\160\003\041\000' > "$TMP/release.pub.der"
    cat "$TMP/release.pub.raw" >> "$TMP/release.pub.der"
    if ! openssl pkeyutl -verify -pubin -keyform DER -inkey "$TMP/release.pub.der" -rawin -in "$_script" -sigfile "$TMP/install.sh.sig.bin" >/dev/null 2>&1; then
      echo "Error: Ed25519 signature verification failed for install.sh; aborting." >&2
      exit 1
    fi
    echo "Verified Ed25519 signature for install.sh."
    return 0
  fi

  if [ "${WIREBEAM_REQUIRE_SIGNATURE:-0}" = "1" ]; then
    echo "Error: WIREBEAM_REQUIRE_SIGNATURE=1 requires WIREBEAM_RELEASE_PUBKEY to be configured." >&2
    exit 1
  fi

  if curl_secure "$_sha_url" -o "$TMP/install.sh.sha256" 2>/dev/null; then
    _expected="$(awk '{print $1}' "$TMP/install.sh.sha256" | tr '[:upper:]' '[:lower:]')"
    case "$_expected" in
      *[!0-9a-f]*|"")
        echo "Error: invalid SHA-256 format in ${_sha_url}; aborting." >&2
        exit 1
        ;;
    esac
    if [ "${#_expected}" -ne 64 ]; then
      echo "Error: invalid SHA-256 length in ${_sha_url}; aborting." >&2
      exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
      _actual="$(sha256sum "$_script" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
    else
      _actual="$(shasum -a 256 "$_script" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
    fi
    if [ "$_actual" != "$_expected" ]; then
      echo "Error: install.sh SHA-256 mismatch! Expected ${_expected}, got ${_actual}." >&2
      exit 1
    fi
    echo "Verified SHA-256 checksum for install.sh."
  else
    echo "Warning: ${_sha_url} not found; proceeding on HTTPS only. Set WIREBEAM_RELEASE_PUBKEY for Ed25519 signature verification." >&2
  fi
}

# Persist IPv4 forwarding BEFORE starting wirebeam-daemon because the systemd unit
# uses ProtectSystem=strict and cannot write /proc/sys directly.
echo "Enabling IPv4 forwarding for Wirebeam egress..."
$RUN_SUDO mkdir -p /etc/sysctl.d
printf '%s\n' "net.ipv4.ip_forward = 1" | $RUN_SUDO tee /etc/sysctl.d/99-wirebeam-egress.conf >/dev/null
$RUN_SUDO sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Ensure iptables is available for outbound MASQUERADE NAT
if ! command -v iptables >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    echo "Installing iptables..."
    $RUN_SUDO apt-get update -qq && $RUN_SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iptables >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    $RUN_SUDO dnf install -y -q iptables >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    $RUN_SUDO yum install -y -q iptables >/dev/null
  elif command -v apk >/dev/null 2>&1; then
    $RUN_SUDO apk add --no-cache iptables >/dev/null
  fi
fi

echo "Downloading Wirebeam installer..."
INSTALL_TMP="$TMP/install.sh"
curl_secure "$INSTALL_SCRIPT_URL" -o "$INSTALL_TMP"
chmod 0600 "$INSTALL_TMP"
verify_install_script "$INSTALL_TMP"

echo "Installing Wirebeam and joining mesh as an exit node..."
export WIREBEAM_AUTH_KEY="$JOIN_TOKEN"
if [ -n "$RUN_SUDO" ]; then
  if sudo --help 2>&1 | grep -q -- '--preserve-env'; then
    $RUN_SUDO --preserve-env=WIREBEAM_AUTH_KEY,WIREBEAM_DOWNLOAD_URL,WIREBEAM_ALLOW_HTTP,WIREBEAM_RELEASE_PUBKEY,WIREBEAM_ALLOW_CUSTOM_PUBKEY,WIREBEAM_REQUIRE_SIGNATURE sh "$INSTALL_TMP"
  else
    $RUN_SUDO -E sh "$INSTALL_TMP"
  fi
else
  sh "$INSTALL_TMP"
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  if ! $RUN_SUDO systemctl is-active --quiet wirebeam-daemon; then
    echo "Warning: wirebeam-daemon is not yet active; check 'journalctl -u wirebeam-daemon -n 50'." >&2
  fi
fi

PUBLIC_IP="$(curl_secure "${BASE_URL}/v1/my-ip" --max-time 5 2>/dev/null | sed -n 's/.*"ip"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' || true)"
if [ -n "$PUBLIC_IP" ]; then
  echo "Static egress node online! Detected public IP: ${PUBLIC_IP}"
  echo "Ensure this IP is reserved as a Static / Elastic IP in your cloud provider."
else
  echo "Wirebeam exit node setup complete. Check the Static Egress tab in your dashboard."
fi
