#!/bin/sh
set -eu

JOIN_TOKEN="${1:-}"
BASE_URL="${WIREBEAM_BASE_URL:-https://wirebeam.io}"
INSTALL_SCRIPT_URL="${WIREBEAM_INSTALL_SCRIPT_URL:-${BASE_URL}/install.sh}"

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

validate_url "$BASE_URL" "WIREBEAM_BASE_URL"
validate_url "$INSTALL_SCRIPT_URL" "WIREBEAM_INSTALL_SCRIPT_URL"

if [ "$(uname -s)" != "Linux" ]; then
  echo "Error: Wirebeam exit-node hosting is supported on Linux only." >&2
  exit 1
fi

case "$JOIN_TOKEN" in
  wb_join_*) ;;
  *)
    echo "Usage: curl -fsSL ${BASE_URL}/exit.sh | sudo sh -s -- <wb_join_...>" >&2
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

echo "Installing Wirebeam and joining mesh as an exit node..."
curl -fsSL "$INSTALL_SCRIPT_URL" | $RUN_SUDO sh -s -- "$JOIN_TOKEN"

if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  if ! $RUN_SUDO systemctl is-active --quiet wirebeam-daemon; then
    echo "Warning: wirebeam-daemon is not yet active; check 'journalctl -u wirebeam-daemon -n 50'." >&2
  fi
fi

PUBLIC_IP="$(curl -fsSL --max-time 5 "${BASE_URL}/v1/my-ip" 2>/dev/null | sed -n 's/.*"ip"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' || true)"
if [ -n "$PUBLIC_IP" ]; then
  echo "Static egress node online! Detected public IP: ${PUBLIC_IP}"
  echo "Ensure this IP is reserved as a Static / Elastic IP in your cloud provider."
else
  echo "Wirebeam exit node setup complete. Check the Static Egress tab in your dashboard."
fi
