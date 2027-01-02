#!/usr/bin/env bash
set -euo pipefail

CONTROL_URL="${WIREBEAM_CONTROL_URL:-https://dev.wirebeam.io}"
RELEASE_URL="${WIREBEAM_DOWNLOAD_URL:-https://wirebeam.io/releases}"
RUN_ID="mesh-$(date +%s)-$$"
NET_NAME="e2e-${RUN_ID}"
CONTAINER_A="wb-e2e-a-$$"
CONTAINER_B="wb-e2e-b-$$"
TMP_DIR="$(mktemp -d)"

cleanup() {
  docker rm -f "$CONTAINER_A" "$CONTAINER_B" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

command -v docker >/dev/null || { echo "docker is required" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) LINUX_TARGET="aarch64-unknown-linux-gnu" ;;
  x86_64|amd64)  LINUX_TARGET="x86_64-unknown-linux-gnu" ;;
  *) echo "Unsupported host arch: $ARCH" >&2; exit 1 ;;
esac

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOCAL_BIN_DIR="$REPO_ROOT/client/target/$LINUX_TARGET/release"
if [ -x "$LOCAL_BIN_DIR/wirebeam" ] && [ -x "$LOCAL_BIN_DIR/wirebeam-daemon" ]; then
  echo "Using local Linux binaries from $LOCAL_BIN_DIR"
  cp "$LOCAL_BIN_DIR/wirebeam" "$LOCAL_BIN_DIR/wirebeam-daemon" "$TMP_DIR/"
else
  echo "Downloading $LINUX_TARGET release from $RELEASE_URL..."
  curl -fsSL "$RELEASE_URL/wirebeam-${LINUX_TARGET}.tar.gz" -o "$TMP_DIR/wb.tar.gz"
  tar -xzf "$TMP_DIR/wb.tar.gz" -C "$TMP_DIR"
fi
chmod +x "$TMP_DIR/wirebeam" "$TMP_DIR/wirebeam-daemon"

echo "1) Creating dev network $NET_NAME on $CONTROL_URL..."
TOKEN="$(curl -fsSL -X POST "$CONTROL_URL/v1/auth/dev-login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"${RUN_ID}@wirebeam.dev\"}" | jq -r '.token')"
NET_ID="$(curl -fsSL -X POST "$CONTROL_URL/v1/networks" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"${NET_NAME}\"}" | jq -r '.network.id')"
JOIN_KEY="$(curl -fsSL -X POST "$CONTROL_URL/v1/networks/${NET_ID}/auth-keys" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"label":"docker-e2e","ephemeral":false,"pre_approved":true}' | jq -r '.join_token')"

echo "2) Starting containers $CONTAINER_A and $CONTAINER_B..."
for C in "$CONTAINER_A" "$CONTAINER_B"; do
  docker run -d --name "$C" \
    --cap-add=NET_ADMIN \
    --device=/dev/net/tun \
    -v "$TMP_DIR/wirebeam:/usr/local/bin/wirebeam:ro" \
    -v "$TMP_DIR/wirebeam-daemon:/usr/local/bin/wirebeam-daemon:ro" \
    -e WIREBEAM_CONFIG_DIR=/var/lib/wirebeam \
    debian:bookworm-slim \
    sh -c 'apt-get update -qq && apt-get install -y -qq iproute2 iputils-ping ca-certificates >/dev/null && mkdir -p /var/lib/wirebeam && exec wirebeam-daemon' >/dev/null
done

echo "3) Waiting for daemons inside containers..."
for C in "$CONTAINER_A" "$CONTAINER_B"; do
  for _ in $(seq 1 40); do
    docker exec "$C" test -S /var/run/wirebeam/daemon.sock && break
    sleep 0.5
  done
done

echo "4) Joining both nodes to $NET_ID..."
docker exec "$CONTAINER_A" wirebeam up --name node-a --key "$JOIN_KEY"
docker exec "$CONTAINER_B" wirebeam up --name node-b --key "$JOIN_KEY"
sleep 4

IP_B="$(curl -fsSL -H "Authorization: Bearer $TOKEN" "$CONTROL_URL/v1/networks/${NET_ID}/nodes" \
  | jq -r '.nodes[] | select(.name=="node-b") | .ipv4_cidr' | cut -d/ -f1)"
echo "node-b IP: $IP_B"
test -n "$IP_B"

echo "5) Verifying real ICMP ping node-a -> node-b ($IP_B)..."
docker exec "$CONTAINER_A" ping -c 4 -W 2 "$IP_B"

echo "6) Verifying node-b down -> stopped & offline..."
docker exec "$CONTAINER_B" wirebeam down
docker exec "$CONTAINER_B" wirebeam status | grep -q '"message":"stopped"'
OFFLINE="false"
for _ in $(seq 1 20); do
  ST="$(curl -fsSL -H "Authorization: Bearer $TOKEN" "$CONTROL_URL/v1/networks/${NET_ID}/nodes" \
    | jq -r '.nodes[] | select(.name=="node-b") | .online')"
  if [ "$ST" = "false" ]; then
    OFFLINE="true"
    break
  fi
  sleep 0.5
done
test "$OFFLINE" = "true" || { echo "node-b stayed online after down!" >&2; exit 1; }

echo "7) Verifying node-b reconnects cleanly..."
docker exec "$CONTAINER_B" wirebeam up
sleep 4
docker exec "$CONTAINER_A" ping -c 3 -W 2 "$IP_B"

echo "Docker multi-node mesh E2E PASSED!"
