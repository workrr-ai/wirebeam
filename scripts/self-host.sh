#!/usr/bin/env bash
set -euo pipefail

# One-command self-host deploy for Wirebeam on Cloudflare Workers (MIT, free tier friendly).
# Usage: ./scripts/self-host.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CP_DIR="$REPO_ROOT/control-plane"
CONFIG_FILE="$CP_DIR/wrangler.selfhost.jsonc"
WORK_CONFIG="$CP_DIR/.wrangler.selfhost.local.jsonc"

if ! command -v npx >/dev/null 2>&1; then
  echo "Error: Node.js / npx is required." >&2
  exit 1
fi

cd "$CP_DIR"

if [ ! -d node_modules ]; then
  echo "Installing control-plane dependencies..."
  npm install
fi

echo "Checking Cloudflare authentication..."
npx wrangler whoami >/dev/null 2>&1 || npx wrangler login

DB_NAME="${WIREBEAM_DB_NAME:-wirebeam}"
BUCKET_NAME="${WIREBEAM_R2_BUCKET:-wirebeam-releases}"

echo "Ensuring D1 database '$DB_NAME' exists..."
DB_JSON="$(npx wrangler d1 list --json 2>/dev/null || echo '[]')"
DB_ID="$(node -e "
  const list = JSON.parse(process.argv[1] || '[]');
  const match = list.find(d => d.name === process.argv[2]);
  if (match && match.uuid) console.log(match.uuid);
" "$DB_JSON" "$DB_NAME")"

if [ -z "$DB_ID" ]; then
  CREATE_OUT="$(npx wrangler d1 create "$DB_NAME")"
  DB_ID="$(printf '%s\n' "$CREATE_OUT" | grep -Eo '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n1)"
fi

if [ -z "$DB_ID" ]; then
  echo "Error: could not determine D1 database ID for '$DB_NAME'." >&2
  exit 1
fi
echo "Using D1 database ID: $DB_ID"

echo "Ensuring R2 bucket '$BUCKET_NAME' exists..."
npx wrangler r2 bucket create "$BUCKET_NAME" >/dev/null 2>&1 || true

node -e '
  const fs = require("fs");
  const [srcPath, dstPath, dbId, dbName, bucketName] = process.argv.slice(1);
  let text = fs.readFileSync(srcPath, "utf8");
  text = text
    .replaceAll("REPLACE_WITH_D1_DATABASE_ID", () => dbId)
    .replace(/"database_name"\s*:\s*"wirebeam"/, () => `"database_name": ${JSON.stringify(dbName)}`)
    .replace(/"bucket_name"\s*:\s*"wirebeam-releases"/, () => `"bucket_name": ${JSON.stringify(bucketName)}`);
  fs.writeFileSync(dstPath, text, "utf8");
' "$CONFIG_FILE" "$WORK_CONFIG" "$DB_ID" "$DB_NAME" "$BUCKET_NAME"

echo "Applying D1 migrations..."
npx wrangler d1 migrations apply "$DB_NAME" --remote -c "$WORK_CONFIG"

echo "Deploying Wirebeam Worker..."
npx wrangler deploy -c "$WORK_CONFIG"

if ! npx wrangler secret list -c "$WORK_CONFIG" 2>/dev/null | grep -q '"JWT_SECRET"'; then
  SECRET="$(openssl rand -hex 32 2>/dev/null || node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
  printf '%s' "$SECRET" | npx wrangler secret put JWT_SECRET -c "$WORK_CONFIG"
  echo "Generated and set JWT_SECRET."
fi

echo ""
echo "Wirebeam self-hosted control plane is live!"
echo "Config saved to: $WORK_CONFIG (gitignored)"
echo "Optional: set TURN_KEY_ID and TURN_API_TOKEN for automatic Cloudflare Realtime TURN relay fallback."
