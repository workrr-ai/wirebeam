#!/usr/bin/env bash
set -euo pipefail

# One-command self-host deploy for Wirebeam on Cloudflare Workers (MIT, free tier friendly).
# Usage: ./scripts/self-host.sh
# Reads optional overrides from `.env.selfhost` at the repository root (without executing it as shell code).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CP_DIR="$REPO_ROOT/control-plane"
CONFIG_FILE="$CP_DIR/wrangler.selfhost.jsonc"
WORK_CONFIG="$CP_DIR/.wrangler.selfhost.local.jsonc"
ENV_FILE="$REPO_ROOT/.env.selfhost"

load_env_file() {
  local file="$1"
  [ -f "$file" ] || return 0
  echo "Loading configuration from $file..."
  while IFS= read -r line || [ -n "$line" ]; do
    # Strip trailing CR for Windows line endings and ignore comments/blank lines
    line="${line%$'\r'}"
    case "$line" in
      ""|\#*) continue ;;
    esac
    # Trim leading whitespace
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in
      ""|\#*) continue ;;
    esac
    if [[ "$line" == export\ * ]]; then
      line="${line#export }"
    fi
    if [[ "$line" != *=* ]]; then
      echo "Warning: ignoring malformed line in $file: $line" >&2
      continue
    fi
    local key="${line%%=*}"
    local val="${line#*=}"
    key="${key%"${key##*[![:space:]]}"}"
    if [[ ! "$key" =~ ^[A-Z_][A-Z0-9_]*$ ]]; then
      echo "Warning: ignoring invalid env key '$key' in $file" >&2
      continue
    fi
    # Strip matching surrounding quotes
    if [[ "$val" =~ ^\"(.*)\"$ ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "$val" =~ ^\'(.*)\'$ ]]; then
      val="${BASH_REMATCH[1]}"
    fi
    # Do not override variables already explicitly provided in the environment
    if [ -z "${!key+x}" ]; then
      export "$key=$val"
    fi
  done < "$file"
}

load_env_file "$ENV_FILE"

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  echo "Error: Node.js and npm are required." >&2
  exit 1
fi

cd "$CP_DIR"

if [ ! -d node_modules ]; then
  echo "Installing control-plane dependencies..."
  npm ci
fi

WRANGLER="./node_modules/.bin/wrangler"
if [ ! -x "$WRANGLER" ]; then
  echo "Error: local wrangler binary not found at $CP_DIR/node_modules/.bin/wrangler." >&2
  exit 1
fi

# Validate required/security-sensitive env vars
ALLOW_DEV_AUTH="${ALLOW_DEV_AUTH:-false}"
if [ "$ALLOW_DEV_AUTH" != "true" ] && [ "$ALLOW_DEV_AUTH" != "false" ]; then
  echo "Error: ALLOW_DEV_AUTH must be 'true' or 'false' (got '$ALLOW_DEV_AUTH')." >&2
  exit 1
fi
if [ "$ALLOW_DEV_AUTH" = "true" ]; then
  echo "WARNING: ALLOW_DEV_AUTH=true is enabled. Never use this in production!" >&2
fi

WORKER_NAME="${WIREBEAM_WORKER_NAME:-wirebeam-selfhost}"
DB_NAME="${WIREBEAM_DB_NAME:-wirebeam}"
BUCKET_NAME="${WIREBEAM_R2_BUCKET:-wirebeam-releases}"
CUSTOM_DOMAIN="${CUSTOM_DOMAIN:-}"
PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-}"
if [ -z "$PUBLIC_BASE_URL" ] && [ -n "$CUSTOM_DOMAIN" ]; then
  PUBLIC_BASE_URL="https://${CUSTOM_DOMAIN}"
fi
if [ -n "$PUBLIC_BASE_URL" ] && [[ ! "$PUBLIC_BASE_URL" =~ ^https:// ]]; then
  echo "Error: PUBLIC_BASE_URL must start with https:// (got '$PUBLIC_BASE_URL')." >&2
  exit 1
fi
DNS_ROOT_DOMAIN="${DNS_ROOT_DOMAIN:-wirebeam.local}"
EMAIL_FROM="${EMAIL_FROM:-}"
EMAIL_REPLY_TO="${EMAIL_REPLY_TO:-}"
TUNNEL_BASE_DOMAINS="${TUNNEL_BASE_DOMAINS:-}"
TUNNEL_ZONE_NAME="${TUNNEL_ZONE_NAME:-}"

if [ -n "$TUNNEL_BASE_DOMAINS" ] && [ -z "$TUNNEL_ZONE_NAME" ]; then
  echo "Warning: TUNNEL_BASE_DOMAINS is set without TUNNEL_ZONE_NAME; wildcard routes will not be added automatically." >&2
fi

echo "Checking Cloudflare authentication..."
"$WRANGLER" whoami >/dev/null 2>&1 || "$WRANGLER" login

echo "Ensuring D1 database '$DB_NAME' exists..."
DB_JSON="$("$WRANGLER" d1 list --json 2>/dev/null || echo '[]')"
DB_ID="$(node -e '
  const list = JSON.parse(process.argv[1] || "[]");
  const match = list.find(d => d.name === process.argv[2]);
  if (match && match.uuid) console.log(match.uuid);
' "$DB_JSON" "$DB_NAME")"

if [ -z "$DB_ID" ]; then
  CREATE_OUT="$("$WRANGLER" d1 create "$DB_NAME")"
  DB_ID="$(printf '%s\n' "$CREATE_OUT" | grep -Eo '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n1)"
fi

if [ -z "$DB_ID" ]; then
  echo "Error: could not determine D1 database ID for '$DB_NAME'." >&2
  exit 1
fi
echo "Using D1 database ID: $DB_ID"

echo "Ensuring R2 bucket '$BUCKET_NAME' exists..."
"$WRANGLER" r2 bucket create "$BUCKET_NAME" >/dev/null 2>&1 || true

node -e '
  const fs = require("fs");
  const [
    srcPath,
    dstPath,
    workerName,
    dbId,
    dbName,
    bucketName,
    customDomain,
    publicBaseUrl,
    dnsRoot,
    emailFrom,
    emailReplyTo,
    tunnelDomains,
    tunnelZone,
    allowDevAuth,
  ] = process.argv.slice(1);

  let text = fs.readFileSync(srcPath, "utf8");
  // Strip single-line // comments (outside strings) so we can safely parse & emit clean JSONC.
  const stripped = text.replace(/^\s*\/\/.*$/gm, "");
  const cfg = JSON.parse(stripped);
  cfg.name = workerName;
  if (Array.isArray(cfg.d1_databases) && cfg.d1_databases[0]) {
    cfg.d1_databases[0].database_id = dbId;
    cfg.d1_databases[0].database_name = dbName;
  }
  if (Array.isArray(cfg.r2_buckets) && cfg.r2_buckets[0]) {
    cfg.r2_buckets[0].bucket_name = bucketName;
  }

  cfg.vars = cfg.vars || {};
  cfg.vars.DNS_ROOT_DOMAIN = dnsRoot;
  cfg.vars.ALLOW_DEV_AUTH = allowDevAuth;
  if (publicBaseUrl) cfg.vars.PUBLIC_BASE_URL = publicBaseUrl;
  if (emailFrom) cfg.vars.EMAIL_FROM = emailFrom;
  if (emailReplyTo) cfg.vars.EMAIL_REPLY_TO = emailReplyTo;
  if (tunnelDomains) cfg.vars.TUNNEL_BASE_DOMAINS = tunnelDomains;

  const routes = [];
  if (customDomain) {
    routes.push({ pattern: customDomain, custom_domain: true });
  }
  if (tunnelDomains && tunnelZone) {
    for (const raw of tunnelDomains.split(",")) {
      const dom = raw.trim().replace(/^\*\./, "");
      if (dom) {
        routes.push({ pattern: `*.${dom}/*`, zone_name: tunnelZone });
      }
    }
  }
  if (routes.length > 0) {
    cfg.routes = routes;
  }

  const header = "// Auto-generated by scripts/self-host.sh (gitignored).\n";
  fs.writeFileSync(dstPath, header + JSON.stringify(cfg, null, 2) + "\n", "utf8");
' \
  "$CONFIG_FILE" \
  "$WORK_CONFIG" \
  "$WORKER_NAME" \
  "$DB_ID" \
  "$DB_NAME" \
  "$BUCKET_NAME" \
  "$CUSTOM_DOMAIN" \
  "$PUBLIC_BASE_URL" \
  "$DNS_ROOT_DOMAIN" \
  "$EMAIL_FROM" \
  "$EMAIL_REPLY_TO" \
  "$TUNNEL_BASE_DOMAINS" \
  "$TUNNEL_ZONE_NAME" \
  "$ALLOW_DEV_AUTH"

echo "Applying D1 migrations..."
"$WRANGLER" d1 migrations apply "$DB_NAME" --remote -c "$WORK_CONFIG"

put_optional_secret() {
  local name="$1"
  local value="${!name:-}"
  if [ -n "$value" ]; then
    printf '%s' "$value" | "$WRANGLER" secret put "$name" -c "$WORK_CONFIG" >/dev/null
    echo "Uploaded secret: $name"
  fi
}

ensure_jwt_secret() {
  local list_out
  local list_rc=0
  list_out="$("$WRANGLER" secret list -c "$WORK_CONFIG" 2>&1)" || list_rc=$?
  if [ "$list_rc" -eq 0 ]; then
    if printf '%s\n' "$list_out" | grep -q '"JWT_SECRET"'; then
      return 0
    fi
  else
    # Only treat "worker does not exist yet" as a fresh deploy; abort on transient/auth/API errors
    # so we never accidentally overwrite JWT_SECRET on an active deployment.
    if printf '%s\n' "$list_out" | grep -Eiq '(10007|does not exist|not found|no worker)'; then
      return 2
    fi
    echo "Error: failed to query existing Worker secrets; refusing to rotate JWT_SECRET blindly:" >&2
    printf '%s\n' "$list_out" >&2
    return 1
  fi
  local secret
  secret="$(openssl rand -hex 32 2>/dev/null || node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")"
  if printf '%s' "$secret" | "$WRANGLER" secret put JWT_SECRET -c "$WORK_CONFIG" >/dev/null 2>&1; then
    echo "Generated and set JWT_SECRET prior to deploy."
    return 0
  fi
  echo "Error: failed to upload JWT_SECRET." >&2
  return 1
}

# Attempt to configure JWT_SECRET before deploying so the Worker never runs without a signing key.
# For brand-new Workers that do not exist yet, Wrangler may require the initial deploy before secret upload.
JWT_SET=0
jwt_rc=0
ensure_jwt_secret || jwt_rc=$?
if [ "$jwt_rc" -eq 0 ]; then
  JWT_SET=1
elif [ "$jwt_rc" -eq 2 ]; then
  echo "Note: Worker '$WORKER_NAME' does not appear to exist yet; JWT_SECRET will be set immediately after initial deploy."
else
  exit 1
fi

echo "Deploying Wirebeam Worker '$WORKER_NAME'..."
"$WRANGLER" deploy -c "$WORK_CONFIG"

if [ "$JWT_SET" -ne 1 ]; then
  if ensure_jwt_secret; then
    echo "WARNING: Initial deploy completed before JWT_SECRET existed; JWT_SECRET is now configured."
  else
    echo "Error: failed to set JWT_SECRET after initial deploy!" >&2
    exit 1
  fi
fi

# Upload any optional secrets configured in .env.selfhost / environment
for secret_name in TURN_KEY_ID TURN_API_TOKEN ALERT_WEBHOOK_SECRET BYOC_ENCRYPTION_KEY JWT_SECRET_PREVIOUS; do
  put_optional_secret "$secret_name"
done

echo ""
echo "Wirebeam self-hosted control plane is live!"
echo "Worker: $WORKER_NAME"
echo "Config saved to: $WORK_CONFIG (gitignored)"
if [ -n "$PUBLIC_BASE_URL" ]; then
  echo "Public URL: $PUBLIC_BASE_URL"
fi
echo "Health check: curl -fsS <worker-url>/health && curl -fsS <worker-url>/ready"
