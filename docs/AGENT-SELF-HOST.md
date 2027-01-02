# Wirebeam Self-Host Agent Runbook (Claude Code / Codex / Antigravity)

Use this runbook to deploy **Wirebeam Self-Hosted Core (MIT)** (`WIREBEAM_EDITION=selfhosted`) to the user's own Cloudflare account cleanly and idempotently.

> **Paste this prompt into Claude Code, Codex, or Antigravity:**
> ```text
> Read docs/AGENT-SELF-HOST.md and deploy Wirebeam to my Cloudflare account using .env.selfhost.
> ```

---

## Safety Rules (Mandatory)

- **Never commit** `.env.selfhost` or `control-plane/.wrangler.selfhost.local.jsonc` (both are gitignored).
- **Never echo, print, or log secret values** (`JWT_SECRET`, `TURN_API_TOKEN`, or anything from `wrangler secret`).
- **Never modify or deploy** `control-plane/wrangler.jsonc` (that config is for hosted `wirebeam.io`). Always pass `-c .wrangler.selfhost.local.jsonc` (inside `control-plane/`).
- **Ask before continuing** if Cloudflare auth is missing or if the user has not confirmed optional domains/TURN settings.

---

## Step-by-Step Deployment Procedure

### 1. Load or Initialize `.env.selfhost`
- Check if `.env.selfhost` exists at the repository root.
- If it does **not** exist:
  1. Copy `.env.selfhost.example` → `.env.selfhost`.
  2. Briefly ask the user whether they want to deploy with defaults (`*.workers.dev`, `DNS_ROOT_DOMAIN=wirebeam.local`, no TURN/tunnels) or customize `CUSTOM_DOMAIN`, `DNS_ROOT_DOMAIN`, `TUNNEL_BASE_DOMAINS`/`TUNNEL_ZONE_NAME`, or `TURN_KEY_ID`/`TURN_API_TOKEN` in `.env.selfhost`.
- Read `.env.selfhost` without printing `TURN_API_TOKEN`.
- Defaults if a key is blank/unset:
  - `WIREBEAM_WORKER_NAME=wirebeam-selfhost`
  - `WIREBEAM_DB_NAME=wirebeam`
  - `WIREBEAM_R2_BUCKET=wirebeam-releases`
  - `DNS_ROOT_DOMAIN=wirebeam.local`
  - `ALLOW_DEV_AUTH=false`

### 2. Install Dependencies & Verify Cloudflare Auth
```sh
cd control-plane && npm ci
npx wrangler whoami
```
- If `wrangler whoami` reports you are not authenticated, **stop** and ask the user to run `npx wrangler login` in their terminal (or confirm once signed in), then resume.

### 3. Ensure D1 Database & R2 Bucket Exist
From `control-plane/`:
- Check existing D1 databases:
  ```sh
  npx wrangler d1 list --json
  ```
- Reuse the UUID if a database named `$WIREBEAM_DB_NAME` already exists; otherwise create it:
  ```sh
  npx wrangler d1 create "$WIREBEAM_DB_NAME"
  ```
- Record the resulting `database_id` UUID.
- Ensure the R2 bucket exists (idempotent):
  ```sh
  npx wrangler r2 bucket create "$WIREBEAM_R2_BUCKET" || true
  ```

### 4. Generate `control-plane/.wrangler.selfhost.local.jsonc`
- Read `control-plane/wrangler.selfhost.jsonc` and write the gitignored working copy `control-plane/.wrangler.selfhost.local.jsonc` with:
  - `"name"`: `$WIREBEAM_WORKER_NAME`
  - `"d1_databases[0].database_name"`: `$WIREBEAM_DB_NAME`
  - `"d1_databases[0].database_id"`: the real UUID from Step 3
  - `"r2_buckets[0].bucket_name"`: `$WIREBEAM_R2_BUCKET`
  - `"vars.DNS_ROOT_DOMAIN"`: `$DNS_ROOT_DOMAIN`
  - `"vars.ALLOW_DEV_AUTH"`: `$ALLOW_DEV_AUTH` (`"false"` unless explicitly set)
  - If `TUNNEL_BASE_DOMAINS` is set: add `"vars.TUNNEL_BASE_DOMAINS": "$TUNNEL_BASE_DOMAINS"`.
  - If `CUSTOM_DOMAIN` and/or `TUNNEL_BASE_DOMAINS` + `TUNNEL_ZONE_NAME` are set, add `"routes"`:
    - `{ "pattern": "<CUSTOM_DOMAIN>", "custom_domain": true }` (when `CUSTOM_DOMAIN` is set)
    - For each comma-separated domain `<d>` in `TUNNEL_BASE_DOMAINS` (when `TUNNEL_ZONE_NAME` is set): `{ "pattern": "*.<d>/*", "zone_name": "<TUNNEL_ZONE_NAME>" }`
- Remind the user (if using `TUNNEL_BASE_DOMAINS`) to ensure a proxied wildcard DNS record (`*.<d>`) exists in their Cloudflare zone.

### 5. Apply Remote D1 Migrations
From `control-plane/`:
```sh
npx wrangler d1 migrations apply "$WIREBEAM_DB_NAME" --remote -c .wrangler.selfhost.local.jsonc
```

### 6. Deploy Worker & Configure Secrets
From `control-plane/`:
```sh
npx wrangler deploy -c .wrangler.selfhost.local.jsonc
```
- Capture the deployed URL from Wrangler's output (or `https://$CUSTOM_DOMAIN` if configured).
- Ensure `JWT_SECRET` is set (never overwrite an existing one on re-deploy):
  ```sh
  if ! npx wrangler secret list -c .wrangler.selfhost.local.jsonc | grep -q '"JWT_SECRET"'; then
    openssl rand -hex 32 | npx wrangler secret put JWT_SECRET -c .wrangler.selfhost.local.jsonc
  fi
  ```
- If both `TURN_KEY_ID` and `TURN_API_TOKEN` are non-empty in `.env.selfhost`, upload them **without printing their values**:
  ```sh
  printf '%s' "$TURN_KEY_ID" | npx wrangler secret put TURN_KEY_ID -c .wrangler.selfhost.local.jsonc
  printf '%s' "$TURN_API_TOKEN" | npx wrangler secret put TURN_API_TOKEN -c .wrangler.selfhost.local.jsonc
  ```

### 7. Verify Live Deployment
- Check `/health`:
  ```sh
  curl -fsS "<DEPLOYED_URL>/health"
  ```
- Confirm HTTP `200` and JSON contains `"edition": "selfhosted"`.
- Report to the user:
  - Live dashboard URL: `<DEPLOYED_URL>`
  - D1 database name & R2 bucket name used
  - Whether TURN relay and HTTPS Edge Tunnels were enabled
  - Exact client join command:
    ```sh
    wirebeam up --control-plane <DEPLOYED_URL>
    ```

---

## Troubleshooting & Re-deploy

- **Re-deploy after pulling updates:** Re-run Steps 5–6 (`d1 migrations apply` then `wrangler deploy -c .wrangler.selfhost.local.jsonc`). Existing `JWT_SECRET` and D1 data are preserved.
- **`JWT_SECRET` missing/rotated:** Deleting or rotating `JWT_SECRET` invalidates active user/device tokens; clients must sign in again.
- **Custom domain DNS error:** Ensure the domain's zone is active in the same Cloudflare account authenticated with `wrangler`.
- **HTTPS Edge Tunnels return 522/NXDOMAIN:** Verify a proxied wildcard DNS record (`*.<tunnel-domain>`) exists in Cloudflare DNS for `TUNNEL_ZONE_NAME`.
- **Manual fallback:** See [`docs/SELF-HOSTING.md`](SELF-HOSTING.md) for the raw `wrangler` commands.
