# Self-Hosting Wirebeam on Cloudflare (MIT, Free Forever)

Run your own Wirebeam control plane with **unlimited devices and users**, zero VPS servers, zero Kubernetes, and zero AI/billing bloat—entirely on Cloudflare's Developer Platform.

<p align="center">
  <img src="images/selfhost-flow.png" alt="1-Click Self-Host on Cloudflare: Clone Repo, Run self-host.sh, Auto-Provisioned on Cloudflare, Unlimited Mesh" width="100%" />
</p>

---

## Why Self-Host on Cloudflare?

- **MIT Open Source:** Free forever for personal, homelab, and commercial use.
- **Zero Origin Servers:** Runs on Cloudflare Workers, D1 (SQLite), Durable Objects with WebSocket Hibernation, and R2.
- **Free-Tier Friendly:** Idle control-plane WebSockets hibernate with zero billable compute duration, `stun.cloudflare.com:3478` is free and unlimited, and Cloudflare Realtime TURN includes a generous monthly free egress allowance (1,000 GB/mo shared Realtime allowance).
- **Clean Homelab UI:** `control-plane/wrangler.selfhost.jsonc` sets `WIREBEAM_EDITION=selfhosted`, giving you the streamlined dashboard with unlimited devices/users and visual tag/port ACL rules.

---

## Prerequisites

- A free [Cloudflare account](https://dash.cloudflare.com/sign-up).
- **Node.js 22+** (with `npm` and `npx`).
- **Git** (and `openssl` optional for generating `JWT_SECRET`; Node.js crypto is used as fallback).

---

## Option A: 1-Command Automated Deploy (Recommended)

```sh
git clone https://github.com/workrr-ai/wirebeam.git
cd wirebeam
./scripts/self-host.sh
```

The script automatically:
1. Installs dependencies in `control-plane/`.
2. Authenticates you with Cloudflare (`npx wrangler login` if not already signed in).
3. Creates (or reuses) your D1 database and R2 bucket.
4. Writes a gitignored local config at `control-plane/.wrangler.selfhost.local.jsonc` with your real database ID.
5. Applies all D1 migrations (`control-plane/migrations/`).
6. Deploys the Worker (`wirebeam-selfhost`) and `NetworkDO` Durable Object.
7. Generates a cryptographically random 32-byte hex `JWT_SECRET` if one isn't already set.

### Customize Resource Names

You can override the default D1 database and R2 bucket names via environment variables:

```sh
WIREBEAM_DB_NAME="my-wirebeam-db" \
WIREBEAM_R2_BUCKET="my-wirebeam-releases" \
./scripts/self-host.sh
```

---

## Option B: AI Agent Setup (Claude Code / Codex / Antigravity)

Copy the gitignored environment template at the repo root and let your coding agent run the idempotent setup runbook ([`docs/AGENT-SELF-HOST.md`](AGENT-SELF-HOST.md)):

```sh
cp .env.selfhost.example .env.selfhost
# Optional: edit CUSTOM_DOMAIN, DNS_ROOT_DOMAIN, TUNNEL_BASE_DOMAINS, or TURN keys
```

Then paste this prompt into **Claude Code**, **Codex**, or **Antigravity**:

```text
Read docs/AGENT-SELF-HOST.md and deploy Wirebeam to my Cloudflare account using .env.selfhost.
```

The agent provisions or reuses D1 & R2, generates `control-plane/.wrangler.selfhost.local.jsonc`, applies migrations, auto-generates `JWT_SECRET`, deploys the Worker, and verifies `GET /health` returns `"edition": "selfhosted"`.

---

## Option C: Manual Step-by-Step Deploy

If you prefer full manual control over each Wrangler command:

```sh
cd control-plane
npm ci

# 1. Authenticate with Cloudflare
npx wrangler login

# 2. Create the D1 database (copy the returned database_id)
npx wrangler d1 create wirebeam

# 3. Update `database_id` in control-plane/wrangler.selfhost.jsonc
#    Replace "REPLACE_WITH_D1_DATABASE_ID" with your new UUID.

# 4. Create the R2 bucket for optional client release mirroring
npx wrangler r2 bucket create wirebeam-releases

# 5. Apply D1 schema migrations remotely
npx wrangler d1 migrations apply wirebeam --remote -c wrangler.selfhost.jsonc

# 6. Set a strong JWT signing secret
openssl rand -hex 32 | npx wrangler secret put JWT_SECRET -c wrangler.selfhost.jsonc

# 7. Deploy!
npx wrangler deploy -c wrangler.selfhost.jsonc
```

---

## Connecting Clients to Your Self-Hosted Control Plane

Once deployed, Wrangler prints your Worker URL (e.g. `https://wirebeam-selfhost.<your-subdomain>.workers.dev`).

### Interactive Login

```sh
wirebeam up --control-plane https://wirebeam-selfhost.<your-subdomain>.workers.dev
```

### Setup Keys (Recommended for Servers & Containers)

1. Open your self-hosted Worker URL in a browser and sign in.
2. Create a network and generate a **Setup Key** (`wb_join_...`).
3. Run the printed command on any device:
   ```sh
   wirebeam up --key <wb_join_...>
   ```
   The Setup Key embeds your self-hosted control-plane URL automatically.

---

## Custom Domain Setup

To serve your control plane on a custom domain (e.g. `vpn.example.com`), add a `routes` block to your config (`control-plane/.wrangler.selfhost.local.jsonc` or `control-plane/wrangler.selfhost.jsonc`) and redeploy:

```jsonc
"routes": [
  { "pattern": "vpn.example.com", "custom_domain": true }
]
```

You can also update `DNS_ROOT_DOMAIN` under `"vars"` (defaults to `"wirebeam.local"` in `wrangler.selfhost.jsonc`).

---

## Optional: Enable Cloudflare Realtime TURN Relay

Direct WireGuard P2P works out of the box with free unlimited `stun.cloudflare.com:3478`. If you want automatic **Cloudflare Realtime TURN** relay fallback for peers behind strict symmetric NAT or corporate firewalls:

1. In the Cloudflare Dashboard, go to **Realtime → TURN** and create a TURN app/key.
2. Store the credentials as encrypted Worker secrets (never committed to git):
   ```sh
   cd control-plane
   npx wrangler secret put TURN_KEY_ID -c .wrangler.selfhost.local.jsonc
   npx wrangler secret put TURN_API_TOKEN -c .wrangler.selfhost.local.jsonc
   ```
   *(If you deployed manually, replace `.wrangler.selfhost.local.jsonc` with `wrangler.selfhost.jsonc`.)*

Wirebeam mints short-lived TURN credentials server-side on demand—your `TURN_API_TOKEN` never leaves the Worker.

---

## What's Included in Self-Hosted (MIT) vs. Wirebeam Cloud Pro

The MIT control plane (`control-plane/`) includes the complete core mesh VPN stack and runs directly in your own Cloudflare account:

- **Included in Self-Hosted Core (MIT):** Unlimited users and devices, direct P2P WireGuard, BeamDNS split-DNS, visual Access Rules (ACLs) & Default-Deny, Static Egress & scoped CIDR routes, Teams, Roles, Setup Keys, **Audit Log API** (`GET /v1/networks/:networkId/audit-logs`, Owner/Admin), Alert Webhooks, optional Cloudflare Realtime TURN relay, and **HTTPS Edge Tunnels** via your Worker's `TUNNEL_BASE_DOMAINS`.
- **Exclusive to Wirebeam Cloud Pro (`$20/mo` flat, unlimited users):** App Gate & OIDC SSO, Wirebeam AI (65 models, Tag Policies, RPM & spend caps), Custom Tunnel Domains (`app.yourdomain.com` with Verify/Repair DNS), BYO Cloudflare (BYOC), and Pro Reports & CSV/JSON Exports.

---

## Optional: Enable HTTPS Edge Tunnels (`TUNNEL_BASE_DOMAINS`)

Expose local or mesh HTTP/HTTPS services through Cloudflare Universal SSL (private to network members by default) on your own domain(s):

1. In `control-plane/.wrangler.selfhost.local.jsonc` (or `wrangler.selfhost.jsonc`), add one or more comma-separated domains under `"vars"` and matching wildcard routes:
   ```jsonc
   "routes": [
     { "pattern": "vpn.example.com", "custom_domain": true },
     { "pattern": "*.tunnels.example.com/*", "zone_name": "example.com" }
   ],
   "vars": {
     "TUNNEL_BASE_DOMAINS": "tunnels.example.com"
   }
   ```
2. Ensure a proxied wildcard DNS record (`*.tunnels.example.com`) exists in Cloudflare DNS for that zone.
3. Redeploy (`npx wrangler deploy -c .wrangler.selfhost.local.jsonc`). See [`docs/TUNNELS.md`](TUNNELS.md) for CLI commands, access modes, and security guardrails.

---

## Optional Secrets (Hosted / Commercial Mode)

The self-host config (`wrangler.selfhost.jsonc`) only needs **`JWT_SECRET`** (plus optional `TURN_KEY_ID`, `TURN_API_TOKEN`, `TURNSTILE_SECRET_KEY`, and `TUNNEL_BASE_DOMAINS`). Hosted Cloud Pro features run on the separate `wirebeam-cloud` Worker bound via `CLOUD_PRO` on `control-plane/wrangler.jsonc`, where the following Pro secrets live:

| Secret / Var | Where It Lives | Purpose |
| :--- | :--- | :--- |
| `JWT_SECRET` | Core & Self-Host | **Required.** Signs user session and device JWTs. |
| `TURN_KEY_ID` | Core & Self-Host | Optional Cloudflare Realtime TURN key ID for relay credential minting. |
| `TURN_API_TOKEN` | Core & Self-Host | Optional Cloudflare Realtime TURN API token (server-side only). |
| `TURNSTILE_SECRET_KEY` | Core & Self-Host | Optional Cloudflare Turnstile bot protection for sign-in flows. |
| `TUNNEL_BASE_DOMAINS` | Core & Self-Host | Comma-separated wildcard base domains for HTTPS Edge Tunnels (e.g. `wirebeam.app,wirebeam.dev`). |
| `BYOC_ENCRYPTION_KEY` | `wirebeam-cloud` (Pro) | Encrypts **Your Cloudflare (BYOC)** API tokens at rest (AES-256-GCM + AAD). |
| `BILLING_BOOTSTRAP_SECRET` | `wirebeam-cloud` (Pro) | Gates `/v1/billing/bootstrap-plans` for administrative Stripe plan initialization. |
| `STRIPE_SECRET_KEY` | `wirebeam-cloud` (Pro) | Stripe Checkout & subscription API key (subscriptions + prepaid Wirebeam AI top-ups). |
| `STRIPE_WEBHOOK_SECRET` | `wirebeam-cloud` (Pro) | Verifies incoming Stripe webhook signatures. |
| `MAX_GLOBAL_TURN_BYTES` | `wirebeam-cloud` (Pro) | Optional global relay egress hard cap safeguard. |
| `MAX_GLOBAL_AI_DAILY_MICROCENTS` | `wirebeam-cloud` (Pro) | Optional daily global Wirebeam AI spend circuit breaker (UTC). |
| `AI_GATEWAY_ID` | `wirebeam-cloud` (Pro) | Optional Cloudflare AI Gateway ID for caching, logging, and telemetry. |

---

## Upgrading Your Self-Hosted Instance

```sh
git pull origin main
cd control-plane
npm ci
npx wrangler d1 migrations apply wirebeam --remote -c .wrangler.selfhost.local.jsonc
npx wrangler deploy -c .wrangler.selfhost.local.jsonc
```

Or simply re-run `./scripts/self-host.sh` from the repository root.

---

## Configuration Reference (`wrangler.selfhost.jsonc`)

| Key | Default | Description |
| :--- | :--- | :--- |
| `APP_ENV` | `"production"` | Runtime environment flag. |
| `WIREBEAM_EDITION` | `"selfhosted"` | Enables clean standard homelab UI with unlimited devices & users. |
| `PUBLIC_BASE_URL` | *(derived from `CUSTOM_DOMAIN`)* | Canonical HTTPS origin for auth redirects, magic links, and email branding. |
| `DNS_ROOT_DOMAIN` | `"wirebeam.local"` | Root DNS suffix for auto-assigned peer hostnames. |
| `EMAIL_FROM` / `EMAIL_REPLY_TO` | *(optional)* | Sender and reply-to addresses for Cloudflare Email Sending (verified domain required). |
| `ALLOW_DEV_AUTH` | `"false"` | Keep `"false"` in production (disables `/v1/auth/dev-login`). |

Additional optional secrets supported by `.env.selfhost` and `./scripts/self-host.sh`: `ALERT_WEBHOOK_SECRET`, `BYOC_ENCRYPTION_KEY`, and `JWT_SECRET_PREVIOUS` (used temporarily during zero-downtime JWT rotation).

---

## Operations: Healthchecks, Backups, DR & Secret Rotation

### Health & Readiness Checks

- **Liveness:** `GET /health` returns Worker configuration status (edition, capabilities).
- **Readiness:** `GET /ready` performs a lightweight D1 connectivity probe (`SELECT 1`) so external uptime monitors can detect database or binding outages.

### D1 Backup, Export & Restore Runbook

Back up your D1 database regularly (and before every schema migration):

```sh
cd control-plane

# 1. Export full D1 schema + data snapshot
npx wrangler d1 export wirebeam --remote --output="backup-$(date -u +%Y%m%dT%H%M%SZ).sql" -c .wrangler.selfhost.local.jsonc

# 2. Restore into a target D1 database (verify against a staging database first!)
npx wrangler d1 execute wirebeam --remote --file=backup-YYYYMMDDTHHMMSSZ.sql -c .wrangler.selfhost.local.jsonc
```

- **RPO / RTO guidance:** For homelab deployments, schedule daily D1 exports to encrypted object storage (RPO ≤ 24h; RTO ~15 min to redeploy Worker + restore D1). For stricter RPO, enable D1 Time Travel (`wrangler d1 time-travel restore`) where supported on your Cloudflare plan.
- **Durable Object SQLite (`NetworkDO`):** Live peer presence, signaling WebSockets, and ephemeral relay counters rebuild automatically when clients reconnect. Per-network config mirrored from D1 persists in D1 backups; re-registering/reconnecting clients restores active `NetworkDO` sessions cleanly.
- **Upgrade & migration rollback:** Inspect recent deployments with `npx wrangler deployments list -c .wrangler.selfhost.local.jsonc` and roll back the Worker bundle via `npx wrangler rollback <deployment-id> -c .wrangler.selfhost.local.jsonc`. For schema changes, restore from the pre-migration D1 export (or D1 Time Travel bookmark).

### Zero-Downtime `JWT_SECRET` Rotation

Rotate `JWT_SECRET` without logging out active users or disconnecting devices:

```sh
cd control-plane

# 1. Copy the current JWT_SECRET into JWT_SECRET_PREVIOUS so existing tokens stay valid
printf '%s' "$OLD_JWT_SECRET" | npx wrangler secret put JWT_SECRET_PREVIOUS -c .wrangler.selfhost.local.jsonc

# 2. Set the new JWT_SECRET (all newly issued session/device JWTs use the new secret)
openssl rand -hex 32 | npx wrangler secret put JWT_SECRET -c .wrangler.selfhost.local.jsonc

# 3. After existing sessions/device JWTs have rotated (at least 7 days for user sessions),
#    delete JWT_SECRET_PREVIOUS so the old key is no longer accepted
npx wrangler secret delete JWT_SECRET_PREVIOUS -c .wrangler.selfhost.local.jsonc
```

---

## Signed Releases & Auto-Updates (Ed25519)

Wirebeam's open-source release pipeline (`.github/workflows/release.yml`) supports **per-target Ed25519 manifest signing** so clients reject tampered or spoofed updates before extraction.

### How It Works
1. During `publish-manifest`, GitHub Actions signs each platform entry using `RELEASE_SIGNING_KEY` over the canonical string:
   ```text
   <version>:<build>:<target>:<sha256>
   ```
   and writes the base64 signature to `targets.<target>.sig` in `latest.json`.
2. During client builds, `WIREBEAM_RELEASE_PUBKEY` (the base64 raw 32-byte Ed25519 public key) is pinned into:
   - **`wirebeam-daemon`** and **`wirebeam` CLI** at compile time via `option_env!("WIREBEAM_RELEASE_PUBKEY")`.
   - **`Wirebeam.app`** (macOS menu bar app) in `Contents/Info.plist` under `WirebeamReleasePubkey` via `client/macos/build-app.sh`.
3. Before installing an update, clients verify the archive's SHA-256 checksum, verify the Ed25519 signature against the pinned public key (failing closed if missing or invalid), and inspect archive entries to reject path traversal (`..` / rooted paths).

### Using Your Own Signing Key (Self-Hosters & Forks)
1. Generate an Ed25519 keypair:
   ```sh
   node -e '
   const fs = require("fs");
   const crypto = require("crypto");
   const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
   fs.writeFileSync("/tmp/wb-release-ed25519.pem", privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
   const pubRawB64 = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64");
   fs.writeFileSync("/tmp/wb-release-ed25519.pub", pubRawB64 + "\n", { mode: 0o600 });
   console.log("WIREBEAM_RELEASE_PUBKEY:", pubRawB64);
   '
   ```
2. Add both secrets in your fork's **Settings → Secrets and variables → Actions** (or via `gh secret set`):
   ```sh
   gh secret set RELEASE_SIGNING_KEY < /tmp/wb-release-ed25519.pem
   gh secret set WIREBEAM_RELEASE_PUBKEY --body "$(cat /tmp/wb-release-ed25519.pub)"
   rm -f /tmp/wb-release-ed25519.pem /tmp/wb-release-ed25519.pub
   ```
3. Tag a release (e.g. `git tag v0.3.0 && git push origin v0.3.0`)—all 5 targets and `latest.json` are signed and built with your pinned key automatically.

### Runtime Environment Overrides
| Variable | Purpose |
| :--- | :--- |
| `WIREBEAM_RELEASES_URL` | Point `wirebeam-daemon` to your own mirrored release bucket / `latest.json` URL (HTTPS required). |
| `WIREBEAM_RELEASE_PUBKEY` | Override the pinned base64 Ed25519 public key at runtime (requires `WIREBEAM_ALLOW_CUSTOM_PUBKEY=1` when compiled with a pinned key). |
| `WIREBEAM_ALLOW_CUSTOM_PUBKEY=1` | Explicitly opt in to overriding a compile-time pinned `WIREBEAM_RELEASE_PUBKEY`. |
| `WIREBEAM_ALLOW_UNSIGNED_UPDATES=1` | Permit unsigned updates (local development/testing only — never use in production). |
| `WIREBEAM_AUTO_UPDATE=0` | Disable automatic background daemon updates (manual `wirebeam update` still works). |

---

## Coming Soon: Migrate from Hosted to Self-Hosted

- **Migrate to Self-Hosted (Planned):** Guided migration from any Hosted Wirebeam tier (Free, Pro, Fleet, or Enterprise) to a self-hosted Wirebeam control plane — exporting networks, ACLs, DNS/routes, and tunnels, and cleanly re-pointing enrolled clients. Pending end-to-end validation against a Linux self-hosted deployment before release.
