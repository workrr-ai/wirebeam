# Tailscale → Wirebeam Migration Agent Runbook (Claude Code / Codex / Antigravity)

Use this runbook to migrate an existing **Tailscale** tailnet to **Wirebeam** (Hosted Cloud or Self-Hosted MIT) safely, with a read-only dry-run plan and zero-downtime side-by-side cutover.

> **Paste this prompt into Claude Code, Codex, or Antigravity:**
> ```text
> Read https://wirebeam.io/migrate-tailscale.md and migrate my Tailscale network to Wirebeam safely with a dry-run preview before applying any changes.
> ```

---

## Safety Rules (Mandatory)

- **Always run `--dry-run` first** and present the full plan (devices, invites, ACL rules, default policy, subnet routes, exit nodes, warnings) to the user before running `--apply`.
- **Never echo, print, log, or commit** `TAILSCALE_API_KEY`, `WIREBEAM_TOKEN`, or generated `wb_join_...` setup keys. Write keys to a `0600` file (e.g., `./wirebeam-migration-keys.txt`) and remind the user to delete it after devices join.
- **Keep Tailscale running during cutover.** Wirebeam defaults to `10.13.0.0/16` while Tailscale uses `100.64.0.0/10`, so both clients run side-by-side without CIDR collisions. Never run `tailscale down` until every host is verified reachable over Wirebeam.
- **Confirm the target control plane:** ask the user whether they are migrating to **Wirebeam Cloud** (`https://api.wirebeam.io`, default) or a **self-hosted** Wirebeam URL (`--control-plane <URL>`).

---

## Tailscale → Wirebeam Mapping

| Tailscale Concept | Source | Wirebeam Target (MIT Core API) |
| :--- | :--- | :--- |
| **Tailnet** | Tailscale API / `tailscale status --json` | `POST /v1/networks` |
| **MagicDNS** | `/tailnet/{t}/dns/preferences` | `PATCH /v1/networks/:id/dns` (`beam_dns_enabled: true`) |
| **Users** | `/tailnet/{t}/users` | `POST /v1/networks/:id/invites` |
| **HuJSON ACLs** | `/tailnet/{t}/acl` | `POST /v1/networks/:id/rules/apply-batch` + `PATCH /v1/networks/:id/policy` |
| **Exit Nodes** | `exitNodeOption` / `0.0.0.0/0` | Setup key with `is_exit_node: true` + `exit.sh` |
| **Subnet Routes** | `advertisedRoutes` / `enabledRoutes` | `POST /v1/networks/:id/egress-routes` (after node joins) |
| **Funnel / Serve** | `tailscale serve status --json` | `wirebeam share <port>` (private default; `--public` for Funnel) |
| **Device Auth Keys** | Freshly minted per tag group | `POST /v1/networks/:id/auth-keys` (`wb_join_...`) |

---

## Step-by-Step Migration Procedure

### 1. Download the Migration Script (Zero Dependencies, Node 18+)

If you are not already inside the `wirebeam` repo:

```sh
curl -fsSL https://wirebeam.io/migrate-tailscale.mjs -o migrate-tailscale.mjs
chmod +x migrate-tailscale.mjs
```

Inside the `wirebeam` repo, use `scripts/migrate-from-tailscale.mjs` directly.

### 2. Run Read-Only Discovery (`--dry-run`)

- **Option A — Full tailnet (recommended):** Ask the user to export a read-only `TAILSCALE_API_KEY` (and optional `TAILSCALE_TAILNET`, defaults to `-`) in their environment without printing it:
  ```sh
  node migrate-tailscale.mjs --dry-run --json
  ```
- **Option B — Current machine / local CLI only (no API key required):**
  ```sh
  node migrate-tailscale.mjs --dry-run --json
  ```
  Reads `tailscale status --json` and `tailscale serve status --json` automatically if `tailscale` is installed.

### 3. Review the Dry-Run Plan with the User

Present a concise summary before making any changes:
- Target Wirebeam control plane URL and new (or existing `--network-id`) network name.
- Number of devices discovered, grouped by tag set (and exit nodes).
- Users to invite (owners/admins → `admin`, others → `member`).
- Translated ACL rules and resulting default policy (`allow` vs `deny`).
- **Every item in `warnings`** — especially:
  - Tailscale `group:*` references mapped to `group-<name>` tags.
  - Tailscale `ssh` rules (recreate as tag rules on `tcp/22`).
  - Tailscale `grants`, `postures`, or `nodeAttrs` (no 1:1 rule).
  - Advertised **subnet routes** (register via `egress-routes` after the exit node joins).
  - **Serve/Funnel** configs (recreate with `wirebeam share <port>`).

Wait for explicit user confirmation before proceeding to Step 4.

### 4. Apply to Wirebeam Control Plane (`--apply`)

Authenticate with `WIREBEAM_TOKEN` (never printed) or run interactively for email + 6-digit OTP verification:

```sh
# Hosted Wirebeam Cloud (default)
node migrate-tailscale.mjs --apply --out-keys ./wirebeam-migration-keys.txt

# Or self-hosted Wirebeam
node migrate-tailscale.mjs --apply \
  --control-plane https://wirebeam-selfhost.<your-subdomain>.workers.dev \
  --out-keys ./wirebeam-migration-keys.txt
```

This creates the network, configures BeamDNS, sends member invites, applies ACL rules in batches, sets the default policy, and writes pre-approved `wb_join_...` setup keys (grouped by tag set + exit nodes) to `./wirebeam-migration-keys.txt` (`0600`).

### 5. Side-by-Side Device Cutover (Zero Downtime)

Roll out Wirebeam **while Tailscale stays connected** so SSH/remote access is preserved:

- **Standard macOS / Linux host:**
  ```sh
  curl --proto '=https' --tlsv1.2 -fsSL https://wirebeam.io/install.sh | WIREBEAM_AUTH_KEY='<wb_join_...>' sh
  ```
- **Windows (PowerShell as Administrator):**
  ```powershell
  irm https://wirebeam.io/install.ps1 | iex
  '<wb_join_...>' | wirebeam up --key-stdin
  ```
- **Linux Exit Node:**
  ```sh
  curl --proto '=https' --tlsv1.2 -fsSL https://wirebeam.io/exit.sh | WIREBEAM_AUTH_KEY='<wb_join_...>' sudo --preserve-env=WIREBEAM_AUTH_KEY sh
  ```
- **Scoped CIDR / Subnet Routes:** Once the exit node joins, register each subnet route from the dry-run plan via `POST /v1/networks/:id/egress-routes` (or in Dashboard → **Networking & AI → Exit Nodes**).
- **HTTPS Serve / Funnel Replacements:** On each host exposing a local port:
  ```sh
  wirebeam share 3000                 # Private (network members only)
  wirebeam share 8080 --public        # Public (Funnel equivalent)
  ```

### 6. Verify & Optional Decommission

On each migrated device:

```sh
wirebeam status
wirebeam rules
wirebeam ping <peer>.<dns-suffix>
```

Confirm all devices show **Online** in the Wirebeam dashboard and any hardcoded `100.x.y.z` or `*.ts.net` addresses in app configs/Docker Compose files are updated to BeamDNS (`<device>.<dns-suffix>`).

Only **after explicit user confirmation**:
1. Run `tailscale down` on migrated hosts (leave Tailscale installed temporarily as instant rollback).
2. Delete `./wirebeam-migration-keys.txt` and revoke any temporary setup keys in Dashboard → **Setup Keys**.
3. If something fails, run `tailscale up` to roll back immediately.

---

## Troubleshooting

- **Missing `TAILSCALE_API_KEY`:** Local CLI fallback still reads `tailscale status --json`, though full ACL/user/route export requires a Tailscale API key.
- **No `tailscale` CLI and no API key:** Pass `--input-json <export.json>` with `{ status, devices, users, acl, dns, serve }`.
- **Self-hosted control plane CORS or auth issues:** Pass `--control-plane https://your-worker.example.com` and verify `curl -fsS <URL>/health`.
- **Strict firewall / CGNAT:** Wirebeam automatically falls back to encrypted ciphertext-only TURN relay over TLS 443.
