# Cloudflare-Edge HTTPS Tunnels

Expose any local HTTP or HTTPS web app (such as `localhost:3000`, Home Assistant, dev previews, or an internal mesh IPv4 service) over **Cloudflare Universal SSL** (`https://<slug>-<network>.wirebeam.app` or `https://<slug>-<network>.wirebeam.dev`) with **zero open firewall ports**—**private to your Wirebeam network members by default**.

---

## Quick Start

### CLI

```sh
# Expose localhost:3000 as a private HTTPS tunnel (network members only)
wirebeam share 3000

# Custom slug, domain, label, and public access (anyone with link)
wirebeam share 8080 --slug demo --domain wirebeam.dev --label "Demo App" --public

# Short common slugs like app, api, or admin work because every tunnel is scoped to your network
wirebeam share 3000 --slug app

# Proxy to a local HTTPS origin or an IPv4 inside your mesh CIDR
wirebeam share 8443 --https --host 127.0.0.1
wirebeam share 8123 --host 10.13.0.12 --slug home-assistant

# List, toggle access mode, or delete tunnels (short slug or full slug both work)
wirebeam tunnel list
wirebeam tunnel access demo private
wirebeam tunnel access demo-<network>.wirebeam.dev public
wirebeam tunnel rm demo
```

### Dashboard

Open **Dashboard → Tunnels → + New Tunnel** (full-width inline panel):

| Field | Example | Notes |
| :--- | :--- | :--- |
| **Device** | `macbook-pro` | Approved device hosting or reaching the target service. |
| **Target port** | `3000` | Port `1`–`65535`. |
| **Slug** | `demo` | Optional (`1`–`32` chars, lowercase letters, digits, hyphens). Automatically scoped to `<slug>-<network>` (total ≤ 63 chars). |
| **Domain** | `wirebeam.app` | Choose from configured `TUNNEL_BASE_DOMAINS` (`wirebeam.app`, `wirebeam.dev` on Hosted Cloud). |
| **Target host** | `127.0.0.1` | Loopback (`127.0.0.1` / `localhost`) or an IPv4 strictly inside your network's mesh `/16` CIDR. |
| **Scheme** | `http` / `https` | Protocol used by `wirebeam-daemon` when connecting to the local target. |
| **Access mode** | `private` / `public` | **Private** (network members only, default) or **Public** (anyone with the link). |
| **Label** | `Home Assistant` | Optional human-readable description. |

---

## Access Modes

- **Private (Default):** Visitors must sign in to Wirebeam and belong to the tunnel's network. The edge redirects unauthenticated requests through `/v1/tunnels/auth` (60-second single-use handoff token → 12-hour `__Host-wb_tunnel` session cookie scoped to that tunnel host). The `__Host-wb_tunnel` cookie is strictly **stripped before forwarding** to your local app.
- **Public:** Anyone with the `https://<slug>.<domain>` URL can reach the service. Switch modes anytime with `wirebeam tunnel access <target> <private|public>` or in the **Tunnels** dashboard tab.

---

## Multi-Domain Support

- **Hosted Cloud (`wirebeam.io`):** Supports `*.wirebeam.app` (default) and `*.wirebeam.dev` (`TUNNEL_BASE_DOMAINS=wirebeam.app,wirebeam.dev`).
- **Self-Hosted (MIT):** Configure one or more comma-separated wildcard domains via `TUNNEL_BASE_DOMAINS` and matching Cloudflare wildcard Worker routes (e.g. `*.tunnels.example.com/*`). See [Self-Hosting Guide → Optional: Enable HTTPS Edge Tunnels](SELF-HOSTING.md#optional-enable-https-edge-tunnels-tunnel_base_domains).

## Custom Cloudflare Tunnel Domains & DNS Drift Repair

Attach your own Cloudflare domain (e.g. `app.yourdomain.com`) to any HTTPS Tunnel:

1. Connect your Cloudflare account in **Dashboard → Settings → Cloudflare Account** using an API token with `Zone:Read` & `DNS:Edit` scopes (encrypted at rest via AES-256-GCM + AAD; see [`SETTINGS-ALERTS.md`](SETTINGS-ALERTS.md)).
2. Open **Dashboard → Tunnels**, pick a tunnel, and assign your custom hostname via **Custom Domain**. Wirebeam creates and manages the DNS record automatically.
3. **DNS Drift Detection & 1-Click Repair:** If the DNS record is later altered or deleted in Cloudflare, Wirebeam flags the tunnel with a drift warning, emits a `tunnel.dns_drift` alert (if enabled in **Settings → Alerts & Notifications**), and exposes a **1-Click Repair** action to restore the record.

---

## Architecture & Limits

1. Inbound HTTPS requests terminate at Cloudflare's edge (Universal SSL) on the matching wildcard Worker route.
2. The Worker validates access mode, then forwards the request over the target device's **existing outbound control WebSocket** (`NetworkDO` → `client/crates/wirebeam-daemon/src/tunnel.rs`) in **256 KiB chunks**.
3. `wirebeam-daemon` executes the HTTP/HTTPS request locally against the configured target and streams the response back through the edge.

| Limit | Value |
| :--- | :--- |
| **Max request body** | **10 MiB** (`413 Payload Too Large` above limit) |
| **Max response body** | **15 MiB** |
| **Private session TTL** | **12 hours** (`__Host-wb_tunnel` cookie; 60s auth handoff) |
| **Hosted Cloud bandwidth** | Unmetered (fair-use request & concurrency limits; does not count against monthly TURN relay allowance) |
| **Self-Hosted quota** | Unlimited |

---

## Security Guardrails

- **SSRF Protection:** Target host is strictly validated to loopback (`127.0.0.1` / `localhost`) or an IPv4 address strictly inside the network's assigned mesh `/16` CIDR—blocking arbitrary LAN, link-local, and cloud metadata endpoints.
- **Header & Cookie Hygiene:** Hop-by-hop headers (`connection`, `keep-alive`, `transfer-encoding`, `host`, `content-length`, etc.) and Wirebeam's `__Host-wb_tunnel` auth cookie are stripped before forwarding to the upstream app.
- **Device Ownership Enforcement:** Devices can only create, update, or delete tunnels belonging to their own `node_id`.
- **Reserved Slugs:** System names (`www`, `app`, `api`, `dev`, `admin`, `staging`, `mail`, `auth`, `docs`, `cdn`, `ai`, `turn`, `relay`, `wirebeam`, `tunnel`, `tunnels`, etc.) are rejected.
- **Audit Logging:** Every `tunnel.created`, `tunnel.updated`, and `tunnel.deleted` event is recorded in the network audit log.
