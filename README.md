<div align="center">

<img src="control-plane/public/favicon.svg" alt="Wirebeam logo" width="72" height="72" />

# Wirebeam

**Super easy, zero-bloat mesh WireGuard VPN.**  
A tiny ~10 MB **Rust** client (`boringtun` + `tokio`), 1-command setup, visual rules (zero HuJSON), and 1-click **MIT** self-hosting on Cloudflare.

[![License: MIT](https://img.shields.io/badge/License-MIT-2563EB.svg)](LICENSE)
[![Release](https://img.shields.io/badge/Release-v0.3.0-111827.svg)](https://github.com/workrr-ai/wirebeam/releases)
[![CI](https://github.com/workrr-ai/wirebeam/actions/workflows/ci.yml/badge.svg)](https://github.com/workrr-ai/wirebeam/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Client-Rust%20%2B%20boringtun-DEA584.svg)](client/Cargo.toml)
[![Cloudflare Workers](https://img.shields.io/badge/Control%20Plane-Cloudflare%20Workers-F38020.svg)](control-plane/wrangler.selfhost.jsonc)
[![Free Tier](https://img.shields.io/badge/Free-Unlimited%20Users%20%26%20Devices%20%7C%205%20GB%20Relay-16A34A.svg)](#pricing--plans)

**[Use Free on Wirebeam Cloud](https://wirebeam.io)** · **[Pricing & Plans](#pricing--plans)** · **[1-Click Self-Host](#1-click-self-hosting-on-cloudflare-free-forever)** · **[Quick Start](#60-second-visual-quick-start)** · **[Compile from Source](#building--compiling-from-source)** · **[Docs](https://wirebeam.io/docs)** · **[Releases](https://github.com/workrr-ai/wirebeam/releases)**

<br />

<img src="control-plane/public/images/hero-mesh.png" alt="Laptops and servers connected in a clean Wirebeam mesh network" width="90%" />

</div>

---

## Pricing & Plans

**Unlimited users, unlimited devices, unlimited direct P2P WireGuard, zero per-seat tax, and fallback relay allowances with no overages.**

| | Self-Hosted (MIT) | Hosted Free | Hosted Relay Pro | Hosted Fleet Ops | Enterprise |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Price** | **$0 forever** | **$0/mo** *(no card)* | **$20/mo flat** *(no seat tax)* | **$99/mo flat** *(self-serve)* | **Custom** |
| **Users** | Unlimited | Unlimited | Unlimited | Unlimited | Unlimited |
| **Devices** | Unlimited | Unlimited | Unlimited | Unlimited | Unlimited |
| **Direct WireGuard P2P** | Unlimited | Unlimited | Unlimited | Unlimited | Unlimited |
| **Exit Nodes** | Unlimited *(your own devices)* | Unlimited *(your own devices)* | Unlimited *(your own devices)* | Unlimited *(your own devices)* | Unlimited *(your own devices)* |
| **Static Egress & Scoped CIDR Routes** | Included (`exit.sh`, AWS CFN, CIDR) | Included (`exit.sh`, AWS CFN, CIDR) | Included (`exit.sh`, AWS CFN, CIDR) | Included (`exit.sh`, AWS CFN, CIDR) | Included + custom |
| **Wirebeam AI** | — *(Wirebeam Cloud Pro+)* | — | Opt-in, 65 models (credits or BYOC) | Opt-in, 65 models (credits or BYOC) | Custom policies & limits |
| **HTTPS Tunnels** | Included *(your `TUNNEL_BASE_DOMAINS`)* | `*.wirebeam.app` / `.dev` (fair-use) | `*.wirebeam.app` / `.dev` | `*.wirebeam.app` / `.dev` | Custom domains & quotas |
| **Custom Tunnel Domains & BYO Cloudflare (BYOC)** | — *(Wirebeam Cloud Pro+)* | — | Included (`app.yourdomain.com`, $0 AI fee) | Included (`app.yourdomain.com`, $0 AI fee) | Custom domains & quotas |
| **SSO Apps (OIDC & Device Gate)** | — *(Wirebeam Cloud Pro+)* | — | Included (`ES256`, PKCE `S256`, App Gate) | Included + Org OIDC SSO | Custom claims & SLA |
| **Fleet Automation (IPAM, Quarantine, GitOps, API)** | Basic bulk & CSV/JSON/SSH export | Basic bulk & CSV/JSON/SSH export | Basic bulk & CSV/JSON/SSH export | **Full Fleet Ops** (IPAM, Quarantine, Hygiene, IaC, API Tokens, Webhooks, Org SSO) | Full + SCIM/SAML/SIEM |
| **Reports, Audit Logs & Exports** | Audit Log API included (`GET /v1/networks/:id/audit-logs`, Owner/Admin); Pro reports/exports exclusive to Cloud Pro+ | Basic summary *(via Cloud)* | Full Pro reports, audit logs & CSV/JSON | Full Pro reports, audit logs & CSV/JSON | Custom audit & SLA |
| **Alerts & Notifications** | Email + Slack/Discord/JSON webhooks | Email + Slack/Discord/JSON webhooks | Email + Slack/Discord/JSON webhooks | Email + Slack/Discord/JSON + HMAC | Custom routing |
| **Hosted Relay Fallback (TURN)** | Optional own Cloudflare TURN keys | **5 GB/mo** allowance *(no overages)* | **100 GB/mo** allowance *(no overages)* | **500 GB/mo** allowance *(no overages)* | Custom relay quotas |
| **Networks & Approval** | Unlimited self-hosted | 1 network + device approval | Managed networks + device approval | Managed networks + IPAM profiles | Custom |
| **Access Rules (ACLs)** | Visual tag/port rules + Default-Deny | Visual tag/port rules + Default-Deny | Visual tag/port rules + Default-Deny | Visual + GitOps JSON sync | Custom policy + audit |
| **Key Expiry & Management** | 180d expiry + Setup Key limits/revoke | 180d expiry + Setup Key limits/revoke | 180d expiry + Setup Key limits/revoke | 180d expiry + auto-hygiene pruning | Enterprise roadmap / custom contract *(upstream SSO/SAML, SCIM, dedicated SLA)* |
| **Hosting & Management** | 1-click Cloudflare Workers (MIT Core) | Wirebeam Cloud | Wirebeam Cloud | Wirebeam Cloud | Dedicated SLA |
| **Get Started** | [Self-host in 1 click](#1-click-self-hosting-on-cloudflare-free-forever) | [Start free](https://wirebeam.io) | [Upgrade to Pro](https://wirebeam.io/#pricing) | [Upgrade to Fleet Ops](https://wirebeam.io/#pricing) | [enterprise@wirebeam.io](mailto:enterprise@wirebeam.io) |

> **Direct peer-to-peer WireGuard traffic is always unlimited** on every tier—including Hosted Free and Self-Hosted. Love Wirebeam? [Support open-source development on GitHub Sponsors](https://github.com/sponsors/workrr-ai).

---

## Why Wirebeam? (Wirebeam vs. Tailscale)

Tailscale is built for large enterprises. Wirebeam is built for developers, homelabs, and small teams who want the magic without the enterprise baggage.

| Feature | Wirebeam | Tailscale |
| :--- | :--- | :--- |
| **10-person team cost** | **$0/mo** (unlimited users, 5 GB relay) or **$20/mo** (100 GB fallback relay, no overages) | $80/mo ($8/user/mo Standard) |
| **Self-hosting** | **1-click Cloudflare deploy (MIT, unlimited)** | Closed source (requires third-party Headscale) |
| **Access rules (ACLs)** | **Visual rule builder + Default-Deny Zero-Trust** | Manual HuJSON policy file |
| **Static Egress & Scoped Routes** | **BYO-Cloud `exit.sh`, AWS CFN & CIDR routes** | Manual subnet router / exit config |
| **Wirebeam AI** | **Zero-key `http://ai.<network>.wirebeam.io/v1` (mesh-only, 65 models, credits or BYOC)** | Not included |
| **HTTPS Edge Tunnels** | **`wirebeam share 3000` (`*.wirebeam.app` / `.dev`, private default)** | Funnel (public only, no auth gate) |
| **Client footprint** | **~10 MB RAM** (Rust / `boringtun`) | ~40–80 MB RAM (Go) |
| **Setup friction** | **1-command join & direct P2P** | Multi-step enterprise console |
| **Best fit** | Developers, homelabs & small teams | Large orgs with enterprise compliance |

### 1-Click Migrate from Tailscale (AI Prompt or Script)

Wirebeam defaults to `10.13.0.0/16` and runs cleanly alongside Tailscale (`100.64.0.0/10`) for zero-downtime cutover.

- **AI Agent Prompt** (Claude Code, Codex, or Antigravity):
  ```text
  Read https://wirebeam.io/migrate-tailscale.md and migrate my Tailscale network to Wirebeam safely with a dry-run preview before applying any changes.
  ```
- **Zero-Dependency Script** (Node 18+, dry-run by default):
  ```sh
  curl -fsSL https://wirebeam.io/migrate-tailscale.mjs -o migrate-tailscale.mjs
  node migrate-tailscale.mjs --dry-run
  node migrate-tailscale.mjs --apply --out-keys ./wirebeam-migration-keys.txt
  ```

See **[`docs/AGENT-MIGRATE-TAILSCALE.md`](docs/AGENT-MIGRATE-TAILSCALE.md)** for full safety rules, Tailscale → Wirebeam mapping, HuJSON ACL translation, and rollback steps.

---

## 60-Second Visual Quick Start

<p align="center">
  <img src="docs/images/quickstart-steps.png" alt="Get connected in 60 seconds: 1. Install, 2. Connect, 3. Private Mesh Live" width="100%" />
</p>

### macOS & Linux

```sh
# 1. Install Wirebeam (CLI, background daemon, and macOS menu bar app)
curl -fsSL https://wirebeam.io/install.sh | sh

# 2. Authenticate with email (6-digit code) and connect to your mesh
wirebeam up
```

### Windows (PowerShell as Administrator)

```powershell
# 1. Install wirebeam.exe, wirebeam-daemon.exe, signed wintun.dll, and background service
irm https://wirebeam.io/install.ps1 | iex

# 2. Authenticate and connect
wirebeam up
```

### One-Shot Headless / Setup Key Join

Generate a Setup Key (`wb_join_...`) in your Wirebeam dashboard (Hosted Free or Self-Hosted) to install and join a server or container in a single command:

```sh
# macOS / Linux (install + join)
curl --proto '=https' --tlsv1.2 -fsSL https://wirebeam.io/install.sh | WIREBEAM_AUTH_KEY=<wb_join_...> sh

# Or on any OS where Wirebeam is already installed
printf '%s\n' "<wb_join_...>" | wirebeam up --key-stdin
```

---

## Platform Installation Guides

For service logs, firewall configuration, uninstalling, and advanced setups, see the full **[Installation Guide (`docs/INSTALLATION.md`)](docs/INSTALLATION.md)**.

### macOS (Apple Silicon & Intel)

<p align="center">
  <img src="docs/images/macos-install-guide.png" alt="macOS visual setup: 1. Drag to Applications, 2. Open from Menu Bar, 3. Mesh Connected" width="100%" />
</p>

- **Direct DMG downloads** (menu bar app + CLI):
  - Apple Silicon (`arm64`): [`Wirebeam-aarch64-apple-darwin.dmg`](https://wirebeam.io/releases/Wirebeam-aarch64-apple-darwin.dmg)
  - Intel (`x86_64`): [`Wirebeam-x86_64-apple-darwin.dmg`](https://wirebeam.io/releases/Wirebeam-x86_64-apple-darwin.dmg)
- **One-line installer** (installs `Wirebeam.app` to `/Applications`, CLI/daemon to `/usr/local/bin`, and enables the root `io.wirebeam.daemon` LaunchDaemon):
  ```sh
  curl -fsSL https://wirebeam.io/install.sh | sh
  ```
- **Homebrew Cask** (manifest included at [`packaging/homebrew/Casks/wirebeam.rb`](packaging/homebrew/Casks/wirebeam.rb) — see [`packaging/README.md`](packaging/README.md)).

> **Gatekeeper note:** Current direct `.dmg` builds are ad-hoc signed. On first launch, if macOS displays an unidentified developer warning, **right-click `Wirebeam.app` → Open → Open**.

### Linux (`x86_64` & `arm64`)

- **One-line installer** (installs `/usr/local/bin/wirebeam` and `/usr/local/bin/wirebeam-daemon`, plus enables `/etc/systemd/system/wirebeam-daemon.service` with `CAP_NET_ADMIN`):
  ```sh
  curl -fsSL https://wirebeam.io/install.sh | sh
  ```
- **Direct tarball downloads:**
  - `x86_64`: [`wirebeam-x86_64-unknown-linux-gnu.tar.gz`](https://wirebeam.io/releases/wirebeam-x86_64-unknown-linux-gnu.tar.gz)
  - `arm64` (`aarch64`): [`wirebeam-aarch64-unknown-linux-gnu.tar.gz`](https://wirebeam.io/releases/wirebeam-aarch64-unknown-linux-gnu.tar.gz)
- **Tailscale coexistence:** Wirebeam defaults to the `10.13.0.0/16` mesh subnet so it runs cleanly alongside Tailscale (`100.64.0.0/10`) without CIDR collisions.

### Windows (`x86_64`)

- **PowerShell (Run as Administrator):**
  ```powershell
  irm https://wirebeam.io/install.ps1 | iex
  ```
  Automatically verifies SHA-256, installs `wirebeam.exe`, `wirebeam-daemon.exe`, and signed `wintun.dll` into `C:\Program Files\Wirebeam`, adds it to `PATH`, and registers/starts the `WirebeamDaemon` scheduled task running as `SYSTEM`.
- **Manual ZIP download:** [`wirebeam-x86_64-pc-windows-msvc.zip`](https://wirebeam.io/releases/wirebeam-x86_64-pc-windows-msvc.zip)

### Docker & Proxmox LXC

**Docker:**
```sh
docker build -f packaging/docker/Dockerfile -t wirebeam .
docker run -d --name wirebeam \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  -e WIREBEAM_CONFIG_DIR=/var/lib/wirebeam \
  -v wirebeam-data:/var/lib/wirebeam \
  wirebeam

docker exec wirebeam wirebeam up --key <wb_join_...>
```

**Proxmox LXC (behind CGNAT):**  
Add the following to `/etc/pve/lxc/<CTID>.conf` so the container can create a TUN device:
```conf
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
```
When UDP is blocked by CGNAT or a corporate firewall, Wirebeam automatically falls back to encrypted ciphertext-only relay over TLS 443.

### Mobile (iOS & Android)

Wirebeam includes native **iOS** (`mobile/ios/` SwiftUI + `NEPacketTunnelProvider`) and **Android** (`mobile/android/` Kotlin Jetpack Compose + `VpnService`) clients backed by the shared Rust C-ABI bridge ([`client/crates/wirebeam-ffi`](client/crates/wirebeam-ffi)). Cloud releases publish signed [`Wirebeam-android.apk`](https://wirebeam.io/releases/Wirebeam-android.apk) and [`WirebeamFFI-ios.xcframework.zip`](https://wirebeam.io/releases/WirebeamFFI-ios.xcframework.zip). See **[`docs/MOBILE.md`](docs/MOBILE.md)** and **[`packaging/README.md`](packaging/README.md)** for build scripts and store packaging steps.

---

## Wirebeam AI (`http://ai.<network>.wirebeam.io/v1`)

Opt-in and **off by default** (in the **Networking & AI** section of the dashboard). Give every approved device on your mesh zero-key, OpenAI-compatible AI resolved locally via **BeamDNS** (`ai.<network>.wirebeam.io`, never public DNS) and authenticated by device identity—no API keys on disk.

- **65 Models Across 16 Providers:** Frontier models via Cloudflare AI Gateway Unified Billing (**Anthropic** Claude, **OpenAI** GPT, **Google** Gemini, **xAI** Grok) plus **Cloudflare Workers AI** open-weight chat, embeddings, and audio STT (Llama, DeepSeek, Kimi, GLM, Qwen, Whisper, Deepgram Nova 3) with **18 `wb/*` short aliases**.
- **Endpoints:** `GET /v1/models`, `POST /v1/chat/completions` (SSE streaming + tools), `POST /v1/embeddings`, `POST /v1/audio/transcriptions` (up to 25 MB).
- **Tag AI Policies & Per-Model RPM:** Default-deny, model filter chips & search, unified **Tag Picker** & bulk device tagging, daily/monthly USD spend caps per device (UTC), and **per-model RPM limits**.
- **Reports → Wirebeam AI:** Track monthly spend, tokens, latency, top devices, by model, by tag, 6-month trend, and CSV/JSON export.
- **Pricing:** **0% token markup** (exact Cloudflare rates) + transparent **5%** Stripe & gateway processing fee on **Hosted Relay Pro & Fleet Ops** prepaid credits (`+$10`/`+$25`/`+$100`, hard-stopped at `$0.00`), or **$0 Wirebeam AI fees** by connecting **Your Cloudflare (BYOC)** in **Settings → Cloudflare Account** (shared with custom tunnel domains; no Gateway ID required). Wirebeam AI is exclusive to **Wirebeam Cloud Pro & Fleet Ops**.
- **CLI check:** `wirebeam ai status`

See the full **[Wirebeam AI Guide (`docs/MESH-AI.md`)](docs/MESH-AI.md)** for the 65-model catalog, `wb/*` aliases, pricing table, SDK snippets, headers, and security model.

---

## Exit Nodes & Static Egress (BYO-Cloud & Scoped CIDR Routes)

Route all internet traffic or **only specific destination CIDRs** (e.g. partner APIs, RDS databases) through a dedicated static IPv4 Linux VPS in your own cloud (Hetzner, DigitalOcean, AWS, Oracle Free Tier)—zero IPv4 fees and automatic public IP-change detection.

```sh
# 1-line Linux exit node deploy (persists ip_forward=1, installs iptables, joins mesh)
curl --proto '=https' --tlsv1.2 -fsSL https://wirebeam.io/exit.sh | WIREBEAM_AUTH_KEY=<wb_join_...> sudo --preserve-env=WIREBEAM_AUTH_KEY sh

# Route all traffic through an approved exit node (or restore direct routing)
wirebeam exit-node us-east-egress
wirebeam exit-node off
```

See the full **[Exit Nodes & Static Egress Guide (`docs/STATIC-EGRESS.md`)](docs/STATIC-EGRESS.md)** for the 1-click AWS CloudFormation template (`control-plane/public/cloud/aws-egress-cfn.yaml`), `cloud-init`, Docker egress container, and Scoped CIDR Egress Routes.

---

## Cloudflare-Edge HTTPS Tunnels

Expose any local HTTP/HTTPS web app (or internal mesh IPv4 service) over **Cloudflare Universal SSL** (`https://<slug>-<network>.wirebeam.app` or `https://<slug>-<network>.wirebeam.dev`) with zero open firewall ports—**private to your Wirebeam network members by default**.

```sh
# Expose localhost:3000 as a private HTTPS tunnel (network members only)
wirebeam share 3000

# Custom slug (automatically scoped to your network), domain, label, and public link
wirebeam share 8080 --slug demo --domain wirebeam.dev --label "Demo" --public

# List, toggle access mode, or remove tunnels (short slug or full slug both work)
wirebeam tunnel list
wirebeam tunnel access demo private
wirebeam tunnel rm demo
```

See the full **[Cloudflare-Edge HTTPS Tunnels Guide (`docs/TUNNELS.md`)](docs/TUNNELS.md)** for multi-domain setup (`TUNNEL_BASE_DOMAINS`), custom Cloudflare domains with DNS drift repair, access modes, body limits (10 MiB req / 15 MiB resp), and SSRF security guardrails.

---

## SSO Apps (OIDC & Device Gate) & Settings

> **Availability:** Included on **Hosted Relay Pro (`$20/mo`) & Hosted Fleet Ops (`$99/mo`) — unlimited users**.

Turn Wirebeam into a standard **OpenID Connect 1.0** provider (`ES256`, PKCE `S256`) in **Dashboard → SSO Apps** with **zero DNS changes required**:

- **Device Gate (VPN-only, default):** Keep your app's own login while Wirebeam enforces a live, approved device and required tags (`wb_device_gate: true`).
- **Full SSO:** Authenticate team members (email OTP or **`@username`** username-only invites) plus device posture.
- **Local Daemon Attestation (`v0.2.13+`):** Loopback listener (`127.0.0.1:41823`, `WIREBEAM_ATTEST_ADDR`) stays alive when VPN is off to render a branded **VPN Required** page with Safari auto-redirect and server-side offline auto-poll.

See **[`docs/SSO-APPS.md`](docs/SSO-APPS.md)** for endpoints, claims, and policies, and **[`docs/SETTINGS-ALERTS.md`](docs/SETTINGS-ALERTS.md)** for the **Settings** tab (**Cloudflare Account**, **Alerts & Notifications** via email + Slack/Discord/JSON webhooks, and **Display & Timezone**).

---

## Wirebeam Fleet Ops ($99/mo Flat)

Self-serve B2B fleet management that includes **everything in Hosted Relay Pro** (Wirebeam AI, SSO Apps / Device Gate, Custom Tunnel Domains, BYO Cloudflare, and Pro Reports & Audit Logs), keeps **unlimited users, unlimited devices, and zero per-seat tax**, and adds **500 GB/mo** fallback relay allowance (5× Pro, no overages):

- **Device Quarantine & Auto-Hygiene:** Isolate compromised nodes to admin peers only, auto-prune stale/ephemeral devices, and set minimum client versions.
- **IPAM & Enrollment Profiles:** Subnet IP pools, static reservations, CSV pre-provisioning, collision policies, and 8-target deploy snippets (`shell`, `cloud_init`, `docker`, `k8s`, `ansible`, `terraform`, `macos_mdm`, `windows_mdm`).
- **IaC, GitOps, Scoped API Tokens & Signed Webhooks:** Ansible/Terraform inventory exports, JSON GitOps config export/import, scoped `wb_api_...` tokens, and HMAC-SHA256 `whsec_...` webhooks.
- **Org-Enforced OIDC SSO:** Google Workspace, Microsoft Entra ID, Okta, and Custom OIDC with domain discovery.

Basic multi-select bulk actions and CSV/JSON/SSH Config exports are included **free for everyone** in MIT Core. See **[`docs/FLEET-AND-ENTERPRISE.md`](docs/FLEET-AND-ENTERPRISE.md)** for the full endpoint matrix and Enterprise roadmap.

---

## 1-Click Self-Hosting on Cloudflare (Free Forever)

Deploy the clean standard homelab control plane (MIT licensed, unlimited devices & users, zero AI/billing bloat) to your own Cloudflare account in **one command**:

<p align="center">
  <img src="docs/images/selfhost-flow.png" alt="1-Click Self-Host on Cloudflare: 1. Clone Repo, 2. Run 1 Script, 3. Auto-Provisioned, 4. Unlimited Mesh" width="100%" />
</p>

```sh
git clone https://github.com/workrr-ai/wirebeam.git
cd wirebeam
./scripts/self-host.sh
```

**What `./scripts/self-host.sh` automates for you:**
1. Installs control-plane dependencies and checks Cloudflare authentication (`wrangler login`).
2. Creates your **D1 database** (`wirebeam`) and **R2 bucket** (`wirebeam-releases`).
3. Generates a local gitignored config (`control-plane/.wrangler.selfhost.local.jsonc`) from [`control-plane/wrangler.selfhost.jsonc`](control-plane/wrangler.selfhost.jsonc).
4. Applies all D1 database migrations and deploys the Cloudflare Worker + Durable Object (`NetworkDO`).
5. Generates and sets a random `JWT_SECRET`.

**Connect devices to your self-hosted control plane:**
```sh
# Interactive email sign-in against your own Worker URL
wirebeam up --control-plane https://wirebeam-selfhost.<your-subdomain>.workers.dev

# Or generate a Setup Key (wb_join_...) in your self-hosted dashboard and run:
wirebeam up --key <wb_join_...>
```

See **[`docs/SELF-HOSTING.md`](docs/SELF-HOSTING.md)** for manual deployment, custom domains, optional Cloudflare Realtime TURN relay setup (1,000 GB/mo free egress allowance), and upgrades.

**Option B: AI Agent Setup (Claude Code / Codex / Antigravity)**  
Copy `.env.selfhost.example` → `.env.selfhost` (gitignored), customize any optional domain/tunnel/TURN settings, and prompt your coding agent:
```text
Read docs/AGENT-SELF-HOST.md and deploy Wirebeam to my Cloudflare account using .env.selfhost.
```

---

## Complete CLI & Environment Reference

### CLI Commands (`wirebeam`)

Global flag: `--socket <PATH>` (default: `/var/run/wirebeam/daemon.sock` on Unix, with fallback to `$XDG_RUNTIME_DIR/wirebeam/daemon.sock` or `~/.config/wirebeam/daemon.sock`).

| Command | Flags / Args | Description |
| :--- | :--- | :--- |
| `wirebeam up` | `[--control-plane <URL>] [--key <wb_join_...>] [--name <HOST>]` | Connect to your mesh (auto-starts daemon and guides first-time login). |
| `wirebeam join <token>` | `[--name <HOST>]` | One-step join using a `wb_join_...` Setup Key (registers + brings tunnel up). |
| `wirebeam login` | `[--control-plane <URL>] [--key <tok>] [--network <ID> --auth-key <KEY>] [--email <ADDR>] [--name <HOST>]` | Authenticate and register this device without starting the tunnel. |
| `wirebeam down` | — | Disconnect the Wirebeam tunnel and clean routes. |
| `wirebeam status` | — | Show mesh status, assigned IP, key expiry countdown, scoped egress routes, active rules, and connected peers. |
| `wirebeam networks` | — | List enrolled, connected, and available (owned/invited) networks. |
| `wirebeam connect <network>` | `[--name <HOST>]` | Connect an additional network simultaneously (auto-enrolls if needed). |
| `wirebeam disconnect <network>` | — | Disconnect a single network while leaving others connected. |
| `wirebeam ping <host>` | `<host>` | Resolve a peer mesh DNS name (e.g. `<node>.wirebeam.io`). |
| `wirebeam exit-node` | `[<name>\|off]` | Route traffic via an approved exit node, or pass `off` / omit to clear. |
| `wirebeam rules` | — | Print active deterministic ACL rules synced from the control plane. |
| `wirebeam ai status` | — | Show whether Wirebeam AI is enabled, approved, and active, plus its local endpoint. |
| `wirebeam share <port>` | `[--slug <S>] [--domain <D>] [--public] [--host <IP>] [--https] [--label <L>]` | Create a Cloudflare-edge HTTPS tunnel to a local or mesh-CIDR port (private by default). |
| `wirebeam tunnel` | `list \| access <target> <private\|public> \| rm <target>` | List, toggle access mode, or remove HTTPS edge tunnels. |
| `wirebeam pubkey` | — | Ensure a local Curve25519 keypair exists and print its base64 public key. |
| `wirebeam update` | `[--releases-url <URL>]` | Download, verify SHA-256 + pinned Ed25519 signature, and install the latest CLI & daemon release. |
| `wirebeam version` | — | Show the installed Wirebeam CLI version. |

### Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `WIREBEAM_CONFIG_DIR` | `~/.config/wirebeam` (Linux root: `/var/lib/wirebeam`) | Directory storing `state.json` and `private.key` (`0600`). |
| `WIREBEAM_SOCKET` | `/var/run/wirebeam/daemon.sock` | Unix domain socket path for CLI ↔ daemon IPC (UID-verified via `peer_cred()`). |
| `WIREBEAM_IPC_ADDR` | `127.0.0.1:41821` | TCP loopback IPC address used on Windows (authenticated via `ipc.token`). |
| `WIREBEAM_DNS_ADDR` | `127.0.0.1:5353` | Local RFC 1035 DNS responder address for mesh names. |
| `WIREBEAM_AI_ADDR` | `<self_mesh_ip>:80` (dry-run: `127.0.0.1:41822`) | Bind address for the local-only Wirebeam AI HTTP proxy. |
| `WIREBEAM_ATTEST_ADDR` | `127.0.0.1:41823` | Loopback-only local daemon listener for OIDC Device Gate attestation. |
| `WIREBEAM_NO_TUN` | `false` (`0`) | Set to `1` or `true` to run the daemon in dry-run mode without creating a TUN interface. |
| `WIREBEAM_AUTO_UPDATE` | `1` (enabled) | Set to `0` to disable automatic background daemon updates (within 24h). |
| `WIREBEAM_RELEASES_URL` | `https://wirebeam.io/releases` | Override release manifest (`latest.json`) base URL in `wirebeam-daemon`. |
| `WIREBEAM_RELEASE_PUBKEY` | *(pinned at compile time)* | Override the base64 Ed25519 public key used to verify release manifests (requires `WIREBEAM_ALLOW_CUSTOM_PUBKEY=1` when a key is compiled in). |
| `WIREBEAM_ALLOW_CUSTOM_PUBKEY` | `0` (disabled) | Set to `1` to allow overriding the compile-time pinned `WIREBEAM_RELEASE_PUBKEY`. |
| `WIREBEAM_ALLOW_UNSIGNED_UPDATES` | `0` (disabled) | Set to `1` to permit unsigned updates (local dev/testing only — never enable in production). |
| `WIREBEAM_DOWNLOAD_URL` | `https://wirebeam.io/releases` | Override release base URL in `install.sh` / `install.ps1`. |
| `WIREBEAM_INSTALL_DIR` | `/usr/local/bin` (Windows: `Program Files\Wirebeam`) | Override binary installation directory. |

---

## How It Works & Zero-Knowledge Security

<p align="center">
  <img src="docs/images/architecture-diagram.png" alt="Wirebeam zero-knowledge architecture: direct WireGuard P2P, Cloudflare Edge control plane, and ciphertext-only TURN relay fallback" width="100%" />
</p>

- **Private Keys Never Leave Your Device:** Curve25519 keypairs are generated locally in Rust via `x25519-dalek` and wiped from memory with `zeroize` on drop. Stored as `0600` files inside `0700` directories on desktop CLI/daemon (the iOS app uses Apple Keychain)—never sent to servers or AI models.
- **Userspace WireGuard via `boringtun`:** Direct peer-to-peer UDP WireGuard tunnels across the `10.13.0.0/16` subnet, discovered via LAN/dual-stack IPv6, PCP/NAT-PMP/UPnP port mapping (with SSRF protection), dual-STUN (`stun.cloudflare.com:3478`), birthday-paradox NAT spraying, and bidirectional roaming.
- **Hibernating Control Plane:** Signaling, peer maps, live OS split-DNS config, scoped egress routes, and ACL updates flow over WebSockets to a per-network Cloudflare Durable Object (`NetworkDO`) using WebSocket Hibernation (zero idle compute duration).
- **Multi-Transport Ciphertext-Only Relay Fallback:** When symmetric NAT or strict firewalls block direct UDP, encrypted WireGuard ciphertext falls back automatically to RFC 5766 Cloudflare Realtime TURN ChannelData over **UDP, TLS 443, or TCP**—and automatically upgrades back to direct P2P when possible. Relay bytes (`relay_tx_bytes` / `relay_rx_bytes`) are metered separately from direct P2P traffic.
- **Deterministic Packet Filtering & Default-Deny Zero-Trust:** Access rules are enforced locally in Rust (`filter.rs`) with stateful bidirectional conntrack, IPv4 fragment rejection, strict cryptokey routing, and optional network-wide **Default-Deny** policy.
- **Signed Auto-Updates (Ed25519):** Release manifests carry per-target Ed25519 signatures pinned into `wirebeam`, `wirebeam-daemon`, and `Wirebeam.app`, failing closed on invalid or missing signatures.
- **Wirebeam AI Separation:** Optional and off by default. The local-only proxy (`ai_proxy.rs`) rejects non-local peers and strips caller auth headers. Prompts explicitly sent to `http://ai.<network>.wirebeam.io/v1` are processed by Cloudflare Workers AI and Cloudflare AI Gateway—separate from zero-knowledge P2P WireGuard traffic.

Read the full security architecture and disclosure policy in **[`SECURITY.md`](SECURITY.md)**.

---

## Building & Compiling From Source

Full cross-compilation, mobile FFI, and packaging instructions live in **[`docs/COMPILING.md`](docs/COMPILING.md)**.

```sh
# Rust client binaries (client/target/release/wirebeam & wirebeam-daemon)
cd client && cargo build --release

# Rust workspace test suite
cd client && cargo test --workspace

# macOS native Swift menu bar app + .dmg (Apple Silicon; use --arch x86_64 for Intel)
./client/macos/build-app.sh --arch arm64

# Control plane typecheck & tests (Vitest in Workers runtime)
cd control-plane && npm ci && npm run typecheck && npm run test

# Full 2-node Docker E2E mesh test (real TUN + ICMP ping + reconnect)
./scripts/e2e-mesh.sh
```

---

## Roadmap / Future Features

- **Migrate to Self-Hosted (Planned):** Guided migration from any Hosted Wirebeam tier (Free, Pro, Fleet, or Enterprise) to a self-hosted Wirebeam control plane — exporting networks, ACLs, DNS/routes, and tunnels, and cleanly re-pointing enrolled clients. Requires end-to-end testing against a Linux self-hosted deployment before release.
- **iOS & Android Store Distribution (TODO):** Native SwiftUI (`mobile/ios/`) and Jetpack Compose (`mobile/android/`) companion clients backed by `wirebeam-ffi` compile cleanly today with no paywall, billing, or admin code. Remaining items before public store launch:
  - Apple App Store / TestFlight: register App IDs (`io.wirebeam.app`, `io.wirebeam.app.tunnel`) with Packet Tunnel + App Group entitlements, configure signing, fix iPad orientation / launch screen plist warnings, and submit with a demo `wb_join_...` token.
  - Google Play Store: generate an upload keystore, add `signingConfigs.release` reading env vars, build signed `.aab` (`bundleRelease`), complete the `VpnService` policy declaration, and run internal/closed testing.

---

## Repository Structure

```text
wirebeam/
├── .env.selfhost.example      # Template for gitignored AI-agent / custom self-host configuration
├── control-plane/             # MIT Core Cloudflare Worker API, NetworkDO, dashboard & docs site
│   ├── migrations/            # D1 SQLite schema migrations
│   ├── public/                # Static web dashboard, marketing site, exit.sh, AWS CFN, install scripts & images
│   ├── src/                   # Hono API, edition.ts, auth.ts, teams.ts, tunnels.ts, turn.ts, alerts.ts, email.ts, crypto.ts, network-do.ts
│   ├── test/                  # Vitest Workers runtime suite (pro-extension, tunnels, username-invites, settings-alerts, egress, audit & security)
│   ├── wrangler.jsonc         # Hosted Cloud configuration (binds hosted Pro `wirebeam-cloud` via `CLOUD_PRO`)
│   └── wrangler.selfhost.jsonc # Clean MIT self-host configuration
├── client/
│   ├── crates/
│   │   ├── wirebeam-core/     # boringtun, x25519-dalek, shared dns.rs, STUN/TURN, portmap, WS control, ACL/conntrack
│   │   ├── wirebeam-daemon/   # TUN engine, attest.rs, tunnel.rs, ai_proxy.rs, RFC 1035 DNS, egress routes, Ed25519 updater, IPC
│   │   ├── wirebeam-cli/      # Cross-platform CLI (`wirebeam`)
│   │   └── wirebeam-ffi/      # C-ABI bridge for iOS & Android VPN extensions
│   └── macos/                 # Native SwiftUI/AppKit macOS Menu Bar app (`Wirebeam.app`)
├── mobile/
│   ├── ios/                   # Native SwiftUI app + NetworkExtension PacketTunnelProvider (not yet distributed)
│   └── android/               # Native Kotlin Jetpack Compose app + VpnService (not yet distributed)
├── packaging/                 # install.sh, install.ps1, systemd, launchd, Homebrew, winget, Dockerfile, mobile
├── scripts/                   # self-host.sh, migrate-from-tailscale.mjs, e2e-mesh.sh & sync-docs-to-ava.mjs (Ava AI KB sync)
├── docs/                      # Installation, Self-Hosting, AGENT-SELF-HOST, AGENT-MIGRATE-TAILSCALE, Compiling, Wirebeam AI, Tunnels, SSO Apps, Settings/Alerts, Fleet & Enterprise, Static Egress, Mobile & Security guides
└── .github/workflows/         # Multi-OS CI, E2E mesh, security checks, signed releases & Ava KB sync
```

---

## Troubleshooting FAQ

- **macOS says `Wirebeam.app` cannot be opened:** Direct `.dmg` builds are ad-hoc signed. Right-click `Wirebeam.app` in `/Applications` → **Open** → **Open**. Check daemon logs at `/var/log/wirebeam-daemon.log` and `/var/log/wirebeam-daemon.err`.
- **Windows daemon didn't install as a background service:** Re-run `irm https://wirebeam.io/install.ps1 | iex` in an **Administrator** PowerShell window so it can register the `WirebeamDaemon` scheduled task with `SYSTEM` privileges for Wintun.
- **Linux daemon fails to create TUN device:** Verify `/dev/net/tun` exists and `wirebeam-daemon` has `CAP_NET_ADMIN` (configured automatically by `wirebeam-daemon.service`). Inspect logs with `journalctl -u wirebeam-daemon -f`.
- **Proxmox LXC fails to start tunnel:** Enable `/dev/net/tun` passthrough (`c 10:200 rwm`) in `/etc/pve/lxc/<CTID>.conf` and restart the container.
- **Need interactive help?** Click **Ask Ava** in the Wirebeam Console topbar, in-app Help/Docs tab, or at **[wirebeam.io/docs](https://wirebeam.io/docs)** for instant setup and troubleshooting help.
- **Peers stay stuck behind strict CGNAT / corporate Wi-Fi:** Ensure outbound TCP/TLS 443 is allowed so Wirebeam can fall back to TURN relay. On self-hosted instances, add `TURN_KEY_ID` and `TURN_API_TOKEN` secrets (see [`docs/SELF-HOSTING.md`](docs/SELF-HOSTING.md)).

---

## Contributing, Security & License

- **Contributing:** See **[`CONTRIBUTING.md`](CONTRIBUTING.md)** for development workflow and PR guidelines.
- **Security:** Report vulnerabilities privately to `security@wirebeam.io` — see **[`SECURITY.md`](SECURITY.md)**.
- **Support Open Source:** [Sponsor Wirebeam on GitHub](https://github.com/sponsors/workrr-ai) or start free at **[wirebeam.io](https://wirebeam.io)**.
- **License:** **[MIT](LICENSE)** — free for personal, homelab, and commercial self-hosting.
