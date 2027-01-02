# Wirebeam — Architecture & Build Handoff Specification

> [!NOTE]
> **Historical document:** This was the initial architecture handoff spec created before v0.2.x. For current **v0.2.12+** documentation (including Ambient Mesh AI Binding, Static Egress & Scoped CIDR Routes, Exit Nodes, Default-Deny ACLs, Ed25519 signed updates, and Mobile clients), see [`README.md`](README.md) and [`docs/`](docs/).

> **Purpose:** Self-contained specification for building **Wirebeam**, a simple, fast, multi-tenant mesh VPN (anti-bloat Tailscale alternative) running **100% on the Cloudflare Developer Platform** with a **Rust** cross-platform client.
>
> **Status:** Ready to bootstrap in this repository (`/Users/shawnbure/Development/wirebeam`).

---

## 1. Mission & Anti-Bloat Product Philosophy

Build **Wirebeam** — a clean, zero-maintenance mesh WireGuard VPN with a small, intuitive feature set and generous Free / simple Paid tiers.

### Core Principles
- **100% Cloudflare Backend:** Zero VPSs, zero AWS/GCP servers, zero Kubernetes, zero self-hosted DERP relays.
- **Rust Everywhere on the Client:** Single shared core (`boringtun` + `tokio`) for Linux, macOS, Windows, and future iOS/Android with zero GC pauses and ~5–15 MB RSS footprint.
- **Simple by Default:** Replace giant admin consoles and error-prone config files with clean toggles, plain-English rules, and fast diagnostics.
- **Deterministic Enforcement:** AI assists with authoring rules and diagnosing connectivity; packet filtering and routing remain 100% deterministic.

### Explicit Non-Goals (Do Not Build for v1)
- No HuJSON or custom DSL ACL files.
- No enterprise MDM/EDR device posture matrices or SCIM provisioning.
- No multi-cloud control-plane deployments or self-hosted relay fleets.
- No custom cryptography (use WireGuard / Curve25519 via `boringtun`).
- No Durable Object WebSocket bulk packet relay (use Cloudflare Realtime TURN instead; see Section 3).

---

## 2. Free vs. Paid Tier Specification

| Feature | Free (\$0/mo) | Paid (\$5–\$9/mo) |
| :--- | :--- | :--- |
| **Networks & Users** | 1 network, up to 5 users | Team invites (up to 10 users per network) |
| **Devices** | Up to 10 devices | 50–100+ devices |
| **Core Mesh** | Direct WireGuard P2P + auto names (`laptop.wirebeam.net`) | Same + custom private DNS names |
| **Relay Fallback** | Best-effort / monthly TURN relay cap | High-speed / elevated TURN relay allowance |
| **Device Approval** | Simple on/off device approval toggle | Same + ephemeral CI auth keys |
| **Access Rules** | Default allow-all inside personal network | Visual + AI plain-English tag/port rules |
| **Exit Node & Routing** | 1 exit node | Multiple exit nodes + subnet routing |
| **Audit & AI** | Basic connection status | Audit log, AI troubleshooter, anomaly digest |

---

## 3. 100% Cloudflare Architecture

```mermaid
flowchart TD
  subgraph Clients["Rust Cross-Platform Clients (Wirebeam)"]
    A["Node A (wirebeam-daemon / boringtun)"]
    B["Node B (wirebeam-daemon / boringtun)"]
    CLI["wirebeam-cli / future mobile (uniffi)"]
  end

  subgraph DataPlane["Data Plane (Zero Origin Servers)"]
    P2P["Direct P2P WireGuard (UDP)"]
    STUN["stun.cloudflare.com:3478 (Free Unlimited)"]
    TURN["Cloudflare Realtime TURN (Anycast UDP + TLS 443)"]
  end

  subgraph ControlPlane["Control Plane (100% Cloudflare)"]
    W["Workers + Static Assets (Dashboard / REST API / Stripe)"]
    DO["Durable Object per Network (SQLite + WS Hibernation)"]
    D1["D1 Database (Users, Billing, Invites, Audit Logs)"]
    TS["Turnstile (Bot Protection)"]
    EM["Email Service (Magic Links / Invites)"]
  end

  subgraph AILayer["AI Layer (Wrapped by AI Gateway)"]
    GW["AI Gateway (Cache / Cost / Tier Rate Limits)"]
    WAI["Workers AI (NL Rules / Summaries)"]
    AG["Agents SDK (Connectivity Troubleshooter)"]
    AIS["AI Search (Docs-Aware Setup Copilot)"]
    WF["Workflows + Analytics Engine (Anomaly Digest)"]
  end

  CLI --> A
  A <-->|"WSS (Hibernating)"| DO
  B <-->|"WSS (Hibernating)"| DO
  A -->|"HTTPS API / Auth"| W
  W --> D1
  W --> DO
  W --> TS
  W --> EM
  W -->|"Mint short-lived TURN creds"| TURN

  A --> STUN
  B --> STUN
  A <-->|"Preferred (~80-90%)"| P2P
  P2P <--> B
  A <-->|"Fallback (~10-20%)"| TURN
  TURN <--> B

  W --> GW
  GW --> WAI
  GW --> AG
  GW --> AIS
  DO --> WF
  WF --> GW
```

### Why Cloudflare Realtime TURN (Not Durable Object WebSocket Relay)

| Criterion | Cloudflare Realtime TURN (Chosen) | DO WebSocket Relay (Rejected) |
| :--- | :--- | :--- |
| **Pricing** | **1,000 GB/mo egress FREE** (shared Realtime allowance; ingress free), then **\$0.05/GB** | Request-metered (20:1 incoming WS ratio) + duration when active |
| **Transport** | **Native UDP** + automatic TCP/TLS 443 fallback | TCP only — causes **TCP-over-TCP meltdown** under packet loss |
| **Routing** | **Global Anycast** (nearest edge PoP to both peers) | Single-region DO pin (unnecessary cross-ocean hops) |
| **Abuse / Metering** | Short-lived credentials minted per device by Worker API | Requires custom byte-counting and rate-limiting in DO |
| **Product Fit** | Purpose-built for P2P relay fallback | Built for coordination/state, not bulk VPN traffic |

> **Rule:** Use **Durable Objects with WebSocket Hibernation** exclusively for the **control plane** (signaling, peer map updates, rule pushes, heartbeats), where idle connections accrue zero billable compute duration. Use **free unlimited `stun.cloudflare.com`** + **Cloudflare Realtime TURN** for the **data plane** fallback.

---

## 4. Data Models, Wire Protocol & Cloudflare Bindings

### 4.1 D1 Relational Schema (`migrations/0001_init.sql`)

```sql
CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE networks (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  dns_suffix TEXT NOT NULL UNIQUE,       -- e.g. "team.wirebeam.net"
  cidr_prefix TEXT NOT NULL DEFAULT '100.64.0.0/16',
  do_id TEXT NOT NULL,                   -- Durable Object name/ID
  created_at INTEGER NOT NULL
);

CREATE TABLE network_members (
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
  invited_by TEXT,
  joined_at INTEGER NOT NULL,
  PRIMARY KEY (network_id, user_id)
);

CREATE TABLE subscriptions (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  tier TEXT NOT NULL CHECK (tier IN ('free', 'paid')) DEFAULT 'free',
  stripe_customer_id TEXT UNIQUE,
  stripe_subscription_id TEXT UNIQUE,
  status TEXT NOT NULL DEFAULT 'active', -- active | past_due | canceled
  device_limit INTEGER NOT NULL DEFAULT 10,
  user_limit INTEGER NOT NULL DEFAULT 1,
  turn_quota_bytes INTEGER NOT NULL DEFAULT 5368709120, -- e.g. 5 GB/mo free
  current_period_end INTEGER,
  updated_at INTEGER NOT NULL
);

CREATE TABLE auth_keys (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  key_hash TEXT NOT NULL UNIQUE,         -- SHA-256 of raw bearer/CI key
  label TEXT NOT NULL,
  ephemeral INTEGER NOT NULL DEFAULT 0,  -- 1 = remove node when offline
  pre_approved INTEGER NOT NULL DEFAULT 1,
  tags_json TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER,
  used_count INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL
);

CREATE TABLE audit_logs (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  actor_user_id TEXT,
  actor_node_id TEXT,
  action TEXT NOT NULL,                  -- e.g. "node.approved", "rule.created"
  target_type TEXT,
  target_id TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);

CREATE INDEX idx_audit_network_time ON audit_logs(network_id, created_at DESC);
```

### 4.2 Durable Object SQLite Schema (1 DO Instance per Network)

Use Durable Object SQLite storage initialized lazily in the DO constructor (`blockConcurrencyWhile`).

```sql
CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT NOT NULL UNIQUE,             -- DNS label within network (e.g. "mbp-1")
  wg_public_key TEXT NOT NULL UNIQUE,    -- base64 Curve25519 public key
  ipv4_cidr TEXT NOT NULL UNIQUE,        -- e.g. "100.64.0.2/32"
  tags_json TEXT NOT NULL DEFAULT '[]',
  endpoints_json TEXT NOT NULL DEFAULT '[]', -- ["203.0.113.5:41820", ...]
  nat_type TEXT NOT NULL DEFAULT 'unknown',  -- open | cone | symmetric | unknown
  online INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL,
  approved INTEGER NOT NULL DEFAULT 0,
  is_exit_node INTEGER NOT NULL DEFAULT 0,
  ephemeral INTEGER NOT NULL DEFAULT 0,
  client_version TEXT,
  os TEXT
);

CREATE TABLE IF NOT EXISTS access_rules (
  id TEXT PRIMARY KEY,
  description TEXT NOT NULL,             -- human-readable summary
  src_tag TEXT NOT NULL,                 -- "*" or tag name (e.g. "dev", "ci")
  dst_tag TEXT NOT NULL,                 -- "*" or tag name (e.g. "staging", "db")
  protocol TEXT NOT NULL CHECK (protocol IN ('any', 'tcp', 'udp', 'icmp')),
  port_range TEXT NOT NULL DEFAULT '*',  -- "*", "22", "5432", "8000-8080"
  action TEXT NOT NULL CHECK (action IN ('allow', 'deny')),
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 100,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS connection_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  node_id TEXT NOT NULL,
  peer_id TEXT,
  event_type TEXT NOT NULL,              -- join | leave | direct | relay | rule_block | handshake_fail
  detail_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_time ON connection_events(created_at DESC);
```

### 4.3 Control-Plane WebSocket Protocol

Connect via `wss://api.wirebeam.net/v1/networks/:networkId/ws` with `Authorization: Bearer <device-jwt>` header. The Worker validates the JWT against D1 and upgrades the request into `NETWORK_DO` using `ctx.acceptWebSocket(server, [nodeId])` for **WebSocket Hibernation**.

#### Envelope Format
```json
{
  "v": 1,
  "type": "node.register",
  "id": "msg_01J...",
  "ts": 1766570000000,
  "payload": {}
}
```

#### Message Types

| `type` | Direction | Payload Fields | Purpose |
| :--- | :--- | :--- | :--- |
| `node.register` | Client → DO | `{ node_id, name, wg_public_key, os, client_version, tags, is_exit_node }` | Authenticate/register node and trigger initial peer sync. |
| `node.heartbeat` | Client → DO | `{ nat_type, active_relays, tx_bytes, rx_bytes }` | Lightweight keepalive + telemetry update (avoid high frequency to stay cheap). |
| `node.endpoint_update` | Client → DO | `{ endpoints: string[], nat_type }` | Broadcast newly discovered STUN/local endpoints to peers. |
| `mesh.peer_map` | DO → Client | `{ self_ipv4, dns_suffix, peers: [{ id, name, wg_public_key, ipv4_cidr, tags, endpoints, nat_type, online, approved, is_exit_node }] }` | Full authoritative snapshot pushed on join, approval, or endpoint change. |
| `mesh.rules_sync` | DO → Client | `{ rules: [{ id, src_tag, dst_tag, protocol, port_range, action, priority, enabled }] }` | Push deterministic ACL updates whenever rules change. |
| `turn.request_creds` | Client → DO | `{ reason: "symmetric_nat" \| "handshake_timeout", peer_id }` | Request short-lived Cloudflare Realtime TURN credentials. |
| `turn.creds_response` | DO → Client | `{ urls: string[], username: string, credential: string, ttl_seconds: number, quota_remaining_bytes: number }` | Returns ICE server config (or quota error on Free cap). |

### 4.4 Cloudflare Bindings & Secrets Checklist

Use the **Cloudflare CLI (`cf`)** for a new project (check installed `cf` docs before finalizing config syntax).

**Bindings:**
- `DB` — D1 database (accounts, networks, subscriptions, auth keys, audit logs).
- `NETWORK_DO` — Durable Object namespace with SQLite storage enabled (`new_sqlite_classes`).
- `AI` — Workers AI binding.
- `ANALYTICS` — Workers Analytics Engine dataset for connection/relay/anomaly metrics.
- `ASSETS` — Workers Static Assets binding for the minimal web dashboard.
- Optional: `EMAIL` — Cloudflare Email Service for magic links and team invites.
- Optional: `WORKFLOW` — Cloudflare Workflows for scheduled anomaly digests.

**Secrets (set via CLI secret store, never committed):**
- `TURN_KEY_ID` — Cloudflare Realtime TURN key ID.
- `TURN_API_TOKEN` — Cloudflare Realtime TURN API token (used server-side to mint short-lived credentials).
- `JWT_SECRET` — Signing secret for device/session JWTs (or Ed25519 keypair).
- `STRIPE_SECRET_KEY` — Stripe API secret key.
- `STRIPE_WEBHOOK_SECRET` — Stripe webhook signature secret.
- `TURNSTILE_SECRET_KEY` — Turnstile server-side verification secret.
- `AI_GATEWAY_ID` — AI Gateway identifier for rate limiting, caching, and cost telemetry.

---

## 5. Rust Cross-Platform Client Architecture

**Committed Language Choice: Rust** — chosen for zero-GC tail latency, minimal RAM/battery usage (~5–15 MB RSS), direct reuse of Cloudflare's `boringtun` WireGuard implementation, and clean compatibility with iOS `NEPacketTunnelProvider` (~50 MB RAM ceiling) and Android `VpnService`.

### 5.1 Cargo Workspace Layout

```text
client/
├── Cargo.toml                  # workspace root
└── crates/
    ├── wirebeam-core/          # Platform-agnostic engine (no OS UI/TUN assumptions)
    │   ├── crypto.rs           # x25519-dalek keygen & OS keychain persistence
    │   ├── wg.rs               # boringtun Tunn wrapper (per-peer encrypt/decrypt + handshake timers)
    │   ├── control.rs          # tokio-tungstenite WS client, reconnect w/ jitter, message envelope
    │   ├── ice.rs              # STUN discovery (stun.cloudflare.com:3478) + Realtime TURN client
    │   ├── filter.rs           # Deterministic local packet filter enforcing mesh.rules_sync
    │   └── state.rs            # Peer table, active paths (direct vs relay), stats snapshot
    ├── wirebeam-daemon/        # Privileged background service managing OS networking
    │   ├── tun_device.rs       # tun crate wrapper (Linux tun / macOS utun / Windows wintun)
    │   ├── routes.rs           # Platform route table + split/exit-node routing
    │   ├── dns.rs              # Lightweight local DNS resolver for *.wirebeam.net
    │   ├── ipc.rs              # Local Unix socket / named pipe IPC for wirebeam-cli
    │   └── main.rs             # tokio runtime orchestrating TUN <-> wirebeam-core <-> UDP/TURN
    ├── wirebeam-cli/           # Thin user CLI over daemon IPC (`wirebeam`)
    │   └── main.rs             # login | up | down | status | ping | exit-node | rules
    └── wirebeam-ffi/           # Future phase: uniffi bindings for iOS & Android VPN extensions
        └── lib.rs
```

### 5.2 Key Crates
- **WireGuard:** `boringtun` (userspace WireGuard by Cloudflare); consider optional Linux kernel WireGuard netlink fast-path later.
- **Async Runtime:** `tokio` (multi-threaded in daemon, single-threaded option for mobile FFI).
- **WebSocket Control Plane:** `tokio-tungstenite` + `rustls` (avoid OpenSSL for clean cross-compilation).
- **Crypto:** `x25519-dalek`, `zeroize` (wipe private keys from memory on drop).
- **STUN / TURN / ICE:** Pure-Rust STUN/TURN framing (e.g., `webrtc-ice` / `stun` / `turn` crates or minimal RFC 5389/5766/8656 client).
- **TUN:** `tun` (with `async` feature) / `wintun` on Windows.
- **Serialization:** `serde`, `serde_json`.
- **CLI & IPC:** `clap`, Unix domain sockets (Linux/macOS) / named pipes (Windows).
- **Mobile FFI (later):** `uniffi`.

### 5.3 End-to-End Connection Lifecycle

1. **Authenticate:** User runs `wirebeam login` → browser opens Worker OAuth / magic-link flow (with Turnstile) → returns short-lived device registration token (or user supplies ephemeral CI `auth_key`).
2. **Local Keygen:** `wirebeam-core` generates a Curve25519 keypair locally via `x25519-dalek`. **The private key never leaves the device.**
3. **Register:** Client registers public key with Worker API → receives `node_id`, assigned mesh IPv4 (`100.64.x.y/32`), and signed device JWT.
4. **Control Plane Connect:** Client opens a persistent WSS connection to its network's Durable Object (which uses WebSocket Hibernation). Sends `node.register`.
5. **STUN Endpoint Discovery:** Client sends STUN Binding requests to `stun.cloudflare.com:3478` (free, unlimited) and collects local LAN + reflexive public UDP candidates. Sends `node.endpoint_update`.
6. **Peer Map Sync:** DO pushes `mesh.peer_map` and `mesh.rules_sync` to all approved online peers.
7. **Direct P2P Hole-Punch:** For each peer, `wirebeam-core` initiates WireGuard handshake directly against peer UDP endpoints (preferring LAN if same subnet, then reflexive WAN).
8. **Automatic TURN Relay Fallback:** If no WireGuard handshake succeeds within **3 seconds** (or NAT is symmetric + blocked):
   - Client sends `turn.request_creds`.
   - Worker checks subscription tier & quota in D1/Analytics, calls Cloudflare Realtime TURN API to mint short-lived credentials, and replies with `turn.creds_response`.
   - Client allocates a relay address (UDP first, automatic TCP/TLS 443 fallback) and exchanges updated relay candidates through the DO.
   - All WireGuard packets remain **end-to-end encrypted**; Cloudflare TURN only sees opaque WireGuard ciphertext.
9. **Continuous Path Upgrade:** Periodically re-probe direct endpoints so peers drop off TURN as soon as direct UDP becomes viable.

---

## 6. AI Features Specification (All Cloudflare)

All AI requests route through **AI Gateway** for response caching, token/cost observability, and Free vs. Paid tier rate limiting.

### 6.1 Plain-English Access Rules (Core Differentiator)
- **Input:** User types natural language, e.g.: *"Let `dev` laptops SSH to `staging` servers, and allow `ci` to reach `db` on port 5432. Block everything else."*
- **Model:** **Workers AI** with strict JSON schema output.
- **Output:** Structured array of `access_rules` rows validated server-side against a strict schema (`src_tag`, `dst_tag`, `protocol`, `port_range`, `action`, `description`).
- **Safety Gate:** UI renders a human-readable **diff preview** (added/modified/removed rules + any overly broad `*` warnings). Nothing is written to `NETWORK_DO` until the user clicks **Apply**. Enforcement in Rust (`filter.rs`) is 100% deterministic.

### 6.2 "Why Can't I Connect?" AI Troubleshooter
- **Stack:** **Agents SDK** running on Cloudflare Workers.
- **Read-Only Tools:**
  - `get_nodes(network_id)` — online state, last seen, `nat_type`, endpoints, approval status.
  - `get_rules(network_id)` — active `access_rules` sorted by priority.
  - `get_recent_events(network_id, node_id)` — recent `direct`, `relay`, `rule_block`, `handshake_fail` rows from DO SQLite.
  - `get_turn_quota(network_id)` — remaining monthly relay allowance.
- **Output:** Plain-language root cause + optional proposed 1-click fix (e.g., approve pending node or add a single allow rule for port 5432). Never auto-applies changes without user confirmation.

### 6.3 Zero-Config Anomaly Digest (Paid Tier)
- **Stack:** **Workers Analytics Engine** + **Workflows** (daily or event-triggered) + **Workers AI**.
- **Behavior:** Detects new/unapproved node joins from unusual regions, sudden spikes in `rule_block` events across multiple ports, or abnormal TURN relay bursts, and emails a concise summary with approve/revoke links.

### 6.4 Docs-Aware Setup Copilot
- **Stack:** **AI Search** indexed over product install guides (Linux systemd, macOS launchd, Docker, Proxmox LXC, Windows service).
- **Behavior:** Users enter their environment (e.g., *"Ubuntu 24.04 LXC behind CGNAT"*) and receive exact copy-paste install commands.

---

## 7. Phased Implementation Roadmap & Verification

Build in strict vertical slices. Verify each phase before starting the next.

### Phase 1: Cloudflare Control Plane Skeleton
- Bootstrap a new Worker project with `cf init` (no Wrangler unless explicitly desired).
- Configure bindings: `DB` (D1), `NETWORK_DO` (Durable Object with SQLite storage).
- Apply D1 migration (`0001_init.sql`) and implement auth (magic link + Turnstile, or dev JWT stub for local testing).
- Implement `NETWORK_DO` with WebSocket Hibernation (`ctx.acceptWebSocket`), `node.register`, `node.endpoint_update`, `node.heartbeat`, and `mesh.peer_map` / `mesh.rules_sync` broadcast.
- **Verify:**
  - Two local WebSocket test clients connect, register distinct public keys, and both receive each other in `mesh.peer_map`.
  - Confirm idle connections hibernate without ongoing wall-clock duration billing.
  - Confirm unapproved nodes are flagged and excluded from active peer routing.

### Phase 2: Cloudflare Realtime TURN Minting & Metering
- Add `TURN_KEY_ID` and `TURN_API_TOKEN` secrets.
- Implement server-side `turn.request_creds` handler calling Cloudflare Realtime TURN's credential generation endpoint with short TTL (e.g., 1–6 hours).
- Enforce Free vs. Paid relay quota checks and log issuance events to `ANALYTICS`.
- **Verify:**
  - Worker returns valid `urls`, `username`, and `credential` for an approved node.
  - Quota-exhausted Free account receives a structured `quota_exceeded` response with upgrade link (never leaks TURN API token to client).

### Phase 3: Rust Client MVP (Linux & macOS First)
- Create Cargo workspace (`wirebeam-core`, `wirebeam-daemon`, `wirebeam-cli`).
- Implement Curve25519 keygen, OS keychain storage, WS control loop, STUN discovery against `stun.cloudflare.com:3478`, `boringtun` tunnel, TUN device setup, and local deterministic rule filter (`filter.rs`).
- Add TURN fallback trigger (3s handshake timeout) using credentials from Phase 2.
- **Verify:**
  - `cargo test --workspace` passes (including unit tests for `filter.rs` allow/deny/port-range logic and WS message round-trips).
  - Two real nodes (e.g., laptop + Linux VM/container) complete a WireGuard `ping` over **direct P2P**.
  - Block direct UDP between them (firewall rule) and confirm automatic fallback to **Cloudflare Realtime TURN** succeeds and restores `ping`.
  - Confirm daemon RSS stays well under 20 MB idle.

### Phase 4: Minimal Dashboard & Stripe Billing
- Build a clean single-page dashboard served via **Workers Static Assets**: Devices list (approve toggle, exit-node toggle, direct/relay badge), Invite Member, Auth Keys, simple Rules editor, Billing page.
- Integrate Stripe Checkout + Webhook handler updating `subscriptions` in D1.
- Enforce Free/Paid limits (`device_limit`, `user_limit`, `turn_quota_bytes`) server-side inside Worker + DO.
- **Verify:**
  - Completing a Stripe test checkout promotes account from `free` → `paid` and raises `device_limit` immediately.
  - Free account is cleanly blocked from registering an 11th device.

### Phase 5: AI Features Behind AI Gateway
- Configure **AI Gateway** with caching and per-tier rate limits.
- Ship in order:
  1. Plain-English Access Rules (`Workers AI` structured output + strict server validation + UI diff preview).
  2. AI Connectivity Troubleshooter (`Agents SDK` with read-only DO inspection tools).
  3. Anomaly Digest (`Workflows` + `Analytics Engine` + `Workers AI` + `Email Service`).
  4. Docs-Aware Setup Copilot (`AI Search`).
- **Verify:**
  - Adversarial/ambiguous NL rule prompts fail closed or flag broad `*` rules for explicit confirmation; generated rules always pass JSON schema validation.
  - Troubleshooter accurately identifies a deliberately broken rule blocking port 5432 and cites the exact rule ID.
  - All AI calls appear in AI Gateway analytics with per-user metadata.

---

## 8. Quick Reference for the Next Agent

- **Project Name:** Wirebeam (available domains checked: `wirebeam.net`, `wirebeam.dev`, `wirebeam.io`, `wirebeam.app`)
- **Target CLI:** `cf` (Cloudflare CLI) for new Workers projects; check current Cloudflare docs before finalizing `cloudflare.config.ts` / TURN REST API request fields.
- **Free STUN endpoint:** `stun:stun.cloudflare.com:3478`
- **Primary risk areas to watch early:**
  1. Cross-platform OS routing/DNS permissions (`utun` on macOS, `tun` + `CAP_NET_ADMIN` on Linux, `wintun` on Windows).
  2. Symmetric NAT / corporate TCP-443 fallback testing in `wirebeam-core/ice.rs`.
  3. Keeping Free-tier TURN egress capped cleanly so abuse cannot erode margins.
  4. Never letting AI write unapproved rules or inspect private WireGuard keys.
