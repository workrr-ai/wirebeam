# Wirebeam Security Architecture & Threat Model

This document describes Wirebeam's trust boundaries, cryptographic guarantees, data-plane protections, and control-plane isolation model.

## 1. Trust Boundaries

```
+---------------------------+        HTTPS / WSS (JWT / ticket)        +----------------------------+
|  Client Device (Rust)     |<---------------------------------------->|  Control Plane (CF Worker) |
|  - Local Curve25519 key   |                                          |  - Auth, Billing, Teams    |
|  - boringtun WireGuard    |        Encrypted WG Ciphertext Only      |  - D1 metadata DB          |
|  - Cryptokey routing      |<---------------------------------------->|  - Per-network NetworkDO   |
|  - Deterministic ACL      |         (Direct UDP or TURN/WSS)         +----------------------------+
|  - Peer-UID-gated IPC     |                                                      |
+---------------------------+                                                      |
                                                                       +----------------------------+
                                                                       |  wirebeam-cloud (Private)  |
                                                                       |  - Pro, OIDC & operator    |
                                                                       |  - Salted OTP + CF Access  |
                                                                       +----------------------------+
```

- **Untrusted Relay / Network Path:** Both direct peer UDP links and fallback Cloudflare Realtime TURN / WSS relays only carry opaque WireGuard ciphertext. Neither relays nor the control plane possess device private keys.
- **Per-Network Isolation:** Each mesh network is backed by its own Cloudflare Durable Object (`NetworkDO`) with isolated SQLite state and WebSocket sessions.
- **Separate Private Cloud / Operator Plane:** Hosted Pro, OIDC, and operator tooling run in the private `wirebeam-cloud` Worker (bound via `CLOUD_PRO`) behind email allowlisting, salted one-time codes with 5-attempt lockout, and optional Cloudflare Access RS256 verification.

## 2. Key Lifecycle

1. Curve25519 keypairs are generated locally via `x25519-dalek` (`OsRng`).
2. Private keys are zeroized in memory on drop (`zeroize`).
3. Private keys are persisted with atomic `0600` file creation (`OpenOptionsExt::mode(0o600)`) inside `0700` directories—never passed in process arguments (`argv`).
4. Control-plane enrollment strictly validates WireGuard public keys as 32-byte standard base64 (`^[A-Za-z0-9+/]{43}=$`), and device WebSocket `node.register` messages cannot mutate public keys or ACL tags.

## 3. Data-Plane Guarantees

- **Strict Cryptokey Routing:** Every decrypted inbound IPv4 packet is checked against the sending peer's assigned mesh IP (`meta.src_ip == peer_ipv4` unless that peer is an authorized exit node) and the local node's assigned IP (`meta.dst_ip == self_ip`). Exit nodes never bounce traffic back to another mesh `/16` address.
- **IPv4 Fragment Rejection:** Packets with the MF flag set or a non-zero fragment offset are dropped prior to ACL evaluation to prevent port-filter evasion.
- **Bi-Directional Tag ACLs, Conntrack & Default-Deny:** `NetworkDO` pushes each node's authoritative `self_tags` and network `default_policy` (`allow` or `deny`) in `mesh.peer_map`. Outbound and inbound packets evaluate sorted rules using both `self_tags` and peer `tags`, backed by stateful bidirectional conntrack so return packets for permitted flows are allowed automatically.
- **UPnP SSRF Validation:** Router discovery (`portmap.rs`) strictly restricts UPnP control URLs to private LAN addresses to prevent server-side/local SSRF.
- **Scoped Egress & Exit-Node Guardrails:** Only `owner`/`admin` roles may toggle `is_exit_node` or manage scoped CIDR egress routes. Desktop clients pin `/32` bypass host routes for the control plane, exit-node endpoint, and TURN relay before installing split-default routes.

## 4. Local Daemon IPC Security

- Unix sockets reside in root-owned `/var/run/wirebeam/daemon.sock` (or user-private `$XDG_RUNTIME_DIR`/`~/.config/wirebeam`) rather than world-writable `/tmp`.
- Every Unix IPC connection undergoes mandatory `peer_cred()` UID verification (`root`, daemon EUID, or configured owner UID).
- Line reads are bounded to 64 KiB (`MAX_IPC_LINE_BYTES`).

## 5. Authentication & Session Model

- Magic-link and admin 6-digit OTPs enforce 5-attempt lockout and atomic single-use SQL updates.
- Email link redemption (`/auth/callback`, `/invites/accept`) requires `POST` confirmation (preventing email link scanners from auto-consuming tokens) and sets an `HttpOnly; Secure; SameSite=Lax` `wb_session` cookie (never placing session tokens in URL fragments).
- Dashboard WebSockets use 30-second single-purpose `stream` tickets rather than long-lived user JWTs in query strings.
- Device JWTs rotate cleanly via `POST /v1/networks/:networkId/devices/refresh`, and `NetworkDO` enforces 180-day node key expiry alarms.
- Suspended accounts (`subscriptions.status = 'suspended'`) are rejected across REST, WebSocket, TURN credential, and Wirebeam AI endpoints.

## 6. Wirebeam AI Trust Boundary

- **Opt-In & Local-Only Proxy:** Wirebeam AI is disabled by default. On enabled devices, `ai_proxy.rs` enforces `is_allowed_local_peer()`, accepting requests only from loopback (`127.0.0.1`, `::1`) or the host's own mesh TUN IP.
- **Device Identity Auth (Zero Keys on Disk):** The daemon strips caller-supplied `Authorization` and `Host` headers and injects only the device JWT. `/v1/mesh-ai/*` accepts only device-scoped JWTs.
- **Separate from Zero-Knowledge P2P:** WireGuard P2P traffic remains zero-knowledge end-to-end encrypted; prompts and audio explicitly sent to `http://ai.<network>.wirebeam.io/v1` are processed by Cloudflare Workers AI and Cloudflare AI Gateway under default-deny Tag AI Policies, **per-model RPM limits**, and atomic prepaid wallet reservations (`402 Payment Required` at `$0.00`).
- **BYOC Credential Encryption:** In **Your Cloudflare (BYOC)** mode, user-supplied Cloudflare API tokens are encrypted at rest with AES-256-GCM + per-network Additional Authenticated Data (`BYOC_ENCRYPTION_KEY`) in `control-plane/src/crypto.ts`.
- **Billing Bootstrap Gate:** `/v1/billing/bootstrap-plans` is gated behind `BILLING_BOOTSTRAP_SECRET`.

## 7. Cloudflare-Edge HTTPS Tunnels

- **Private by Default:** Tunnels default to `access_mode: "private"` requiring authenticated Wirebeam network membership via `/v1/tunnels/auth` (60s handoff → 12h `__Host-wb_tunnel` cookie scoped to the tunnel host).
- **SSRF & Header Hygiene:** Target hosts are restricted to loopback (`127.0.0.1` / `localhost`) or an IPv4 strictly inside the network's mesh `/16` CIDR. Hop-by-hop headers and `__Host-wb_tunnel` cookies are stripped before forwarding upstream.
- **Ownership & Body Limits:** Devices can only create, update, or delete their own tunnels (`node_id` match). Request bodies are capped at **10 MiB** and response bodies at **15 MiB**.

## 8. SSO Apps (OIDC & Device Gate) & Alert Webhooks

- **OIDC Signing & PKCE:** The hosted Pro `wirebeam-cloud` service (bound via `CLOUD_PRO`) signs tokens with `ES256` (public keys exposed at `/.well-known/jwks.json`), enforces PKCE `S256`, and validates exact HTTPS or `localhost` redirect URIs.
- **Local Daemon Attestation:** `client/crates/wirebeam-daemon/src/attest.rs` binds exclusively to loopback (`127.0.0.1:41823`, `WIREBEAM_ATTEST_ADDR`) and stays alive when VPN is off so browsers receive deterministic **VPN Required** states.
- **Alert Webhook SSRF Protection:** `control-plane/src/alerts.ts` requires `https://` webhook URLs and blocks private, loopback, link-local, CGNAT, and multicast IPv4 ranges.

## 9. Supply Chain & Signed Auto-Updates

- Release manifests (`latest.json`) include per-target Ed25519 signatures (`targets.<target>.sig`) over `<version>:<build>:<target>:<sha256>`.
- `WIREBEAM_RELEASE_PUBKEY` is pinned into `wirebeam-daemon` and `wirebeam` CLI via `option_env!`, and into `Wirebeam.app` (`Contents/Info.plist` → `WirebeamReleasePubkey`) by `client/macos/build-app.sh`.
- All clients enforce HTTPS, SHA-256 checksums, Ed25519 signature verification (failing closed when a key is pinned), and Tar/Zip Slip entry validation before replacing binaries.
- See [SELF-HOSTING.md](SELF-HOSTING.md#signed-releases--auto-updates-ed25519) for self-hosted/fork signing instructions.
