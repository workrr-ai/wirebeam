# Security Policy

## Zero-Knowledge Architecture

Wirebeam is designed so the control plane and relays **cannot decrypt your traffic or steal your node identity**:

1. **Private Keys Never Leave Your Device**  
   Curve25519 keypairs are generated locally inside the Rust client (`x25519-dalek`) and wiped from memory on drop (`zeroize`). Private keys are stored as `0600` files inside `0700` directories on desktop CLI/daemon (the iOS app uses Apple Keychain) and are never transmitted to Wirebeam servers, Durable Objects, or AI models.

2. **End-to-End Encrypted WireGuard & Ciphertext-Only Relays**  
   All mesh traffic is encrypted with WireGuard via Cloudflare's `boringtun` implementation. When strict NAT or firewalls force fallback to Cloudflare Realtime TURN (UDP or TLS 443), relays only forward opaque encrypted WireGuard ciphertext—never plaintext IP packets or DNS payloads.

3. **Deterministic Packet Filtering & Default-Deny Zero-Trust**  
   Access rules synced from the control plane are enforced deterministically in Rust (`client/crates/wirebeam-core/src/filter.rs`) with stateful bidirectional conntrack, IPv4 fragment rejection, strict cryptokey routing, and optional network-wide **Default-Deny** policy—no LLM ever sits on the data plane.

4. **Wirebeam AI Separation**  
   Wirebeam AI (`http://ai.<network>.wirebeam.io/v1`) is opt-in and off by default. It resolves exclusively over private BeamDNS (never public DNS) to the local daemon proxy (`ai_proxy.rs`), which rejects non-local peers, strips caller auth headers, and injects only the device JWT. Prompts and audio explicitly sent to `ai.<network>.wirebeam.io` are processed by Cloudflare Workers AI and Cloudflare AI Gateway—separate from zero-knowledge P2P WireGuard traffic.

5. **Signed Auto-Updates (Ed25519)**  
   Release manifests carry per-target Ed25519 signatures pinned into `wirebeam`, `wirebeam-daemon`, and `Wirebeam.app`. Clients enforce HTTPS, SHA-256 checksums, fail-closed Ed25519 verification, and archive path-traversal validation before installing updates.

6. **Instant Team Offboarding & Session/Token Controls**  
   Removing a team member immediately removes their registered nodes from the network's Durable Object and terminates active control-plane WebSocket sessions (including viewer WS streams). Browser sessions use `HttpOnly; Secure; SameSite=Lax` cookies (`wb_session`) and short-lived 30s single-use WebSocket stream tickets, and signing keys rotate with zero downtime via `JWT_SECRET_PREVIOUS`.

7. **Short-Lived TURN Credentials**  
   `TURN_API_TOKEN` stays strictly server-side inside the Cloudflare Worker. Clients only receive short-lived, scoped relay credentials on demand.

---

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` (latest) | Yes |
| `< 0.3.0` | Upgrade to latest release (`wirebeam update`) |

---

## Reporting a Vulnerability

If you discover a security vulnerability in Wirebeam, please **do not** open a public GitHub issue.

Email us privately at **[security@wirebeam.io](mailto:security@wirebeam.io)** with:
- A clear description of the vulnerability and potential impact.
- Steps to reproduce or a minimal proof of concept.
- Affected component (`client/`, `control-plane/`, `packaging/`, or hosted service).

### Response SLAs
- **Acknowledgement:** within 48 hours.
- **Triage & severity assessment:** within 5 business days.
- **Fix target:** Critical within 7 days, High within 30 days (best-effort; coordinated with reporter).
- **Public disclosure:** coordinated via GitHub Security Advisories (GHSA) after a patch is shipped (90-day maximum coordinated disclosure window).

### Safe Harbor & Scope
Good-faith security research against your own Wirebeam accounts, networks, and self-hosted instances is authorized under this policy.

**Out of scope:** Denial-of-service / volumetric stress testing, social engineering or phishing, physical attacks, and accessing or modifying other customers' data or networks.

### Security Documentation
- [Security Architecture & Threat Model](docs/SECURITY-ARCHITECTURE.md)
- [Automated Security Verification Matrix](docs/SECURITY-CONTROLS.md)
- [Third-Party Audit Index](security/audits/README.md)

We will credit researchers who report responsibly (if desired).
