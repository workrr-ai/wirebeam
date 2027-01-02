# Contributing to Wirebeam

Thank you for helping make **Wirebeam** the simplest, zero-bloat mesh WireGuard VPN!

## Quick Philosophy Check

Before proposing large features, keep Wirebeam's core principles in mind:
- **Simple by default:** Prefer clean toggles and visual rules over HuJSON or complex config DSLs.
- **Tiny Rust client:** Keep `wirebeam-core` and `wirebeam-daemon` fast, minimal, and free of unnecessary dependencies.
- **Deterministic data plane:** Packet filtering and routing must remain 100% deterministic. Never send private keys or plaintext packets to servers or AI models.
- **100% Cloudflare control plane:** Avoid adding VPS, Kubernetes, or self-hosted relay server requirements.

## Development Setup

See **[`docs/COMPILING.md`](docs/COMPILING.md)** for full toolchain setup, cross-compilation, and build scripts.

```sh
# 1. Control plane (Cloudflare Workers + Vitest)
cd control-plane
npm ci
npm run typecheck
npm run test

# 2. Rust client workspace
cd client
cargo test --workspace
cargo run --bin wirebeam -- version
```

## Pull Request Checklist

- [ ] Keep changes focused and minimal—match existing repository conventions.
- [ ] Control plane passes `npm run typecheck && npm run test` (in `control-plane/`).
- [ ] Rust client passes `cargo test --workspace` (in `client/`).
- [ ] For networking/TUN changes, run `./scripts/e2e-mesh.sh` (Docker + `jq`) if available.
- [ ] Never commit secrets, API tokens, `.wrangler.selfhost.local.jsonc`, or private keys.
- [ ] Update documentation (`README.md` or `docs/`) when changing CLI flags, environment variables, or setup flows.

## Reporting Bugs & Feature Requests

Open an issue on GitHub with:
- OS, architecture, and Wirebeam version (`wirebeam version`).
- Whether you are using **Hosted Cloud** or **Self-Hosted**.
- Steps to reproduce and relevant logs (macOS: `/var/log/wirebeam-daemon.{log,err}`, Linux: `journalctl -u wirebeam-daemon`, Windows: Scheduled Task status).
- Never paste private keys, `wb_join_...` tokens, or device JWTs into public issues.
