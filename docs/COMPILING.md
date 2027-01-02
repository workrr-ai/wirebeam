# Building, Compiling & Testing Wirebeam

This guide covers compiling the Rust client (`wirebeam`, `wirebeam-daemon`, `wirebeam-ffi`), building the native macOS Menu Bar app (`.dmg`), cross-compiling for Linux ARM64 & Windows, building mobile FFI libraries, running the Cloudflare control plane locally, and executing every test suite.

---

## Prerequisites & Toolchains

| Component | Requirement |
| :--- | :--- |
| **Rust client** | Rust stable via [`rustup`](https://rustup.rs/) (edition 2021) |
| **Control plane** | Node.js 22+ & `npm` |
| **macOS Menu Bar App** | macOS with Xcode Command Line Tools (`swiftc`, `codesign`, `hdiutil`, `PlistBuddy`) |
| **Linux ARM64 cross-compile** | `gcc-aarch64-linux-gnu` (`sudo apt-get install -y gcc-aarch64-linux-gnu`) |
| **Windows build** | Rust MSVC toolchain (`x86_64-pc-windows-msvc`) + Wintun 0.14.1 (`wintun.dll`) |
| **Mobile FFI (iOS)** | macOS + full Xcode (`xcodebuild`, `lipo`) |
| **Mobile FFI (Android)** | Android NDK (`ANDROID_NDK_HOME`) + `cargo-ndk` |
| **Docker E2E harness** | Docker + `jq` |

---

## 1. Compile the Rust Client Workspace

Workspace crates in `client/Cargo.toml`:
- `wirebeam-core` — `boringtun`, `x25519-dalek`, `zeroize`, shared BeamDNS resolver (`dns.rs`, used by daemon & mobile FFI), multi-transport STUN/TURN (`turn.rs`), PCP/NAT-PMP/UPnP port mapping (`portmap.rs`), dual-stack IPv6, WebSocket control loop, deterministic ACL filter with default-deny & stateful bidirectional conntrack (`filter.rs`).
- `wirebeam-daemon` — TUN engine, reverse WebSocket HTTPS tunnel proxy (`tunnel.rs`), local OIDC device attestation listener (`attest.rs`, `127.0.0.1:41823`), local-only Wirebeam AI proxy (`ai_proxy.rs`), RFC 1035 DNS server (`dns.rs`), exit-node & scoped egress routes (`routes.rs`), fail-closed Ed25519 signed updater (`updater.rs`), Unix socket / TCP IPC server.
- `wirebeam-cli` — Cross-platform `wirebeam` CLI binary.
- `wirebeam-ffi` — C-ABI bridge (`libwirebeam_ffi`) for mobile VPN extensions.

*(Optional: set `WIREBEAM_RELEASE_PUBKEY=<base64-ed25519-pubkey>` at compile time to pin manifest signature verification into `wirebeam` and `wirebeam-daemon`.)*

```sh
cd client

# Build all workspace crates in release mode
cargo build --release

# Or build just the CLI and daemon binaries
cargo build --release --bin wirebeam --bin wirebeam-daemon
```

Binaries are written to:
- `client/target/release/wirebeam`
- `client/target/release/wirebeam-daemon`

### Verify

```sh
./target/release/wirebeam version
```

---

## 2. Cross-Compile for Linux ARM64 (`aarch64`)

From an `x86_64` Linux host:

```sh
sudo apt-get update && sudo apt-get install -y gcc-aarch64-linux-gnu
rustup target add aarch64-unknown-linux-gnu

cd client
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
cargo build --release --target aarch64-unknown-linux-gnu
```

Binaries are written to `client/target/aarch64-unknown-linux-gnu/release/`.

---

## 3. Build the Native macOS Menu Bar App & `.dmg`

[`client/macos/build-app.sh`](../client/macos/build-app.sh) compiles the Rust release binaries, assembles `Wirebeam.app` (renaming the bundled CLI to `wirebeam-cli` to avoid case-insensitive APFS collision with the `Wirebeam` GUI binary), compiles `client/macos/Sources/main.swift`, ad-hoc signs the bundle, and creates both `.tar.gz` + `.sha256` and `.dmg` outputs in `/tmp/`.

```sh
# Apple Silicon (arm64)
./client/macos/build-app.sh --arch arm64

# Intel (x86_64)
./client/macos/build-app.sh --arch x86_64

# Optional: build dev channel (prefixed with dev-, compiled with -D WIREBEAM_DEV)
./client/macos/build-app.sh --arch arm64 --dev
```

Output artifacts:
- `/tmp/Wirebeam-aarch64-apple-darwin.dmg` (or `x86_64`)
- `/tmp/wirebeam-aarch64-apple-darwin.tar.gz`
- `/tmp/wirebeam-aarch64-apple-darwin.sha256`

*(To build for Apple distribution outside the Mac App Store, sign with a Developer ID Application certificate and notarize with `xcrun notarytool`.)*

---

## 4. Build for Windows (`x86_64-pc-windows-msvc`)

On Windows with the MSVC build tools and Rust installed:

```powershell
cd client
cargo build --release --target x86_64-pc-windows-msvc

# Download signed Wintun 0.14.1 and package wirebeam.zip
New-Item -ItemType Directory -Force wintun_tmp | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile "wintun_tmp/wintun.zip"
Expand-Archive -Path "wintun_tmp/wintun.zip" -DestinationPath "wintun_tmp" -Force
Compress-Archive `
  -Path "target/x86_64-pc-windows-msvc/release/wirebeam.exe", `
        "target/x86_64-pc-windows-msvc/release/wirebeam-daemon.exe", `
        "wintun_tmp/wintun/bin/amd64/wintun.dll" `
  -DestinationPath "wirebeam-x86_64-pc-windows-msvc.zip" -Force
```

---

## 5. Build Mobile FFI Libraries (iOS & Android)

### Apple (`WirebeamFFI.xcframework`)

Builds `libwirebeam_ffi.a` for `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-darwin`, and `x86_64-apple-darwin`, creates a universal macOS library, and packages `packaging/apple/build/WirebeamFFI.xcframework`:

```sh
./packaging/apple/build-xcframework.sh
```

### Android (`jniLibs/`)

Builds `libwirebeam_ffi.so` for `arm64-v8a`, `armeabi-v7a`, and `x86_64` via `cargo-ndk` into `mobile/android/app/src/main/jniLibs/`:

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk
./packaging/android/build-android-libs.sh
```

See [`docs/MOBILE.md`](MOBILE.md) and [`packaging/README.md`](../packaging/README.md) for Xcode `NEPacketTunnelProvider` and Android `VpnService` app builds and store packaging details.

---

## 6. Build the Docker Image

```sh
docker build -f packaging/docker/Dockerfile -t wirebeam .
```

The Dockerfile uses a multi-stage build (`rust:1-bookworm` → `debian:bookworm-slim`) with `ca-certificates` and `iproute2`, copying `wirebeam` and `wirebeam-daemon` into `/usr/local/bin/`.

---

## 7. Run the Control Plane Locally

```sh
cd control-plane
npm ci

# Apply D1 migrations to the local Wrangler SQLite database
npm run db:migrate:local

# Start local Cloudflare Worker + static dashboard
npm run dev
```

*(For dry-run daemon testing without root/TUN privileges, run `WIREBEAM_NO_TUN=1 ./client/target/release/wirebeam-daemon`.)*

---

## 8. Run All Test Suites

### Control Plane (TypeScript + Vitest in Workers runtime)

```sh
cd control-plane
npm run typecheck
npm run test
```

### Rust Client (Unit + Integration Tests)

```sh
cd client
cargo test --workspace
```

### Full 2-Node Docker E2E Mesh Test

[`scripts/e2e-mesh.sh`](../scripts/e2e-mesh.sh) spins up two isolated Debian containers with real `/dev/net/tun` interfaces, creates a temporary network on `https://dev.wirebeam.io` (override with `WIREBEAM_CONTROL_URL`), joins both nodes with a Setup Key, verifies real **ICMP `ping`** across the WireGuard tunnel, checks `wirebeam down` marks the peer offline, and verifies clean reconnect:

```sh
./scripts/e2e-mesh.sh
```

*(If local Linux binaries exist under `client/target/<arch>-unknown-linux-gnu/release/`, the script uses them automatically; otherwise it downloads the latest release archive.)*
