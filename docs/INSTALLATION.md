# Wirebeam Installation Guide

Complete installation, service management, updating, firewall, and uninstall instructions for every supported platform.

> **Fastest path:** Try Wirebeam free at **[wirebeam.io](https://wirebeam.io)** (unlimited users & devices free, 5 GB/mo hard-capped relay, no credit card) or deploy your own unlimited MIT control plane with **[`docs/SELF-HOSTING.md`](SELF-HOSTING.md)**. See also: **[Static Egress & Exit Nodes](STATIC-EGRESS.md)** · **[Wirebeam AI](MESH-AI.md)** · **[Mobile Clients](MOBILE.md)**.

---

## Table of Contents

- [macOS (Apple Silicon & Intel)](#macos-apple-silicon--intel)
- [Linux (x86_64 & ARM64)](#linux-x86_64--arm64)
- [Windows (x86_64)](#windows-x86_64)
- [Docker & Docker Compose](#docker--docker-compose)
- [Proxmox LXC](#proxmox-lxc)
- [Headless Servers & CI/CD (Setup Keys)](#headless-servers--cicd-setup-keys)
- [Updating Wirebeam](#updating-wirebeam)
- [Uninstalling](#uninstalling)

---

## macOS (Apple Silicon & Intel)

<p align="center">
  <img src="images/macos-install-guide.png" alt="macOS visual setup: drag Wirebeam.app to Applications, open from menu bar, view connected peers" width="100%" />
</p>

### Option A: One-Line Installer (Recommended)

Installs `Wirebeam.app` to `/Applications`, copies `wirebeam` and `wirebeam-daemon` to `/usr/local/bin`, registers and starts the root `io.wirebeam.daemon` LaunchDaemon, and opens the menu bar app:

```sh
curl -fsSL https://wirebeam.io/install.sh | sh
```

### Option B: Direct `.dmg` Download

1. Download the build matching your Mac:
   - **Apple Silicon (`arm64`):** [`Wirebeam-aarch64-apple-darwin.dmg`](https://wirebeam.io/releases/Wirebeam-aarch64-apple-darwin.dmg)
   - **Intel (`x86_64`):** [`Wirebeam-x86_64-apple-darwin.dmg`](https://wirebeam.io/releases/Wirebeam-x86_64-apple-darwin.dmg)
2. Open the `.dmg` and drag **Wirebeam.app** into **Applications**.
3. Launch **Wirebeam** from Applications (if Gatekeeper prompts on an ad-hoc signed build, **right-click `Wirebeam.app` → Open → Open**).
4. Look for the Wirebeam icon in your top-right menu bar, sign in, and click **Connect**.

### Service Management & Logs (LaunchDaemon)

`install.sh` creates `/Library/LaunchDaemons/io.wirebeam.daemon.plist` with `WIREBEAM_CONFIG_DIR=$HOME/.config/wirebeam` and Unix IPC socket `/var/run/wirebeam/daemon.sock` (falling back to `$XDG_RUNTIME_DIR/wirebeam/daemon.sock` or `~/.config/wirebeam/daemon.sock`).

```sh
# Check daemon status
sudo launchctl print system/io.wirebeam.daemon

# Restart daemon
sudo launchctl kickstart -k system/io.wirebeam.daemon

# Tail logs
tail -f /var/log/wirebeam-daemon.log /var/log/wirebeam-daemon.err
```

### Custom Install Paths

Override install locations with environment variables before running `install.sh`:

```sh
WIREBEAM_INSTALL_DIR="$HOME/.local/bin" \
WIREBEAM_APPS_DIR="$HOME/Applications" \
WIREBEAM_NO_OPEN=1 \
curl -fsSL https://wirebeam.io/install.sh | sh
```

---

## Linux (`x86_64` & `ARM64`)

### Option A: One-Line Installer (Recommended)

Downloads the archive for your architecture, installs `wirebeam` and `wirebeam-daemon` to `/usr/local/bin`, creates `/var/lib/wirebeam`, and enables `/etc/systemd/system/wirebeam-daemon.service` when `systemd` is available:

```sh
curl -fsSL https://wirebeam.io/install.sh | sh
wirebeam up
```

### Option B: Manual Tarball Install

1. Download the archive for your architecture:
   - **`x86_64`:** [`wirebeam-x86_64-unknown-linux-gnu.tar.gz`](https://wirebeam.io/releases/wirebeam-x86_64-unknown-linux-gnu.tar.gz) (`.sha256` also available)
   - **`aarch64` (`arm64`):** [`wirebeam-aarch64-unknown-linux-gnu.tar.gz`](https://wirebeam.io/releases/wirebeam-aarch64-unknown-linux-gnu.tar.gz) (`.sha256` also available)
2. Extract and install:
   ```sh
   tar -xzf wirebeam-x86_64-unknown-linux-gnu.tar.gz
   sudo install -m 0755 wirebeam /usr/local/bin/wirebeam
   sudo install -m 0755 wirebeam-daemon /usr/local/bin/wirebeam-daemon
   sudo mkdir -p /var/lib/wirebeam
   ```
3. Install the systemd service from [`packaging/systemd/wirebeam-daemon.service`](../packaging/systemd/wirebeam-daemon.service):
   ```sh
   sudo cp packaging/systemd/wirebeam-daemon.service /etc/systemd/system/wirebeam-daemon.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now wirebeam-daemon
   ```

The shipped systemd unit runs with `AmbientCapabilities=CAP_NET_ADMIN`, `NoNewPrivileges=true`, and `ProtectSystem=strict` (`ReadWritePaths=/var/run/wirebeam /var/lib/wirebeam`).

### Service Management & Logs (systemd)

```sh
sudo systemctl status wirebeam-daemon
sudo systemctl restart wirebeam-daemon
sudo journalctl -u wirebeam-daemon -f
```

### Firewall & Coexistence Notes

- **Mesh subnet:** Wirebeam uses **`10.13.0.0/16`** by default, so it coexists cleanly with Tailscale (`100.64.0.0/10`) and standard Docker bridge subnets.
- **UFW / firewalld:** For best direct P2P connectivity, allow WireGuard UDP traffic on your mesh interface (`wirebeam0`). Outbound HTTPS/WSS (`443`) is used for control-plane signaling, STUN uses UDP `3478`, and TURN fallback uses UDP, TLS `443`, or TCP.

```sh
# Example (UFW)
sudo ufw allow in on wirebeam0
```

### Static Egress Node (Linux 1-Liner)

To turn a Linux VPS into an approved exit node with persistent `net.ipv4.ip_forward = 1` and `iptables` MASQUERADE NAT, generate a single-use exit-node key in **Dashboard → Static Egress** and run:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://wirebeam.io/exit.sh | WIREBEAM_AUTH_KEY=<wb_join_...> sudo --preserve-env=WIREBEAM_AUTH_KEY sh
```

See **[`docs/STATIC-EGRESS.md`](STATIC-EGRESS.md)** for AWS CloudFormation, `cloud-init`, Docker egress containers, and Scoped CIDR Egress Routes.

---

## Windows (`x86_64`)

### Option A: PowerShell One-Liner (Recommended)

Open **PowerShell as Administrator** and run:

```powershell
irm https://wirebeam.io/install.ps1 | iex
```

What this script does:
1. Downloads `wirebeam-x86_64-pc-windows-msvc.zip` and verifies its SHA-256 checksum.
2. Stops any running `wirebeam-daemon` process / `WirebeamDaemon` scheduled task.
3. Extracts `wirebeam.exe`, `wirebeam-daemon.exe`, and signed `wintun.dll` into `C:\Program Files\Wirebeam` (or `%LOCALAPPDATA%\Wirebeam` if run without Admin).
4. Adds the install directory to your `PATH`.
5. Registers and starts the `WirebeamDaemon` scheduled task running as `NT AUTHORITY\SYSTEM` with highest privileges so Wintun can create the virtual adapter.

Then connect:
```powershell
wirebeam up
```

### Option B: Manual ZIP Install

1. Download [`wirebeam-x86_64-pc-windows-msvc.zip`](https://wirebeam.io/releases/wirebeam-x86_64-pc-windows-msvc.zip).
2. Extract `wirebeam.exe`, `wirebeam-daemon.exe`, and `wintun.dll` to a folder on your `PATH` (for example `C:\Program Files\Wirebeam`).
3. Run `wirebeam-daemon.exe` from an elevated shell (or register a `SYSTEM` scheduled task as in `packaging/install.ps1`).

### Service Management (Scheduled Task)

```powershell
Get-ScheduledTask -TaskName "WirebeamDaemon"
Restart-ScheduledTask -TaskName "WirebeamDaemon"
Stop-ScheduledTask -TaskName "WirebeamDaemon"
```

---

## Docker & Docker Compose

### Build & Run

Using [`packaging/docker/Dockerfile`](../packaging/docker/Dockerfile):

```sh
docker build -f packaging/docker/Dockerfile -t wirebeam .

docker run -d --name wirebeam \
  --restart unless-stopped \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  -e WIREBEAM_CONFIG_DIR=/var/lib/wirebeam \
  -v wirebeam-data:/var/lib/wirebeam \
  wirebeam

# Join your mesh with a Setup Key
docker exec wirebeam wirebeam up --key <wb_join_...>
```

### Docker Compose

```yaml
services:
  wirebeam:
    build:
      context: .
      dockerfile: packaging/docker/Dockerfile
    container_name: wirebeam
    restart: unless-stopped
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
    environment:
      - WIREBEAM_CONFIG_DIR=/var/lib/wirebeam
    volumes:
      - wirebeam-data:/var/lib/wirebeam

volumes:
  wirebeam-data:
```

---

## Proxmox LXC

Unprivileged LXC containers need `/dev/net/tun` passed through from the Proxmox host.

1. On the Proxmox host, append to `/etc/pve/lxc/<CTID>.conf`:
   ```conf
   lxc.cgroup2.devices.allow: c 10:200 rwm
   lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
   ```
2. Restart the container (`pct restart <CTID>`).
3. Inside the container, install and join Wirebeam:
   ```sh
   curl --proto '=https' --tlsv1.2 -fsSL https://wirebeam.io/install.sh | WIREBEAM_AUTH_KEY=<wb_join_...> sh
   ```

Even behind strict CGNAT, Wirebeam automatically falls back to Cloudflare Realtime TURN over TLS `443`.

---

## Headless Servers & CI/CD (Setup Keys)

Create a Setup Key in **Dashboard → Setup Keys** (full-width inline creation panel on Hosted Free or Self-Hosted). You can optionally configure expiry, max uses, **ephemeral** (removes the node when offline), or **pre-approved**.

```sh
# Install + join in a single command (macOS / Linux)
curl --proto '=https' --tlsv1.2 -fsSL https://wirebeam.io/install.sh | WIREBEAM_AUTH_KEY=<wb_join_...> sh

# Or join with a custom node name
wirebeam up --key <wb_join_...> --name ci-runner-01

# Using the join alias
wirebeam join <wb_join_...> --name db-replica

# Using explicit control-plane URL, network ID, and raw auth key
wirebeam login \
  --control-plane https://your-worker.workers.dev \
  --network <net_id> \
  --auth-key <wb_ak_...> \
  --name staging-01
```

### Multi-Network Connections

Stay connected to more than one isolated Wirebeam network at the same time from a single device:

```sh
# List enrolled, connected, and available (owned/invited) networks
wirebeam networks

# Connect an additional network simultaneously (auto-enrolls if needed)
wirebeam connect staging --name laptop-staging

# Disconnect a single network while leaving others connected
wirebeam disconnect staging
```

---

## Mobile (Android APK & iOS XCFramework)

Cloud releases automatically publish:
- **Android APK:** [`Wirebeam-android.apk`](https://wirebeam.io/releases/Wirebeam-android.apk) *(signed release APK)*
- **iOS XCFramework:** [`WirebeamFFI-ios.xcframework.zip`](https://wirebeam.io/releases/WirebeamFFI-ios.xcframework.zip)

See **[`docs/MOBILE.md`](MOBILE.md)** for full Xcode & Gradle build steps and mobile enrollment.

---

## Updating Wirebeam

- **Automatic Background Updates:** `wirebeam-daemon` automatically checks for new releases and applies signed updates within **24 hours**. Every update enforces HTTPS, SHA-256 checksums, pinned **Ed25519 manifest signatures** (`WIREBEAM_RELEASE_PUBKEY`), and archive path-traversal validation. Set `WIREBEAM_AUTO_UPDATE=0` to disable automatic background updates.
- **CLI (macOS, Linux, Windows):**
  ```sh
  wirebeam update
  ```
  Downloads the latest release manifest (`latest.json`), verifies SHA-256 and the Ed25519 signature, replaces the binaries, and restarts the background daemon automatically.
  - On **self-hosted** release mirrors, pass `--releases-url https://your-releases-url` (or set `WIREBEAM_RELEASES_URL`).
- **macOS Menu Bar App:** Click the **Update Now** banner when a new version is available, or re-run `curl -fsSL https://wirebeam.io/install.sh | sh`.

---

## Uninstalling

### macOS

```sh
pkill -x Wirebeam || true
sudo launchctl bootout system/io.wirebeam.daemon || true
sudo rm -f /Library/LaunchDaemons/io.wirebeam.daemon.plist
sudo rm -rf /Applications/Wirebeam.app "/Library/Application Support/Wirebeam" /usr/local/bin/wirebeam /usr/local/bin/wirebeam-daemon /var/run/wirebeam/daemon.sock /tmp/wirebeam-daemon.sock
rm -rf ~/.config/wirebeam
```

### Linux

```sh
sudo systemctl disable --now wirebeam-daemon
sudo rm -f /etc/systemd/system/wirebeam-daemon.service
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/wirebeam /usr/local/bin/wirebeam-daemon /var/run/wirebeam/daemon.sock /tmp/wirebeam-daemon.sock
sudo rm -rf /var/lib/wirebeam
```

### Windows (PowerShell as Administrator)

```powershell
Stop-ScheduledTask -TaskName "WirebeamDaemon" -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "WirebeamDaemon" -Confirm:$false -ErrorAction SilentlyContinue
Get-Process -Name "wirebeam-daemon" -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item -Recurse -Force "$env:ProgramFiles\Wirebeam" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force "$env:USERPROFILE\.config\wirebeam" -ErrorAction SilentlyContinue
# Because WirebeamDaemon runs as SYSTEM, also remove its service profile config directory:
Remove-Item -Recurse -Force "$env:SystemRoot\System32\config\systemprofile\.config\wirebeam" -ErrorAction SilentlyContinue
```
