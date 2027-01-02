# Exit Nodes & Static Egress (BYO-Cloud & Scoped Routes)

Wirebeam supports both **full exit nodes** (route all internet traffic through any approved device you own) and **Static Egress with Scoped CIDR Routes** (send only specific destination IP ranges—like partner APIs or AWS RDS databases—out through a dedicated static IPv4 hosted in your own cloud).

- **Unlimited exit nodes** on every plan (Self-Hosted, Hosted Free, Hosted Relay Pro).
- **Zero IPv4 markup:** Run a tiny Linux VPS in Hetzner, DigitalOcean, AWS, or Oracle Free Tier and keep full ownership of the IP.
- **Automatic IP-change detection:** Nodes report their detected public IP via `/v1/my-ip`, visible in the **Static Egress** dashboard tab.

---

## 1-Click Deploy Static Egress Node

Open **Dashboard → Static Egress → 1-Click Deploy Static Egress Node** (full-width inline panel), enter a node label (e.g. `us-east-egress`) and optional tag (e.g. `egress`), and click **Generate Deploy Kit**.

This mints a **single-use, pre-approved exit-node Setup Key** (shown once, expires in 24 hours) and provides four ready-to-run deployment options:

### 1. Linux VPS 1-Liner (Ubuntu / Debian / RHEL / Amazon Linux)

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://wirebeam.io/exit.sh | WIREBEAM_AUTH_KEY=<wb_join_...> sudo --preserve-env=WIREBEAM_AUTH_KEY sh
```

What `exit.sh` automates:
1. Persists `net.ipv4.ip_forward = 1` in `/etc/sysctl.d/99-wirebeam-egress.conf` and applies it **before** starting `wirebeam-daemon` (because the hardened systemd unit uses `ProtectSystem=strict`).
2. Installs `iptables` automatically (via `apt-get`, `dnf`, `yum`, or `apk`) if missing for outbound `MASQUERADE` NAT.
3. Installs Wirebeam and joins the mesh as an approved exit node using your single-use token.
4. Queries `https://wirebeam.io/v1/my-ip` and prints the detected public IPv4 (remember to reserve it as a Static / Elastic IP in your cloud provider).

*(For self-hosted instances, replace `https://wirebeam.io` with your Worker URL; `exit.sh` honors `WIREBEAM_BASE_URL` and `WIREBEAM_INSTALL_SCRIPT_URL`.)*

### 2. 1-Click AWS CloudFormation (`aws-egress-cfn.yaml`)

The Deploy Kit generates a pre-filled AWS CloudFormation Quick-Create link backed by [`control-plane/public/cloud/aws-egress-cfn.yaml`](../control-plane/public/cloud/aws-egress-cfn.yaml).

The template provisions:
- **EC2 Instance:** Ubuntu 24.04 LTS (`t4g.nano` default ARM64 `~$6.70/mo` incl. public IPv4 Elastic IP; also supports `t4g.micro`, `t3.nano`, `t3.micro`; compare `~$4/mo` Hetzner or `$0` Oracle Cloud Free Tier) with `SourceDestCheck: false`.
- **Dedicated Elastic IP:** Allocated and attached automatically, returned as stack output `StaticEgressIP` for allowlisting in downstream APIs/databases.
- **Security Group:** Allows outbound egress and optional direct WireGuard P2P on UDP `51820`.
- **Bootstrap:** `UserData` runs `exit.sh` with your single-use `wb_join_...` token.

### 3. `cloud-init` (Hetzner, DigitalOcean, Linode, Vultr)

Paste the generated `#cloud-config` snippet into your provider's User Data field when launching a VM:

```yaml
#cloud-config
write_files:
  - path: /etc/sysctl.d/99-wirebeam-egress.conf
    permissions: "0644"
    content: |
      net.ipv4.ip_forward = 1
runcmd:
  - sysctl --system
  - sh -eu -c 'TMP="$(mktemp)"; trap "rm -f \"$TMP\"" EXIT; curl --proto "=https" --tlsv1.2 -fsSL https://wirebeam.io/exit.sh -o "$TMP"; WIREBEAM_AUTH_KEY="<wb_join_...>" sh "$TMP"'
```

### 4. Docker Egress Container

```sh
docker run -d --name wirebeam-egress \
  --restart unless-stopped \
  --cap-add=NET_ADMIN \
  --sysctl net.ipv4.ip_forward=1 \
  --device=/dev/net/tun \
  -e WIREBEAM_CONFIG_DIR=/var/lib/wirebeam \
  -v wirebeam-egress:/var/lib/wirebeam \
  wirebeam

docker exec wirebeam-egress wirebeam up --key <wb_join_...>
```

---

## Scoped CIDR Egress Routes

Instead of forcing **all** internet traffic through an exit node, **Scoped CIDR Egress Routes** send only matching destination IPv4 prefixes through your static egress IP while keeping everything else direct (full speed, lowest latency).

Configure them in **Dashboard → Static Egress → Scoped CIDR Egress Routes**:

| Field | Example | Notes |
| :--- | :--- | :--- |
| **Destination CIDR** | `203.0.113.0/24` | Specific public IPv4 `/32` host or prefix. **Longest-prefix match wins.** |
| **Exit node** | `us-east-egress` | Any approved exit node on your network. |
| **Source tag** | `*` or `backend` | Limits the route to devices carrying the specified tag (`*` applies to all devices). |
| **Label** | `prod-rds` | Optional human-readable description. |

### Inspect Active Scoped Routes on a Device

`wirebeam status` prints all active scoped egress routes along with the assigned exit node name and detected public IP:

```sh
wirebeam status
# Scoped egress routes:
#   203.0.113.0/24 -> us-east-egress (198.51.100.42)
```

---

## Full Exit Node Routing

To route **all** outbound internet traffic from a device through an approved exit node (for example, on untrusted café/hotel Wi-Fi):

1. Toggle **Exit Node → On** for the target device in **Dashboard → Devices** (or deploy via `exit.sh` above).
2. Select the exit node on your client:
   - **CLI:**
     ```sh
     wirebeam exit-node us-east-egress
     wirebeam exit-node off   # or omit the argument to clear
     ```
   - **macOS menu bar app:** Pick the node under **Exit Node (Static IP)**.
   - **iOS & Android apps:** Pick the node under **Exit Node (Static IP)** (see [`MOBILE.md`](MOBILE.md)).

---

## OS Forwarding & Security Guardrails

When `wirebeam-daemon` receives `self_is_exit_node: true` over WebSocket, **exit-node NAT hosting is currently Linux-only** (macOS, Windows, iOS, and Android can *use* exit nodes, not host them):

| OS | Mechanism |
| :--- | :--- |
| **Linux** | `net.ipv4.ip_forward=1` + idempotent `iptables` `MASQUERADE` and `FORWARD` rules |
| **macOS / Windows** | Client routing only (exit-node NAT hosting not yet supported) |

**Loop prevention & client bypass routes:**
- On desktop, `wirebeam-daemon` pins `/32` bypass host routes for the control plane, exit-node WAN endpoint, and TURN relay IP via your physical default gateway before installing split-default routes (`0.0.0.0/1` and `128.0.0.0/1`).
- On Android, `addDisallowedApplication(packageName)` prevents tunnel routing loops.

**Strict cryptokey guardrails:**
- Exit nodes only forward internet-bound traffic whose inner source IP matches the sending peer's assigned mesh IP.
- Exit nodes never bounce traffic back to another mesh `/16` address unless permitted by policy.
- Creating/deleting scoped egress routes and toggling `is_exit_node` require **owner** or **admin** privileges.
