// Shared interactive Documentation Hub for Wirebeam (in-app Docs tab & public /docs).
// Strict CSP-safe: no inline scripts or inline event handlers.

function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[c]);
}

export const DOCS_CATEGORIES = [
  { id: "all", label: "All" },
  { id: "getting-started", label: "Getting Started" },
  { id: "installation", label: "Installation" },
  { id: "cli", label: "CLI Reference" },
  { id: "networking", label: "Networking" },
  { id: "access-control", label: "Access Control" },
  { id: "ai", label: "Wirebeam AI" },
  { id: "operations", label: "Operations" },
  { id: "security", label: "Security" },
  { id: "self-hosting", label: "Self-Hosting" },
  { id: "troubleshooting", label: "Troubleshooting" },
];

export const DOCS_SECTIONS = [
  {
    id: "quick-start",
    anchor: "quick-start",
    category: "getting-started",
    title: "Quick Start (60 Seconds)",
    summary: "Install Wirebeam, connect your first two devices, and verify direct encrypted P2P connectivity.",
    keywords: "start quickstart install connect wirebeam up login key first device ping status",
    cta: { label: "Open Devices", tab: "devices" },
    render: ({ dnsSuffix }) => `
      <p class="muted">Connect laptops, homelabs, and cloud VMs over encrypted WireGuard P2P in under a minute—no config files or enterprise setup.</p>
      <div class="docs-steps">
        <div class="docs-step">
          <div class="row gap"><span class="step-num">1</span><strong>Install Wirebeam</strong></div>
          <p class="caption" style="margin:0;">macOS or Linux (one-line installer):</p>
          ${codeBlock("curl -fsSL https://wirebeam.io/install.sh | sh")}
          <p class="caption" style="margin:0;">Windows (PowerShell as Administrator):</p>
          ${codeBlock("irm https://wirebeam.io/install.ps1 | iex")}
        </div>
        <div class="docs-step">
          <div class="row gap"><span class="step-num">2</span><strong>Connect this device</strong></div>
          <p class="caption" style="margin:0;">Interactive email + 6-digit code login (auto-starts daemon):</p>
          ${codeBlock("wirebeam up")}
          <p class="caption" style="margin:0;">Or headless one-line join using a Setup Key:</p>
          ${codeBlock("wirebeam up --key <wb_join_...>")}
        </div>
        <div class="docs-step">
          <div class="row gap"><span class="step-num">3</span><strong>Verify your mesh</strong></div>
          ${codeBlock(`wirebeam status\nwirebeam ping <device>.${dnsSuffix}`)}
          <p class="caption" style="margin:0;">Repeat steps 1–2 on a second device to see live peer status, NAT type, and direct vs. relay path.</p>
        </div>
      </div>
      <div class="docs-callout tip">
        <strong>Tip:</strong> On macOS, you can also download the <code>.dmg</code> menu bar app from the Installation section below, drag <strong>Wirebeam.app</strong> to Applications, and click <strong>Connect</strong>.
      </div>
    `,
  },
  {
    id: "migrate-tailscale",
    anchor: "migrate-tailscale",
    category: "getting-started",
    title: "1-Click Migrate from Tailscale (AI Prompt or Script)",
    summary: "Move devices, MagicDNS, team invites, HuJSON ACLs, exit nodes, subnet routes, and Serve/Funnel configs from Tailscale with zero downtime.",
    keywords: "tailscale migrate migration transfer move switch hujson acl script ai prompt claude codex antigravity magicdns funnel serve subnet route exit node",
    cta: { label: "Open Access Rules", tab: "rules" },
    render: ({ dnsSuffix }) => `
      <p class="muted">Wirebeam defaults to <code>10.13.0.0/16</code> while Tailscale uses <code>100.64.0.0/10</code>, so both meshes run side-by-side while you cut over device by device with zero SSH lockout.</p>

      <h4>Option A: 1-Click AI Agent Prompt (Recommended)</h4>
      <p class="caption">Paste into <strong>Claude Code</strong>, <strong>Codex</strong>, or <strong>Antigravity</strong>:</p>
      ${codeBlock(`Read https://wirebeam.io/migrate-tailscale.md and migrate my Tailscale network to Wirebeam safely with a dry-run preview before applying any changes.`)}
      <p class="caption">The runbook (<a href="/migrate-tailscale.md" target="_blank" rel="noopener" class="docs-link">/migrate-tailscale.md</a>) enforces read-only discovery first, flags any non-1:1 ACL features (<code>ssh</code>, <code>grants</code>, <code>group:*</code>), waits for your confirmation, and keeps Tailscale connected until every host is verified.</p>

      <h4>Option B: Zero-Dependency Migration Script (Node 18+)</h4>
      ${codeBlock(`# 1. Download the MIT migration script\ncurl -fsSL https://wirebeam.io/migrate-tailscale.mjs -o migrate-tailscale.mjs\n\n# 2. Read-only dry-run (uses TAILSCALE_API_KEY and/or local tailscale CLI)\nnode migrate-tailscale.mjs --dry-run\n\n# 3. Apply to Wirebeam Cloud (or pass --control-plane <URL> for self-hosted)\nnode migrate-tailscale.mjs --apply --out-keys ./wirebeam-migration-keys.txt`)}

      <h4>What Gets Mapped</h4>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Tailscale</th><th>Wirebeam (MIT Core API)</th></tr></thead>
          <tbody>
            <tr><td>Tailnet</td><td><code>POST /v1/networks</code></td></tr>
            <tr><td>MagicDNS</td><td>BeamDNS (<code>PATCH /v1/networks/:id/dns</code>, <code>&lt;host&gt;.${esc(dnsSuffix)}</code>)</td></tr>
            <tr><td>Users</td><td>Team invites (<code>POST /v1/networks/:id/invites</code>)</td></tr>
            <tr><td>HuJSON ACLs</td><td>Visual rules + Default-Deny (<code>rules/apply-batch</code> + <code>policy</code>)</td></tr>
            <tr><td>Exit nodes &amp; subnet routes</td><td><code>exit.sh</code> + Scoped CIDR <code>egress-routes</code></td></tr>
            <tr><td>Serve / Funnel</td><td><code>wirebeam share &lt;port&gt;</code> (private default; <code>--public</code> for Funnel)</td></tr>
            <tr><td>Auth keys</td><td>Pre-approved <code>wb_join_...</code> Setup Keys grouped by tag set</td></tr>
          </tbody>
        </table>
      </div>
      <div class="docs-callout tip">
        <strong>Zero-Downtime Cutover:</strong> Never run <code>tailscale down</code> until <code>wirebeam status</code> and <code>wirebeam ping &lt;peer&gt;</code> succeed on each device. Delete your <code>0600</code> keys file once all hosts have joined.
      </div>
    `,
  },
  {
    id: "installation",
    anchor: "installation",
    category: "installation",
    title: "Installation & Platforms",
    summary: "Direct downloads, macOS LaunchDaemon, Linux systemd, Windows Wintun, Docker, Proxmox LXC, updates, and uninstall.",
    keywords: "macos dmg linux tarball systemd windows wintun powershell docker compose proxmox lxc cgnat update uninstall launchd",
    render: () => `
      <h4>Direct Downloads</h4>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Platform</th><th>Architecture</th><th>Artifact</th></tr></thead>
          <tbody>
            <tr><td><strong>macOS</strong> (App + CLI)</td><td>Apple Silicon (arm64)</td><td><a href="/releases/Wirebeam-aarch64-apple-darwin.dmg" class="docs-link">Wirebeam-aarch64-apple-darwin.dmg</a></td></tr>
            <tr><td><strong>macOS</strong> (App + CLI)</td><td>Intel (x86_64)</td><td><a href="/releases/Wirebeam-x86_64-apple-darwin.dmg" class="docs-link">Wirebeam-x86_64-apple-darwin.dmg</a></td></tr>
            <tr><td><strong>Linux</strong> (CLI + Daemon)</td><td>x86_64</td><td><a href="/releases/wirebeam-x86_64-unknown-linux-gnu.tar.gz" class="docs-link">wirebeam-x86_64-unknown-linux-gnu.tar.gz</a></td></tr>
            <tr><td><strong>Linux</strong> (CLI + Daemon)</td><td>ARM64 (aarch64)</td><td><a href="/releases/wirebeam-aarch64-unknown-linux-gnu.tar.gz" class="docs-link">wirebeam-aarch64-unknown-linux-gnu.tar.gz</a></td></tr>
            <tr><td><strong>Windows</strong> (CLI + Wintun)</td><td>x86_64</td><td><a href="/releases/wirebeam-x86_64-pc-windows-msvc.zip" class="docs-link">wirebeam-x86_64-pc-windows-msvc.zip</a></td></tr>
            <tr><td><strong>Android</strong> (App APK)</td><td>arm64-v8a / armeabi-v7a / x86_64</td><td><a href="/releases/Wirebeam-android.apk" class="docs-link">Wirebeam-android.apk</a></td></tr>
            <tr><td><strong>iOS</strong> (XCFramework)</td><td>arm64 / Simulator</td><td><a href="/releases/WirebeamFFI-ios.xcframework.zip" class="docs-link">WirebeamFFI-ios.xcframework.zip</a></td></tr>
          </tbody>
        </table>
      </div>

      <h4>macOS (LaunchDaemon)</h4>
      <p class="muted"><code>install.sh</code> installs <code>Wirebeam.app</code> to <code>/Applications</code>, binaries to <code>/usr/local/bin</code>, and registers <code>/Library/LaunchDaemons/io.wirebeam.daemon.plist</code>. If Gatekeeper prompts on a downloaded <code>.dmg</code>, right-click <strong>Wirebeam.app → Open</strong>.</p>
      ${codeBlock(`# Check daemon status\nsudo launchctl print system/io.wirebeam.daemon\n\n# Restart daemon\nsudo launchctl kickstart -k system/io.wirebeam.daemon\n\n# Tail logs\ntail -f /var/log/wirebeam-daemon.log /var/log/wirebeam-daemon.err`)}

      <h4>Linux (systemd)</h4>
      <p class="muted">Installs binaries to <code>/usr/local/bin</code>, state to <code>/var/lib/wirebeam</code>, and enables <code>wirebeam-daemon.service</code> with <code>AmbientCapabilities=CAP_NET_ADMIN</code>, <code>NoNewPrivileges=true</code>, and <code>ProtectSystem=strict</code>.</p>
      ${codeBlock(`sudo cp packaging/systemd/wirebeam-daemon.service /etc/systemd/system/\nsudo systemctl daemon-reload\nsudo systemctl enable --now wirebeam-daemon\nsudo systemctl status wirebeam-daemon\nsudo journalctl -u wirebeam-daemon -f`)}
      <p class="caption">Default subnet <code>10.13.0.0/16</code> coexists cleanly with Tailscale (<code>100.64.0.0/10</code>) and Docker bridge networks. With UFW: <code>sudo ufw allow in on wirebeam0</code>.</p>

      <h4>Windows (Wintun &amp; Scheduled Task)</h4>
      <p class="muted">Run PowerShell as Administrator. The installer verifies SHA-256 checksums, extracts <code>wirebeam.exe</code>, <code>wirebeam-daemon.exe</code>, and signed <code>wintun.dll</code> into <code>C:\\Program Files\\Wirebeam</code>, updates <code>PATH</code>, and starts the <code>WirebeamDaemon</code> scheduled task as <code>NT AUTHORITY\\SYSTEM</code>.</p>
      ${codeBlock(`irm https://wirebeam.io/install.ps1 | iex\nGet-ScheduledTask -TaskName "WirebeamDaemon"\nRestart-ScheduledTask -TaskName "WirebeamDaemon"`)}

      <h4>Docker &amp; Docker Compose</h4>
      ${codeBlock(`docker run -d --name wirebeam \\\n  --restart unless-stopped \\\n  --cap-add=NET_ADMIN \\\n  --device=/dev/net/tun \\\n  -e WIREBEAM_CONFIG_DIR=/var/lib/wirebeam \\\n  -v wirebeam-data:/var/lib/wirebeam \\\n  wirebeam\n\n# Join with a Setup Key:\ndocker exec wirebeam wirebeam up --key <wb_join_...>`)}

      <h4>Proxmox LXC (behind CGNAT)</h4>
      <p class="muted">On the Proxmox host, pass through <code>/dev/net/tun</code> in <code>/etc/pve/lxc/&lt;CTID&gt;.conf</code>, run <code>pct restart &lt;CTID&gt;</code>, then install inside the container. Wirebeam automatically falls back to Cloudflare Realtime TURN over TLS 443 when UDP is blocked.</p>
      ${codeBlock(`lxc.cgroup2.devices.allow: c 10:200 rwm\nlxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file`)}

      <h4>Mobile Clients (iOS &amp; Android)</h4>
      <p class="muted">Native SwiftUI (<code>mobile/ios/</code> with <code>NEPacketTunnelProvider</code>) and Kotlin Jetpack Compose (<code>mobile/android/</code> with <code>VpnService</code>) clients powered by the shared Rust core in <code>client/crates/wirebeam-ffi</code>. Enroll using any <code>wb_join_...</code> Setup Key. See <code>docs/MOBILE.md</code> in the repository for Xcode &amp; Gradle build instructions.</p>

      <h4>Updating &amp; Uninstalling</h4>
      <p class="muted">Daemons check for signed updates automatically within 24 hours (disable with <code>WIREBEAM_AUTO_UPDATE=0</code>). Both automatic updates and <code>wirebeam update</code> enforce HTTPS, SHA-256 checksums, pinned Ed25519 manifest signatures, and archive path-traversal validation.</p>
      ${codeBlock(`# Update CLI & daemon in place (verifies SHA-256 + Ed25519)\nwirebeam update\n\n# Self-hosted release mirror\nwirebeam update --releases-url https://your-mirror.example/releases`)}
      <div class="docs-callout note">
        <strong>Uninstall:</strong> Stop and remove the service (<code>launchctl bootout system/io.wirebeam.daemon</code> on macOS, <code>systemctl disable --now wirebeam-daemon</code> on Linux, or <code>Unregister-ScheduledTask -TaskName "WirebeamDaemon"</code> on Windows), then remove the binaries, socket (<code>/var/run/wirebeam/daemon.sock</code>), and config directory (<code>~/.config/wirebeam</code> or <code>/var/lib/wirebeam</code>).
      </div>
    `,
  },
  {
    id: "cli-reference",
    anchor: "cli-reference",
    category: "cli",
    title: "CLI Reference",
    summary: "Every subcommand and flag in the wirebeam Rust CLI.",
    keywords: "cli command up login join down status networks connect disconnect ping exit-node rules ai share tunnel pubkey update version control-plane key name network auth-key email releases-url",
    render: ({ dnsSuffix }) => `
      <p class="muted">The <code>wirebeam</code> CLI talks to the local background daemon over a UID-gated Unix socket (<code>/var/run/wirebeam/daemon.sock</code>, falling back to <code>$XDG_RUNTIME_DIR/wirebeam/daemon.sock</code> or <code>~/.config/wirebeam/daemon.sock</code>) or authenticated loopback TCP with <code>ipc.token</code> on Windows. Run any command with <code>--help</code> for inline usage.</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Command</th><th>Flags</th><th>What it does</th></tr></thead>
          <tbody>
            <tr><td><code>wirebeam up</code></td><td><code>--control-plane &lt;url&gt;</code>, <code>--key &lt;wb_join_...&gt;</code>, <code>--name &lt;node&gt;</code></td><td>Auto-starts the daemon, guides first-time login if needed, and connects to your mesh.</td></tr>
            <tr><td><code>wirebeam login</code></td><td><code>--control-plane &lt;url&gt;</code>, <code>--key &lt;tok&gt;</code>, <code>--network &lt;id&gt;</code>, <code>--auth-key &lt;raw&gt;</code>, <code>--email &lt;addr&gt;</code>, <code>--name &lt;node&gt;</code></td><td>Authenticates and registers this device using interactive email OTP or explicit Setup Key fields.</td></tr>
            <tr><td><code>wirebeam join &lt;token&gt;</code></td><td><code>--name &lt;node&gt;</code></td><td>One-step alias to join a network using a <code>wb_join_...</code> token.</td></tr>
            <tr><td><code>wirebeam down</code></td><td>—</td><td>Disconnects the WireGuard tunnel and cleans up routes.</td></tr>
            <tr><td><code>wirebeam status</code></td><td>—</td><td>Displays this node's mesh IP, NAT type, key expiry countdown, active scoped egress routes, connected peers, and direct vs. relay path.</td></tr>
            <tr><td><code>wirebeam networks</code></td><td>—</td><td>Lists enrolled, connected, and available (owned/invited) networks.</td></tr>
            <tr><td><code>wirebeam connect &lt;network&gt;</code></td><td><code>--name &lt;node&gt;</code></td><td>Connects an additional network simultaneously (auto-enrolls if needed).</td></tr>
            <tr><td><code>wirebeam disconnect &lt;network&gt;</code></td><td>—</td><td>Disconnects a single network while leaving others connected.</td></tr>
            <tr><td><code>wirebeam ping &lt;host&gt;</code></td><td>—</td><td>Resolves a peer BeamDNS name (e.g. <code>laptop.${dnsSuffix}</code>).</td></tr>
            <tr><td><code>wirebeam exit-node [name|off]</code></td><td>Optional device name or <code>off</code></td><td>Routes outbound internet traffic through an approved exit node; pass <code>off</code> or omit to clear.</td></tr>
            <tr><td><code>wirebeam rules</code></td><td>—</td><td>Prints the active deterministic ACL rules enforced locally on this device.</td></tr>
            <tr><td><code>wirebeam ai status</code></td><td>—</td><td>Shows whether Wirebeam AI is enabled, approved, and active, plus its private local endpoint (<code>http://ai.${dnsSuffix}/v1</code>).</td></tr>
            <tr><td><code>wirebeam share &lt;port&gt;</code></td><td><code>--slug &lt;s&gt;</code>, <code>--domain &lt;d&gt;</code>, <code>--public</code>, <code>--host &lt;ip&gt;</code>, <code>--https</code>, <code>--label &lt;l&gt;</code></td><td>Creates a Cloudflare-edge HTTPS tunnel to a local or mesh-CIDR port (private to network members by default).</td></tr>
            <tr><td><code>wirebeam tunnel</code></td><td><code>list</code>, <code>access &lt;target&gt; &lt;private|public&gt;</code>, <code>rm &lt;target&gt;</code></td><td>Lists, changes access mode, or deletes HTTPS edge tunnels by ID, slug, or <code>slug.domain</code>.</td></tr>
            <tr><td><code>wirebeam pubkey</code></td><td>—</td><td>Ensures a local Curve25519 keypair exists and prints the public key only.</td></tr>
            <tr><td><code>wirebeam update</code></td><td><code>--releases-url &lt;url&gt;</code></td><td>Downloads the latest release manifest, verifies SHA-256 and pinned Ed25519 signature, updates binaries, and restarts the daemon.</td></tr>
            <tr><td><code>wirebeam version</code></td><td>—</td><td>Prints the installed Wirebeam CLI version.</td></tr>
          </tbody>
        </table>
      </div>
      ${codeBlock(`# Connect interactively\nwirebeam up\n\n# Stay connected to multiple networks simultaneously\nwirebeam networks\nwirebeam connect staging --name laptop-staging\nwirebeam disconnect staging\n\n# Headless join with custom hostname\nwirebeam up --key <wb_join_...> --name ci-runner-01\n\n# Check Wirebeam AI status\nwirebeam ai status\n\n# Expose localhost:3000 over Cloudflare-edge HTTPS (private by default)\nwirebeam share 3000\nwirebeam share 8080 --slug my-demo --domain wirebeam.dev --public\nwirebeam tunnel list\nwirebeam tunnel access my-demo private\nwirebeam tunnel rm my-demo\n\n# Explicit self-hosted login\nwirebeam login \\\n  --control-plane https://vpn.example.com \\\n  --network <net_id> \\\n  --auth-key <wb_ak_...> \\\n  --name staging-01\n\n# Route all traffic through an approved exit node, then restore direct routing\nwirebeam exit-node home-server\nwirebeam exit-node off`)}
    `,
  },
  {
    id: "devices-guide",
    anchor: "devices-guide",
    category: "networking",
    title: "Devices, Mesh IPs & Key Expiry",
    summary: "How private IPs are allocated, how zero-trust device approval works, and when to renew or disable 180-day key expiry.",
    keywords: "device ip cidr 10.13.0.0/16 rfc1918 cgnat approve pending key expiry renew 180 days disable rename remove",
    cta: { label: "Open Devices", tab: "devices" },
    render: ({ dnsSuffix }) => `
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Private Mesh IP Allocation</strong>
          <p class="muted">Every new network defaults to <code>10.13.0.0/16</code> so it won't collide with Tailscale (<code>100.64.0.0/10</code>) or standard LANs. Custom networks accept any RFC 1918 or CGNAT (<code>100.64.0.0/10</code>) CIDR with prefix <code>/16</code> to <code>/24</code>.</p>
        </div>
        <div class="docs-kv">
          <strong>Zero-Trust Approval</strong>
          <p class="muted">Devices registered via interactive login or a non-pre-approved Setup Key start as <strong>Pending</strong>. Pending peers cannot pass mesh traffic until an admin clicks <strong>Approve</strong>. Pre-approved Setup Keys skip manual approval.</p>
        </div>
        <div class="docs-kv">
          <strong>180-Day Key Expiry</strong>
          <p class="muted">Device keys expire after 180 days by default as a hygiene safeguard against forgotten laptops. Use <strong>Renew 180d</strong> to extend an expiring key, or <strong>Disable expiry</strong> for unattended homelab servers and routers.</p>
        </div>
        <div class="docs-kv">
          <strong>Renaming &amp; Removing</strong>
          <p class="muted">Device names are lowercase DNS labels (<code>a-z</code>, <code>0-9</code>, hyphens). Renaming immediately updates <code>&lt;name&gt;.${dnsSuffix}</code> across connected peers via WebSocket. Removing a device revokes its mesh IP and drops active sessions.</p>
        </div>
      </div>
      <div class="docs-callout tip">
        <strong>Quick copy &amp; bulk actions:</strong> In the <strong>Devices</strong> table, click any Private IP pill or BeamDNS hostname to copy it straight to your clipboard. Use row checkboxes (or Select All) for bulk approve, revoke, tagging with the unified <strong>Tag Picker</strong>, key expiry updates, and delete—plus the clickable <strong>Fleet Version Strip</strong> and CSV/JSON/SSH Config exports.
      </div>
    `,
  },
  {
    id: "exit-nodes",
    anchor: "exit-nodes",
    category: "networking",
    title: "Exit Nodes & Static Egress (BYO-Cloud & Scoped Routes)",
    summary: "Route all internet traffic or specific destination CIDRs through a dedicated static IPv4 VPS in your own cloud—unlimited on every plan.",
    keywords: "exit node static egress byo cloud scoped cidr routes aws cloudformation exit.sh cloud-init docker iptables elastic ip allowlist",
    cta: { label: "Open Static Egress", tab: "egress" },
    render: () => `
      <p class="muted">Run a tiny Linux exit node in your own cloud (Hetzner, DigitalOcean, AWS, Oracle Free Tier) with a dedicated static IPv4—zero IPv4 markup, full ownership, and automatic public IP-change detection (via <code>/v1/my-ip</code>). Exit nodes are unlimited on every plan.</p>

      <h4>1-Click Deploy Static Egress Node</h4>
      <p class="muted">Open <strong>Static Egress → Generate Deploy Kit</strong> (full-width inline panel) to mint a single-use, pre-approved exit-node Setup Key (24h expiry) with four ready-to-run options:</p>
      <div class="docs-steps">
        <div class="docs-step">
          <div class="row gap"><span class="step-num">1</span><strong>Linux VPS 1-Liner (Ubuntu / Debian / RHEL / Amazon Linux)</strong></div>
          <p class="caption" style="margin:0;">Persists <code>net.ipv4.ip_forward = 1</code> in <code>/etc/sysctl.d/99-wirebeam-egress.conf</code>, installs <code>iptables</code> if needed, joins as an exit node, and prints the detected public IPv4:</p>
          ${codeBlock("curl -fsSL https://wirebeam.io/exit.sh | sudo sh -s -- <wb_join_...>")}
        </div>
        <div class="docs-step">
          <div class="row gap"><span class="step-num">2</span><strong>AWS CloudFormation (1-Click EC2 + Elastic IP)</strong></div>
          <p class="caption" style="margin:0;">Provisions an Ubuntu 24.04 instance (<code>t4g.nano</code> default ARM64 ~$6.70/mo incl. public IPv4 Elastic IP; ~$4/mo Hetzner; $0 Oracle Free) with <code>SourceDestCheck: false</code>, dedicated Elastic IP, and auto-bootstrap via <code>/cloud/aws-egress-cfn.yaml</code>.</p>
        </div>
        <div class="docs-step">
          <div class="row gap"><span class="step-num">3</span><strong>cloud-init &amp; Docker</strong></div>
          <p class="caption" style="margin:0;">Paste the generated <code>#cloud-config</code> into Hetzner/DigitalOcean User Data, or run an egress container with <code>--cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 --device=/dev/net/tun</code>.</p>
        </div>
      </div>

      <h4>Scoped CIDR Egress Routes</h4>
      <p class="muted">Send <strong>only</strong> matching destination IPv4 prefixes (e.g. partner APIs or RDS databases like <code>203.0.113.0/24</code>) through a static egress IP while keeping all other internet traffic direct. <strong>Longest-prefix match wins</strong>, and routes can be scoped to specific source tags (or <code>*</code> for all devices). Inspect active routes with <code>wirebeam status</code>.</p>

      <h4>Full Exit Node Routing</h4>
      ${codeBlock(`# Route all outbound internet traffic through an approved exit node\nwirebeam exit-node us-east-egress\n\n# Restore direct internet routing\nwirebeam exit-node off`)}
      <p class="caption">OS forwarding &amp; NAT are configured automatically on Linux (<code>iptables</code> MASQUERADE). Exit-node NAT hosting is currently Linux-only; macOS, Windows, iOS, and Android can <em>use</em> exit nodes. Desktop clients pin <code>/32</code> bypass routes for the control plane, exit-node WAN endpoint, and TURN relay before installing split-default routes.</p>
      <div class="docs-callout tip">
        <strong>Simultaneous Multi-Network Connections:</strong> One device can stay connected to multiple networks at the same time (for example, <code>homelab</code> and <code>prod</code>). Use <code>wirebeam networks</code> to list enrolled and available networks, <code>wirebeam connect &lt;network&gt;</code> to add a live connection (auto-enrolling if needed), and <code>wirebeam disconnect &lt;network&gt;</code> to drop one without disconnecting the others.
      </div>
      <div class="docs-callout warn">
        <strong>Security guardrail:</strong> Exit nodes only forward internet-bound traffic whose inner source IP matches the sending peer's mesh IP and never bounce traffic back to another mesh <code>/16</code> address.
      </div>
    `,
  },
  {
    id: "tunnels",
    anchor: "tunnels",
    category: "networking",
    title: "HTTPS Tunnels (Cloudflare Edge)",
    summary: "Expose local or mesh web apps over Cloudflare Universal SSL (*.wirebeam.app / *.wirebeam.dev)—private to network members by default.",
    keywords: "https tunnel tunnels share expose cloudflare edge universal ssl wirebeam.app wirebeam.dev private public cookie ssrf localhost",
    cta: { label: "Open Tunnels", tab: "tunnels" },
    render: () => `
      <p class="muted">Publish local HTTP/HTTPS services (like <code>localhost:3000</code>, Home Assistant, or staging previews) through Cloudflare Universal SSL with zero open firewall ports. Every tunnel URL is automatically scoped to your network (<code>https://&lt;slug&gt;-&lt;network&gt;.wirebeam.app</code>), so teams can use names like <code>app</code>, <code>api</code>, or <code>demo</code> with zero collisions. Requests proxy over your device's existing outbound WebSocket in 256 KiB chunks—<strong>private to your network members by default</strong>.</p>
      ${codeBlock(`# Private tunnel (network members only)\nwirebeam share 3000\n\n# Custom slug (scoped to <slug>-<network>), domain, and public link\nwirebeam share 8080 --slug demo --domain wirebeam.dev --label "Demo" --public\n\n# Manage existing tunnels (short slug or full slug both work)\nwirebeam tunnel list\nwirebeam tunnel access demo private\nwirebeam tunnel rm demo`)}
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Private vs. Public Access</strong>
          <p class="muted"><strong>Private (default):</strong> Visitors authenticate via <code>/v1/tunnels/auth</code> (60s handoff → 12h <code>__Host-wb_tunnel</code> cookie scoped to that tunnel host; stripped before reaching your app). <strong>Public:</strong> Anyone with the link can access it.</p>
        </div>
        <div class="docs-kv">
          <strong>Multi-Domain &amp; Custom Domains</strong>
          <p class="muted">Hosted Cloud supports <code>*.wirebeam.app</code> and <code>*.wirebeam.dev</code>. Connect your Cloudflare account in <strong>Settings → Cloudflare Account</strong> (<code>Zone:Read</code> &amp; <code>DNS:Edit</code>) to attach custom domains with automatic <strong>DNS drift detection</strong> and <strong>1-Click Repair</strong>. Self-hosters can set <code>TUNNEL_BASE_DOMAINS</code>.</p>
        </div>
        <div class="docs-kv">
          <strong>Limits &amp; Quota</strong>
          <p class="muted">Up to <strong>10 MiB</strong> request body and <strong>15 MiB</strong> response body. Hosted Cloud HTTPS tunnels are unmetered (governed by fair-use request &amp; concurrency limits and never count against your monthly TURN relay allowance); unlimited on Self-Hosted.</p>
        </div>
        <div class="docs-kv">
          <strong>Security Guardrails</strong>
          <p class="muted">Target host must be loopback (<code>127.0.0.1</code> / <code>localhost</code>) or an IPv4 inside your mesh <code>/16</code> CIDR. Devices can only manage their own tunnels; reserved slugs are rejected; all CRUD events are audit-logged.</p>
        </div>
      </div>
    `,
  },
  {
    id: "magic-dns",
    anchor: "magic-dns",
    category: "networking",
    title: "BeamDNS",
    summary: "Resolve private peer hostnames locally with 0 ms latency and zero public DNS exposure.",
    keywords: "magicdns dns hostname suffix fqdn ssh internal lan mesh home.arpa wirebeam.io",
    cta: { label: "Open BeamDNS", tab: "dns" },
    render: ({ dnsSuffix, networkName }) => `
      <p class="muted">BeamDNS automatically maps every device in <strong>${esc(networkName)}</strong> to <code>&lt;device&gt;.${esc(dnsSuffix)}</code>. Names are resolved locally by the Wirebeam daemon using OS split-DNS—there are zero public DNS queries and zero external DNS leakage.</p>
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Allowed Suffixes</strong>
          <p class="muted">On Hosted Cloud, the <code>.wirebeam.io</code> root suffix is locked (or <code>.dev.wirebeam.io</code> in dev); customize the subdomain slug or use private suffixes like <code>.internal</code>, <code>.lan</code>, <code>.mesh</code>, and <code>.home.arpa</code>.</p>
        </div>
        <div class="docs-kv">
          <strong>Live OS Split-DNS Push</strong>
          <p class="muted">Toggling BeamDNS, changing the subdomain, or renaming a device pushes updated peer maps and OS split-DNS config straight to connected devices over WebSocket—without hijacking bare <code>wirebeam.io</code> domains.</p>
        </div>
      </div>
      <div class="docs-callout tip">
        <strong>Wirebeam AI endpoint:</strong> When <strong>Wirebeam AI</strong> is enabled, approved devices also resolve <code>ai.${dnsSuffix}</code> locally via BeamDNS to the daemon's local-only HTTP proxy (never public DNS).
      </div>
      ${codeBlock(`# Resolve or SSH using BeamDNS hostnames for ${networkName}:\nwirebeam ping nas.${dnsSuffix}\nssh admin@home-server.${dnsSuffix}\ncurl http://staging.${dnsSuffix}:8080/health`)}
    `,
  },
  {
    id: "networking-relay",
    anchor: "networking-relay",
    category: "networking",
    title: "Direct P2P, NAT Types & Relay Metering",
    summary: "Direct P2P hole-punching (LAN/IPv6, PCP/NAT-PMP/UPnP, dual-STUN, roaming), multi-transport TURN fallback, and separate relay metering.",
    keywords: "nat open cone symmetric cgnat stun turn relay meter quota 5gb 100gb p2p direct cloudflare realtime ipv6 upnp pcp nat-pmp roaming birthday",
    cta: { label: "View Relay Meter", tab: "reports" },
    render: () => `
      <p class="muted">Wirebeam aggressively establishes direct peer-to-peer WireGuard UDP tunnels using <strong>LAN &amp; dual-stack IPv6 discovery</strong>, <strong>PCP / NAT-PMP / UPnP</strong> router port mapping, <strong>dual-STUN NAT detection</strong> (<code>stun.cloudflare.com:3478</code>), <strong>birthday-paradox NAT spraying</strong> for hard NATs, and <strong>bidirectional roaming</strong>. Connected peers periodically re-probe and automatically upgrade from relay back to direct P2P.</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>NAT Type</th><th>Typical Environment</th><th>Connection Path</th><th>Counts Toward Relay Cap?</th></tr></thead>
          <tbody>
            <tr><td><strong>Open</strong></td><td>Cloud VMs, public IPv4/IPv6 servers</td><td>Direct WireGuard P2P</td><td>No (unlimited)</td></tr>
            <tr><td><strong>Cone NAT</strong></td><td>Home routers, standard office Wi-Fi</td><td>Direct WireGuard P2P (PCP/NAT-PMP/UPnP + STUN)</td><td>No (unlimited)</td></tr>
            <tr><td><strong>Symmetric NAT</strong></td><td>CGNAT, cellular, strict corporate firewalls</td><td>Real RFC 5766 TURN ChannelData (UDP / TLS 443 / TCP)</td><td>Yes (ciphertext only)</td></tr>
          </tbody>
        </table>
      </div>
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Hosted Free</strong>
          <p class="muted">Unlimited users, unlimited devices, unlimited direct P2P, and a <strong>5 GB/month</strong> fallback TURN relay allowance (resets monthly, UTC; direct P2P and HTTPS tunnels are unmetered).</p>
        </div>
        <div class="docs-kv">
          <strong>Hosted Relay Pro ($20/mo) &amp; Fleet Ops ($99/mo)</strong>
          <p class="muted">Unlimited users, unlimited devices, unlimited direct P2P, and a <strong>100 GB/month</strong> (Pro) or <strong>500 GB/month</strong> (Fleet Ops) fallback TURN relay allowance—no surprise overage bills. Track live usage in the compact sidebar relay meter.</p>
        </div>
      </div>
      <div class="docs-callout note">
        <strong>Accurate metering &amp; E2E encryption:</strong> Relay traffic (<code>relay_tx_bytes</code> / <code>relay_rx_bytes</code>) is tracked separately from direct P2P traffic so direct transfers never eat your quota. Even on TURN relay, relays only see opaque WireGuard ciphertext.
      </div>
    `,
  },
  {
    id: "access-rules",
    anchor: "access-rules",
    category: "access-control",
    title: "Access Rules & Tags (Zero HuJSON)",
    summary: "Build deterministic tag-and-port firewall rules with Zero-Trust default-deny and stateful bidirectional conntrack, enforced locally in Rust.",
    keywords: "acl rules firewall tag tags protocol tcp udp icmp port range priority allow deny least privilege zero trust default policy conntrack hujson",
    cta: { label: "Open Access Rules", tab: "rules" },
    render: () => `
      <p class="muted">Access Rules control which devices can reach which ports. Every node receives the full ruleset and evaluates packets deterministically in Rust—with <strong>stateful bidirectional conntrack</strong> so return packets for permitted flows are automatically allowed.</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Field</th><th>Values / Format</th><th>Notes</th></tr></thead>
          <tbody>
            <tr><td><strong>From tag</strong></td><td><code>*</code> or tag (e.g. <code>dev</code>, <code>ci</code>)</td><td>Matches the source device's tag list. Assign tags with the unified <strong>Tag Picker</strong> across Devices, Access Rules, Setup Keys, SSO Apps, Wirebeam AI, and Fleet Ops.</td></tr>
            <tr><td><strong>To tag</strong></td><td><code>*</code> or tag (e.g. <code>staging</code>, <code>db</code>)</td><td>Matches the destination device's tag list.</td></tr>
            <tr><td><strong>Protocol</strong></td><td><code>any</code>, <code>tcp</code>, <code>udp</code>, <code>icmp</code></td><td>Use <code>icmp</code> for ping checks, <code>tcp</code> for SSH/HTTP/SQL.</td></tr>
            <tr><td><strong>Port or range</strong></td><td><code>*</code>, <code>22</code>, <code>5432</code>, <code>8000-8080</code></td><td>Single port, inclusive range, or wildcard <code>*</code>.</td></tr>
            <tr><td><strong>Action</strong></td><td><code>allow</code> or <code>deny</code></td><td>First matching rule decides the packet fate.</td></tr>
            <tr><td><strong>Priority</strong></td><td><code>1</code>–<code>10000</code> (default <code>100</code>)</td><td><strong>Lowest number runs first.</strong> Put specific <code>allow</code> rules at 50–100 and a catch-all <code>deny</code> at 1000+.</td></tr>
          </tbody>
        </table>
      </div>
      <h4>Common Least-Privilege Recipes</h4>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Priority</th><th>Action</th><th>From → To</th><th>Proto : Port</th><th>Purpose</th></tr></thead>
          <tbody>
            <tr><td><code>50</code></td><td><span class="badge ok">allow</span></td><td><code>dev</code> → <code>staging</code></td><td><code>tcp:22</code></td><td>Let developer laptops SSH into staging</td></tr>
            <tr><td><code>60</code></td><td><span class="badge ok">allow</span></td><td><code>ci</code> → <code>db</code></td><td><code>tcp:5432</code></td><td>Allow CI runners to reach Postgres</td></tr>
            <tr><td><code>70</code></td><td><span class="badge ok">allow</span></td><td><code>*</code> → <code>web</code></td><td><code>tcp:80-443</code></td><td>Allow HTTP/HTTPS (note: use two rules for exact 80 &amp; 443)</td></tr>
            <tr><td><code>1000</code></td><td><span class="badge danger">deny</span></td><td><code>*</code> → <code>*</code></td><td><code>any:*</code></td><td>Zero-trust catch-all blocking everything not explicitly allowed</td></tr>
          </tbody>
        </table>
      </div>
      <div class="docs-callout tip">
        <strong>Default Policy (Zero-Trust):</strong> Use the <strong>Default policy</strong> dropdown on the Active rules card to choose <strong>Allow unmatched</strong> (open mesh by default) or <strong>Deny unmatched (Zero-Trust)</strong> so only explicitly allowed flows pass—no catch-all rule required.
      </div>
    `,
  },
  {
    id: "sso-apps",
    anchor: "sso-apps",
    category: "access-control",
    title: "SSO Apps (OIDC & Device Gate)",
    summary: "Standard OpenID Connect 1.0 login (ES256, PKCE S256) with live Wirebeam device & tag enforcement—zero DNS changes required.",
    keywords: "sso apps oidc oauth openid device gate vpn-only full sso es256 pkce s256 jwks attest 41823 safari preferred_username username invite tags exempt",
    cta: { label: "Open SSO Apps", tab: "apps" },
    render: () => `
      <p class="muted">Turn Wirebeam into a standard <strong>OpenID Connect 1.0</strong> provider in <strong>Dashboard → SSO Apps</strong>. Require a live, approved Wirebeam device (and optional tags) before any web app grants access. Included on <strong>Hosted Relay Pro ($20/mo)</strong> and <strong>Hosted Fleet Ops ($99/mo)</strong> — unlimited users.</p>
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Device Gate vs. Full SSO</strong>
          <p class="muted"><strong>Device Gate (VPN-only, default):</strong> Your app keeps its own login; Wirebeam enforces live VPN + device tags (<code>wb_device_gate: true</code>). <strong>Full SSO:</strong> Wirebeam authenticates the user (email OTP or <code>@username</code> invite) and attests their device.</p>
        </div>
        <div class="docs-kv">
          <strong>Policies &amp; Exemptions</strong>
          <p class="muted">Require <code>any</code> or <code>all</code> specified device tags (selected with the unified <strong>Tag Picker</strong>), enforce <code>require_online</code>, exempt specific emails or <code>@usernames</code>, and choose whether network admins require a connected device. Rotate client secrets anytime.</p>
        </div>
        <div class="docs-kv">
          <strong>Endpoints &amp; Signing</strong>
          <p class="muted"><code>/.well-known/openid-configuration</code>, <code>/.well-known/jwks.json</code>, <code>/oauth/authorize</code>, <code>/oauth/token</code>, <code>/oauth/userinfo</code>, <code>/oauth/introspect</code>, <code>/oauth/revoke</code>. Signed with <code>ES256</code>, PKCE <code>S256</code>, scopes <code>openid email profile offline_access</code>.</p>
        </div>
        <div class="docs-kv">
          <strong>Local Device Attestation</strong>
          <p class="muted"><code>wirebeam-daemon</code> keeps its loopback-only attest listener (<code>127.0.0.1:41823</code>, <code>WIREBEAM_ATTEST_ADDR</code>) alive even when VPN is off so browsers render a branded <strong>VPN Required</strong> page with <strong>Try Again</strong> / <strong>Back to Login</strong> actions. Includes Safari auto-redirect fallback and server-side offline auto-poll.</p>
        </div>
      </div>
      <p class="caption">Claims include <code>sub</code>, <code>email</code>, <code>email_verified</code>, <code>preferred_username</code>, <code>name</code>, <code>wb_node_id</code>, <code>wb_device_name</code>, <code>wb_tags</code>, <code>wb_device_required</code>, and <code>wb_device_gate</code>.</p>
    `,
  },
  {
    id: "setup-keys",
    anchor: "setup-keys",
    category: "access-control",
    title: "Setup Keys (Headless & CI)",
    summary: "Onboard servers, Docker containers, Proxmox LXCs, and CI runners in one command from the full-width Setup Keys panel with expiry, max-use limits, and revocation.",
    keywords: "setup key auth key wb_join_ ephemeral pre-approved ci headless tags server docker expiry revoke single use",
    cta: { label: "Create Setup Key", tab: "keys" },
    render: () => `
      <p class="muted">Setup Keys embed your control-plane URL, network ID, and secret auth token into a single portable <code>wb_join_...</code> token. The raw key is shown <strong>only once</strong> at creation time.</p>
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Expiry, Max Uses &amp; Revocation</strong>
          <p class="muted">Choose an expiration window (<strong>24h</strong>, <strong>7d</strong>, <strong>30d</strong>, <strong>90d</strong>, or <strong>Never</strong>), cap enrollments (<strong>Unlimited</strong>, <strong>Single-use</strong>, <strong>5</strong>, or <strong>10 uses</strong>), and click <strong>Revoke</strong> anytime to invalidate unused keys without disconnecting existing devices.</p>
        </div>
        <div class="docs-kv">
          <strong>Ephemeral (Remove when offline)</strong>
          <p class="muted">Ideal for short-lived GitHub Actions runners, ephemeral preview containers, or autoscaling workers. Devices joined with an ephemeral key are automatically cleaned up when they disconnect.</p>
        </div>
        <div class="docs-kv">
          <strong>Pre-approved &amp; Tag Inheritance</strong>
          <p class="muted">Pre-approved keys skip manual review in <strong>Devices</strong>. Attach tags with the unified <strong>Tag Picker</strong> (e.g. <code>server</code>, <code>staging</code>) so Access Rules, SSO Apps, and Wirebeam AI policies apply from packet #1.</p>
        </div>
        <div class="docs-kv">
          <strong>One-Line Install + Join</strong>
          ${codeBlock("curl -fsSL https://wirebeam.io/install.sh | sh -s -- <wb_join_...>")}
        </div>
      </div>
    `,
  },
  {
    id: "mesh-ai",
    anchor: "mesh-ai",
    category: "ai",
    title: "Wirebeam AI",
    summary: "Zero-key, OpenAI-compatible AI at http://ai.<network>.wirebeam.io/v1—private via BeamDNS (never public DNS), 65 models across 16 providers, device-authenticated, tag-budgeted with per-model RPM limits, and pay-per-use.",
    keywords: "wirebeam ai mesh ai binding openai anthropic claude gpt gemini grok workers ai deepseek kimi llama deepgram whisper embeddings stt chat completions wallet credits tag policy rpm workload fallback",
    cta: { label: "Open Wirebeam AI", tab: "ai" },
    render: () => `
      <p class="muted">Opt-in and <strong>off by default</strong> (located in the <strong>Networking &amp; AI</strong> section of the sidebar). When enabled, approved devices resolve <code>ai.&lt;network&gt;.wirebeam.io</code> locally via BeamDNS to <code>wirebeam-daemon</code>'s local-only HTTP proxy (never public DNS). Apps call standard OpenAI endpoints with zero API keys on disk—the daemon strips caller auth headers and attaches the device JWT automatically.</p>
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Hosted Relay Pro ($20/mo) &amp; Fleet Ops ($99/mo)</strong>
          <p class="muted"><strong>Wirebeam Credits:</strong> 0% token markup (exact Cloudflare rates) + transparent <strong>5%</strong> checkout processing fee (<code>+$10</code>, <code>+$25</code>, <code>+$100</code>), hard-stopped at <code>$0.00</code>. <strong>Your Cloudflare (BYOC):</strong> Configure once in <strong>Settings → Cloudflare Account</strong> (shared with Custom Tunnel Domains; no Gateway ID required) for <strong>$0 Wirebeam AI fees</strong>.</p>
        </div>
        <div class="docs-kv">
          <strong>Wirebeam Cloud Pro &amp; Fleet Ops</strong>
          <p class="muted">Available on <strong>Hosted Relay Pro ($20/mo)</strong> and <strong>Hosted Fleet Ops ($99/mo)</strong>, including Tag AI Policies, per-model RPM limits, prepaid credits, and BYO Cloudflare.</p>
        </div>
      </div>
      <h4>Drop-In OpenAI SDK &amp; CLI</h4>
      ${codeBlock(`import OpenAI from "openai";\nconst ai = new OpenAI({\n  baseURL: "http://ai.acme.wirebeam.io/v1",\n  apiKey: "wirebeam", // ignored; device identity authenticates\n});\nconst resp = await ai.chat.completions.create({\n  model: "wb/fast",\n  messages: [{ role: "user", content: "Hello from the mesh!" }],\n});\n\n# Check status on any device:\nwirebeam ai status`)}
      <h4>Endpoints &amp; Full Model Catalog</h4>
      <p class="caption">Supports <code>GET /v1/models</code>, <code>POST /v1/chat/completions</code> (SSE streaming, tools, <code>reasoning_effort</code>), <code>POST /v1/embeddings</code>, and <code>POST /v1/audio/transcriptions</code> (up to 25 MB). Includes both proprietary <strong>Frontier Partner Models</strong> (via Cloudflare AI Gateway Unified Billing) and <strong>Cloudflare Workers AI Edge Models</strong> (<code>@cf/...</code>).</p>
      <h4>Frontier Partner Models (Cloudflare AI Gateway Unified Billing)</h4>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Model ID</th><th>Provider</th><th>Kind</th><th>Aliases</th><th>Pricing</th></tr></thead>
          <tbody>
            <tr><td><code>anthropic/claude-opus-5-6</code></td><td>Anthropic</td><td>Chat</td><td><code>wb/claude-opus</code></td><td>$4.00 in / $20.00 out per 1M</td></tr>
            <tr><td><code>anthropic/claude-sonnet-5-6</code></td><td>Anthropic</td><td>Chat</td><td><code>wb/claude</code></td><td>$2.00 in / $10.00 out per 1M</td></tr>
            <tr><td><code>anthropic/claude-haiku-5-5</code></td><td>Anthropic</td><td>Chat</td><td><code>wb/claude-fast</code></td><td>$0.10 in / $0.50 out per 1M</td></tr>
            <tr><td><code>anthropic/claude-opus-4-6</code></td><td>Anthropic</td><td>Chat</td><td>—</td><td>$5.00 in / $25.00 out per 1M</td></tr>
            <tr><td><code>anthropic/claude-sonnet-4-6</code></td><td>Anthropic</td><td>Chat</td><td>—</td><td>$3.00 in / $15.00 out per 1M</td></tr>
            <tr><td><code>anthropic/claude-haiku-4-5</code></td><td>Anthropic</td><td>Chat</td><td>—</td><td>$1.00 in / $5.00 out per 1M</td></tr>
            <tr><td><code>openai/gpt-6.3-astra</code></td><td>OpenAI</td><td>Chat</td><td>—</td><td>$8.00 in / $40.00 out per 1M</td></tr>
            <tr><td><code>openai/gpt-6.2-sol</code></td><td>OpenAI</td><td>Chat</td><td><code>wb/gpt</code></td><td>$2.00 in / $10.00 out per 1M</td></tr>
            <tr><td><code>openai/gpt-6-luna</code></td><td>OpenAI</td><td>Chat</td><td><code>wb/gpt-fast</code></td><td>$0.10 in / $0.50 out per 1M</td></tr>
            <tr><td><code>openai/gpt-5.4</code></td><td>OpenAI</td><td>Chat</td><td>—</td><td>$2.50 in / $15.00 out per 1M</td></tr>
            <tr><td><code>openai/gpt-5.2</code></td><td>OpenAI</td><td>Chat</td><td>—</td><td>$1.75 in / $14.00 out per 1M</td></tr>
            <tr><td><code>openai/gpt-4o</code></td><td>OpenAI</td><td>Chat</td><td>—</td><td>$2.50 in / $10.00 out per 1M</td></tr>
            <tr><td><code>openai/text-embedding-3-small</code></td><td>OpenAI</td><td>Embeddings</td><td>—</td><td>$0.02 in per 1M</td></tr>
            <tr><td><code>openai/text-embedding-3-large</code></td><td>OpenAI</td><td>Embeddings</td><td>—</td><td>$0.13 in per 1M</td></tr>
            <tr><td><code>google-ai-studio/gemini-3.1-pro</code></td><td>Google</td><td>Chat</td><td><code>wb/gemini</code></td><td>$2.00 in / $12.00 out per 1M</td></tr>
            <tr><td><code>google-ai-studio/gemini-3.8-flash</code></td><td>Google</td><td>Chat</td><td><code>wb/gemini-fast</code></td><td>$0.75 in / $3.75 out per 1M</td></tr>
            <tr><td><code>google-ai-studio/gemini-2.5-pro</code></td><td>Google</td><td>Chat</td><td>—</td><td>$1.25 in / $10.00 out per 1M</td></tr>
            <tr><td><code>google-ai-studio/gemini-2.5-flash</code></td><td>Google</td><td>Chat</td><td>—</td><td>$0.30 in / $2.50 out per 1M</td></tr>
            <tr><td><code>google-ai-studio/gemini-2.5-flash-lite</code></td><td>Google</td><td>Chat</td><td>—</td><td>$0.10 in / $0.40 out per 1M</td></tr>
            <tr><td><code>xai/grok-4.7</code></td><td>xAI</td><td>Chat</td><td><code>wb/grok</code></td><td>$2.00 in / $6.00 out per 1M</td></tr>
            <tr><td><code>xai/grok-4.6</code></td><td>xAI</td><td>Chat</td><td>—</td><td>$2.00 in / $6.00 out per 1M</td></tr>
            <tr><td><code>xai/grok-4.20</code></td><td>xAI</td><td>Chat</td><td>—</td><td>$1.25 in / $2.50 out per 1M</td></tr>
          </tbody>
        </table>
      </div>
      <h4>Cloudflare Workers AI Edge Models (<code>@cf/...</code>)</h4>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Model ID</th><th>Kind</th><th>Aliases</th><th>Pricing</th></tr></thead>
          <tbody>
            <tr><td><code>@cf/openai/gpt-oss-120b</code></td><td>Chat</td><td><code>wb/reason</code>, <code>wb/extract</code></td><td>$0.35 in / $0.75 out per 1M</td></tr>
            <tr><td><code>@cf/openai/gpt-oss-20b</code></td><td>Chat</td><td><code>wb/fast-reason</code></td><td>$0.20 in / $0.35 out per 1M</td></tr>
            <tr><td><code>@cf/meta/llama-3.3-70b-instruct-fp8-fast</code></td><td>Chat</td><td><code>wb/chat</code></td><td>$0.30 in / $2.25 out per 1M</td></tr>
            <tr><td><code>@cf/meta/llama-4-scout-17b-16e-instruct</code></td><td>Chat</td><td><code>wb/scout</code></td><td>$0.27 in / $0.85 out per 1M</td></tr>
            <tr><td><code>@cf/meta/llama-3.1-8b-instruct-fast</code></td><td>Chat</td><td><code>wb/fast</code></td><td>$0.05 in / $0.40 out per 1M</td></tr>
            <tr><td><code>@cf/zai-org/glm-5.3</code></td><td>Chat</td><td>—</td><td>$0.45 in / $1.50 out per 1M</td></tr>
            <tr><td><code>@cf/zai-org/glm-5.3-flash</code></td><td>Chat</td><td>—</td><td>$0.15 in / $0.60 out per 1M</td></tr>
            <tr><td><code>@cf/zai-org/glm-5.2</code></td><td>Chat</td><td>—</td><td>$0.40 in / $1.20 out per 1M</td></tr>
            <tr><td><code>@cf/zai-org/glm-4.7-flash</code></td><td>Chat</td><td>—</td><td>$0.10 in / $0.40 out per 1M</td></tr>
            <tr><td><code>@cf/deepseek-ai/deepseek-v4-pro-0813</code></td><td>Chat</td><td><code>wb/deepseek</code></td><td>$0.50 in / $1.50 out per 1M</td></tr>
            <tr><td><code>@cf/deepseek-ai/deepseek-v4-flash-0731</code></td><td>Chat</td><td>—</td><td>$0.15 in / $0.50 out per 1M</td></tr>
            <tr><td><code>@cf/deepseek-ai/deepseek-r1-distill-qwen-32b</code></td><td>Chat</td><td>—</td><td>$0.50 in / $4.88 out per 1M</td></tr>
            <tr><td><code>@cf/moonshotai/kimi-k2.7-code</code></td><td>Chat</td><td><code>wb/code</code></td><td>$0.45 in / $1.80 out per 1M</td></tr>
            <tr><td><code>@cf/moonshotai/kimi-k2.6</code></td><td>Chat</td><td>—</td><td>$0.40 in / $1.60 out per 1M</td></tr>
            <tr><td><code>@cf/moonshotai/kimi-k2.5</code></td><td>Chat</td><td>—</td><td>$0.35 in / $1.40 out per 1M</td></tr>
            <tr><td><code>@cf/qwen/qwen3.8-27b</code></td><td>Chat</td><td>—</td><td>$0.25 in / $0.90 out per 1M</td></tr>
            <tr><td><code>@cf/qwen/qwen3-30b-a3b-fp8</code></td><td>Chat</td><td>—</td><td>$0.05 in / $0.34 out per 1M</td></tr>
            <tr><td><code>@cf/qwen/qwen2.5-coder-32b-instruct</code></td><td>Chat</td><td>—</td><td>$0.66 in / $1.00 out per 1M</td></tr>
            <tr><td><code>@cf/qwen/qwq-32b</code></td><td>Chat</td><td>—</td><td>$0.66 in / $1.00 out per 1M</td></tr>
            <tr><td><code>@cf/google/gemma-4-26b-a4b-it</code></td><td>Chat</td><td>—</td><td>$0.20 in / $0.70 out per 1M</td></tr>
            <tr><td><code>@cf/google/gemma-3-12b-it</code></td><td>Chat</td><td>—</td><td>$0.35 in / $0.56 out per 1M</td></tr>
            <tr><td><code>@cf/nvidia/nemotron-3-120b-a12b</code></td><td>Chat</td><td>—</td><td>$0.35 in / $1.00 out per 1M</td></tr>
            <tr><td><code>@cf/mistralai/mistral-small-3.1-24b-instruct</code></td><td>Chat</td><td>—</td><td>$0.35 in / $0.56 out per 1M</td></tr>
            <tr><td><code>@cf/meta/llama-3.2-11b-vision-instruct</code></td><td>Chat</td><td>—</td><td>$0.05 in / $0.68 out per 1M</td></tr>
            <tr><td><code>@cf/meta/llama-3.1-8b-instruct-fp8</code></td><td>Chat</td><td>—</td><td>$0.15 in / $0.29 out per 1M</td></tr>
            <tr><td><code>@cf/meta/llama-3.2-3b-instruct</code></td><td>Chat</td><td>—</td><td>$0.05 in / $0.34 out per 1M</td></tr>
            <tr><td><code>@cf/meta/llama-3.2-1b-instruct</code></td><td>Chat</td><td>—</td><td>$0.03 in / $0.20 out per 1M</td></tr>
            <tr><td><code>@cf/meta/llama-guard-3-8b</code></td><td>Chat</td><td>—</td><td>$0.48 in / $0.03 out per 1M</td></tr>
            <tr><td><code>@cf/ibm-granite/granite-4.0-h-micro</code></td><td>Chat</td><td>—</td><td>$0.02 in / $0.11 out per 1M</td></tr>
            <tr><td><code>@cf/aisingapore/gemma-sea-lion-v4-27b-it</code></td><td>Chat</td><td>—</td><td>$0.35 in / $0.56 out per 1M</td></tr>
            <tr><td><code>@cf/baai/bge-base-en-v1.5</code></td><td>Embeddings</td><td><code>wb/embed</code></td><td>$0.07 in per 1M</td></tr>
            <tr><td><code>@cf/baai/bge-large-en-v1.5</code></td><td>Embeddings</td><td>—</td><td>$0.20 in per 1M</td></tr>
            <tr><td><code>@cf/baai/bge-small-en-v1.5</code></td><td>Embeddings</td><td>—</td><td>$0.02 in per 1M</td></tr>
            <tr><td><code>@cf/baai/bge-m3</code></td><td>Embeddings</td><td>—</td><td>$0.012 in per 1M</td></tr>
            <tr><td><code>@cf/qwen/qwen3-embedding-0.6b</code></td><td>Embeddings</td><td>—</td><td>$0.02 in per 1M</td></tr>
            <tr><td><code>@cf/google/embeddinggemma-300m</code></td><td>Embeddings</td><td>—</td><td>$0.02 in per 1M</td></tr>
            <tr><td><code>@cf/pfnet/plamo-embedding-1b</code></td><td>Embeddings</td><td>—</td><td>$0.03 in per 1M</td></tr>
            <tr><td><code>@cf/deepgram/nova-3</code></td><td>Audio STT</td><td><code>wb/stt</code></td><td>$0.006 / min</td></tr>
            <tr><td><code>@cf/deepgram/flux</code></td><td>Audio STT</td><td>—</td><td>$0.007 / min</td></tr>
            <tr><td><code>@cf/openai/whisper-large-v3-turbo</code></td><td>Audio STT</td><td>—</td><td>$0.005 / min</td></tr>
            <tr><td><code>@cf/openai/whisper</code></td><td>Audio STT</td><td>—</td><td>$0.0045 / min</td></tr>
            <tr><td><code>@cf/openai/whisper-tiny-en</code></td><td>Audio STT</td><td>—</td><td>$0.002 / min</td></tr>
            <tr><td><code>@cf/nvidia/nemotron-speech-streaming-en-0.6b</code></td><td>Audio STT</td><td>—</td><td>$0.004 / min</td></tr>
          </tbody>
        </table>
      </div>
      <h4>Tag AI Policies, Filters &amp; Per-Model RPM Limits</h4>
      <p class="muted">Default-deny: configure <strong>Target Tag</strong> (<code>*</code>, existing, or new), assign devices in bulk with the <strong>Bulk Device Tagging</strong> picker, filter the catalog by source (<strong>Frontier</strong> / <strong>Workers AI</strong>), kind, provider, or search query, and set per-device daily/monthly USD caps (UTC). Rate limits are tracked per <code>(device, model, minute)</code>: set a tag-level <strong>Default RPM</strong> and optionally tighten or loosen individual models with <strong>Per-model RPM overrides</strong> (<code>model_rpm_limits</code>). Optional request headers: <code>X-Wirebeam-Workload</code> (usage attribution) and <code>X-Wirebeam-Fallback-Model</code> (automatic retry on capacity 429s). Response headers: <code>X-Wirebeam-Model</code> and <code>X-Wirebeam-Cost-Microcents</code>.</p>
      <div class="docs-callout note">
        <strong>Privacy boundary:</strong> Only loopback or the host's own mesh IP can reach the local proxy (<code>WIREBEAM_AI_ADDR</code>, default <code>&lt;self_ip&gt;:80</code>). Prompts explicitly sent to <code>http://ai.&lt;network&gt;.wirebeam.io/v1</code> are processed by Cloudflare Workers AI and Cloudflare AI Gateway—separate from zero-knowledge P2P WireGuard traffic.
      </div>
    `,
  },
  {
    id: "teams-networks",
    anchor: "teams-networks",
    category: "operations",
    title: "Team, Roles & Multi-Network Isolation",
    summary: "Invite unlimited teammates (email or @username invites), manage roles, and isolate environments across networks.",
    keywords: "team members invite username preferred_username owner admin member remove network isolation multi-network",
    cta: { label: "Open Team", tab: "team" },
    render: () => `
      <p class="muted">Wirebeam includes <strong>unlimited users and unlimited devices</strong> on every plan—Self-Hosted, Hosted Free, and Hosted Relay Pro. Invite teammates by email or create <strong>username-only invites</strong> (<code>@username</code>, nullable email)—exposed as OIDC <code>preferred_username</code> and supported in SSO App exemption lists.</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Role</th><th>Devices &amp; Rules</th><th>Invites &amp; Members</th><th>Billing &amp; Ownership</th></tr></thead>
          <tbody>
            <tr><td><strong>Owner</strong></td><td>Full access</td><td>Invite / remove admins &amp; members</td><td>Full control</td></tr>
            <tr><td><strong>Admin</strong></td><td>Approve, rename, remove devices; manage rules, DNS &amp; keys</td><td>Invite / remove members</td><td>Network-level only</td></tr>
            <tr><td><strong>Member</strong></td><td>Connect own devices &amp; view network peers</td><td>No</td><td>No</td></tr>
          </tbody>
        </table>
      </div>
      <div class="docs-callout tip">
        <strong>Simultaneous Multi-Network Connections:</strong> One device can stay connected to multiple networks at the same time (for example, <code>homelab</code> and <code>prod</code>). Use <code>wirebeam networks</code> to list enrolled and available networks, <code>wirebeam connect &lt;network&gt;</code> to add a live connection (auto-enrolling if needed), and <code>wirebeam disconnect &lt;network&gt;</code> to drop one without disconnecting the others.
      </div>
      <div class="docs-callout warn">
        <strong>Instant revocation:</strong> Removing a member from the <strong>Team</strong> tab immediately disconnects all of their devices in that network. To separate production from homelab or personal devices, click <strong>+</strong> on the <strong>Network</strong> switcher in the sidebar—each network has its own isolated Durable Object, peer map, BeamDNS suffix, and Access Ruleset.
      </div>
    `,
  },
  {
    id: "settings-alerts",
    anchor: "settings-alerts",
    category: "operations",
    title: "Settings, Cloudflare Integration & Alerts",
    summary: "Three Settings sub-tabs: Cloudflare Account (BYOC AI & custom tunnel domains), Alerts & Notifications (email + Slack/Discord/JSON webhooks), and Display & Timezone.",
    keywords: "settings cloudflare account byoc alerts notifications email slack discord webhook ssrf dns drift timezone utc display",
    cta: { label: "Open Settings", tab: "settings" },
    render: () => `
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Cloudflare Account</strong>
          <p class="muted">Connect one Cloudflare account per network (Account ID + scoped API Token encrypted at rest with AES-256-GCM + AAD via <code>BYOC_ENCRYPTION_KEY</code>, optional AI Gateway ID). Powers both zero-fee <strong>Wirebeam AI</strong> and 1-click <strong>Custom Tunnel Domains</strong> (<code>Zone:Read</code> &amp; <code>DNS:Edit</code>). Requires Pro on Wirebeam Cloud.</p>
        </div>
        <div class="docs-kv">
          <strong>Alerts &amp; Notifications</strong>
          <p class="muted">Send free email alerts (Cloudflare Email Sending) or HTTPS <strong>Slack</strong>, <strong>Discord</strong>, or <strong>Generic JSON</strong> webhooks (with strict private-IPv4 SSRF blocking). Trigger events: <code>device.pending</code>, <code>device.registered</code>, <code>member.joined</code>, <code>key.created</code>, <code>tunnel.created</code>, <code>tunnel.public_enabled</code>, and <code>tunnel.dns_drift</code>. Use <strong>Send Test Alert</strong> to verify.</p>
        </div>
        <div class="docs-kv">
          <strong>Display &amp; Timezone</strong>
          <p class="muted">All timestamps are stored in <strong>UTC</strong> for auditing and billing. Select your IANA timezone to render dashboard events and expiry dates in local time.</p>
        </div>
      </div>
    `,
  },
  {
    id: "fleet",
    anchor: "fleet",
    category: "operations",
    title: "Wirebeam Fleet Ops ($99/mo) & Enterprise",
    summary: "Self-serve flat-rate Fleet Ops management: everything in Pro plus 500 GB/mo relay, Quarantine Mode, Auto-Hygiene, IPAM, 8-target Deploy Snippets, IaC/GitOps, Scoped API Tokens, Signed Webhooks & Org OIDC SSO.",
    keywords: "fleet fleet ops enterprise 99 500gb quarantine hygiene stale prune ipam pools reservations csv preprovision ansible terraform gitops api tokens webhooks hmac pill selectors beamdns billing org sso entra okta google workspace scim saml siem",
    cta: { label: "Open Fleet Ops", tab: "fleet" },
    render: () => `
      <p class="muted"><strong>Wirebeam Fleet Ops ($99/mo flat)</strong> includes <strong>everything in Hosted Relay Pro</strong> (Wirebeam AI, SSO Apps / Device Gate, Custom Tunnel Domains, BYO Cloudflare, and Pro Reports &amp; Audit Logs), keeps unlimited users, unlimited devices, and zero per-seat tax, and adds B2B fleet automation plus <strong>500 GB/mo</strong> fallback TURN relay allowance (5× Pro, no overages). Basic multi-select bulk actions (approve, revoke, tag via Tag Picker, extend/disable expiry, delete) and CSV/JSON/SSH Config exports are included <strong>free for everyone</strong> in MIT Core.</p>
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Quarantine &amp; Auto-Hygiene</strong>
          <p class="muted">Isolate compromised devices to <code>quarantine_admin_tag</code> peers only (selected with the unified <strong>Tag Picker</strong>; disables Wirebeam AI &amp; egress routes). Configure <code>stale_prune_days</code>, <code>ephemeral_prune_minutes</code>, and <code>min_client_version</code> fleet policy.</p>
        </div>
        <div class="docs-kv">
          <strong>IPAM &amp; Enrollment Profiles</strong>
          <p class="muted">Create subnet IP pools with auto-populated defaults, static IP reservations, clickable BeamDNS links, and bulk CSV pre-provisioning (<code>hostname,tags,ipv4,owner_email</code>). Auth-key enrollment profiles include collision policies (<code>suffix</code> / <code>replace</code> / <code>reject</code>) and 8-target deploy snippets (<code>shell</code>, <code>cloud_init</code>, <code>docker</code>, <code>k8s</code>, <code>ansible</code>, <code>terraform</code>, <code>macos_mdm</code>, <code>windows_mdm</code>).</p>
        </div>
        <div class="docs-kv">
          <strong>API Tokens, Webhooks &amp; GitOps</strong>
          <p class="muted">Mint scoped <code>wb_api_...</code> tokens with scope pill selectors (<code>nodes:read</code>, <code>nodes:write</code>, <code>nodes:approve</code>, <code>rules:write</code>, <code>ipam:write</code>, <code>keys:write</code>, <code>config:read</code>, <code>config:write</code>), SSRF-guarded HMAC-SHA256 signed webhooks (<code>whsec_...</code>) with event pill selectors, Ansible/Terraform inventory exports, and JSON GitOps config export/import.</p>
        </div>
        <div class="docs-kv">
          <strong>Org-Enforced OIDC SSO &amp; Self-Serve Billing</strong>
          <p class="muted">Enforce Google Workspace, Microsoft Entra ID, Okta, or Custom OIDC logins with domain discovery (<code>/v1/auth/sso/discover</code>). Upgrade, switch tiers, or manage invoices anytime via self-serve Stripe checkout and portal controls in <strong>Billing</strong>.</p>
        </div>
      </div>
      <div class="docs-callout note">
        <strong>Enterprise (Custom):</strong> Planned roadmap includes SCIM 2.0 provisioning, SAML 2.0 workforce SSO, SIEM audit log streaming, dedicated single-tenant Cloudflare deployments, custom relay quotas (&gt;500 GB/mo), and uptime SLAs. Email <a href="mailto:enterprise@wirebeam.io" class="docs-link">enterprise@wirebeam.io</a>.
      </div>
    `,
  },
  {
    id: "reports-guide",
    anchor: "reports-guide",
    category: "operations",
    title: "Reports, Relay Meter & Wirebeam AI Analytics",
    summary: "Four report sub-tabs: Overview, Fleet, Activity & Audit, and Wirebeam AI—plus relay-only quota metering and CSV/JSON exports.",
    keywords: "reports meter analytics csv json export audit log pro free tx rx history chart wirebeam ai mesh ai tokens spend overview fleet activity",
    cta: { label: "Open Reports", tab: "reports" },
    render: () => `
      <p class="muted"><strong>Reports</strong> (the featured top button in the sidebar above <strong>Networking &amp; AI</strong>, paired with the compact live relay meter) is organized into four sub-tabs: <strong>Overview</strong> (monthly relay meter &amp; KPIs), <strong>Fleet</strong> (OS, NAT, client version, tags), <strong>Activity &amp; Audit</strong> (connection events &amp; admin audit log), and <strong>Wirebeam AI</strong> (spend, tokens, latency, top devices, by model, by tag &amp; 6-month trend).</p>
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Included on Free &amp; Self-Hosted</strong>
          <ul class="docs-list">
            <li>Monthly Relay Usage Meter (separate <code>relay_tx_bytes</code> / <code>relay_rx_bytes</code>, UTC reset &amp; credentials minted)</li>
            <li>Fleet Availability &amp; Direct P2P Readiness KPIs</li>
            <li>OS, NAT Type, Client Version, and Top Tag breakdowns</li>
            <li>Recent 25 connection, handshake, and path events</li>
            <li>CSV &amp; JSON snapshot exports</li>
          </ul>
        </div>
        <div class="docs-kv">
          <strong>Unlocked on Hosted Relay Pro ($20/mo) &amp; Fleet Ops ($99/mo)</strong>
          <ul class="docs-list">
            <li>Top Relay Consumers by Device (TX / RX / % of quota)</li>
            <li>6-Month Relay Usage Trend Chart</li>
            <li><strong>Wirebeam AI</strong> sub-tab (monthly spend, requests, tokens, latency, breakdowns by device/model/tag &amp; 6-month trend)</li>
            <li>Full Security &amp; Admin Audit Log (last 50 changes) &amp; full CSV/JSON export</li>
          </ul>
        </div>
      </div>
    `,
  },
  {
    id: "security-architecture",
    anchor: "security-architecture",
    category: "security",
    title: "Security Architecture & Trust Model",
    summary: "Local Curve25519 keys, strict cryptokey routing, stateful conntrack, default-deny ACLs, Ed25519 signed updates, and local-only Wirebeam AI proxy.",
    keywords: "security curve25519 wireguard boringtun zeroize ipc peer_cred fragment acl conntrack ed25519 upnp ssrf jwt refresh magic link otp wirebeam ai mesh ai threat model",
    render: () => `
      <div class="docs-kv-grid">
        <div class="docs-kv">
          <strong>Local-Only Private Keys &amp; JWT Refresh</strong>
          <p class="muted">Curve25519 keypairs are generated locally via <code>x25519-dalek</code> (<code>OsRng</code>), zeroized on drop, and saved with <code>0600</code> permissions inside <code>0700</code> directories. Device JWTs rotate cleanly via <code>/v1/networks/:id/devices/refresh</code> and respect 180-day node key expiry alarms.</p>
        </div>
        <div class="docs-kv">
          <strong>Cryptokey Routing, Conntrack &amp; Default-Deny</strong>
          <p class="muted">Every decrypted IPv4 packet is verified against the sender's assigned mesh IP (unless it's an approved exit node) and the local node's IP. Fragmented IPv4 packets are dropped before ACL evaluation. Supports network-wide <strong>Default-Deny</strong> policy and bidirectional stateful conntrack.</p>
        </div>
        <div class="docs-kv">
          <strong>Daemon IPC &amp; UPnP SSRF Guardrails</strong>
          <p class="muted">Unix sockets live at <code>/var/run/wirebeam/daemon.sock</code> with mandatory <code>peer_cred()</code> UID verification. Windows loopback TCP IPC requires <code>ipc.token</code>. UPnP control URLs are strictly validated to private LAN addresses to prevent SSRF.</p>
        </div>
        <div class="docs-kv">
          <strong>Ed25519 Signed Updates, OIDC, Tunnels &amp; Alerts</strong>
          <p class="muted">Release manifests pin Ed25519 signatures (<code>WIREBEAM_RELEASE_PUBKEY</code>) failing closed on mismatch. SSO Apps sign with <code>ES256</code>, enforce PKCE <code>S256</code>, and attest devices via loopback-only <code>127.0.0.1:41823</code>. HTTPS Tunnels restrict targets to loopback or mesh CIDR and strip <code>__Host-wb_tunnel</code> cookies. Alert webhooks block private/loopback/link-local IPv4s, and BYOC tokens are encrypted with AES-256-GCM + AAD (<code>BYOC_ENCRYPTION_KEY</code>).</p>
        </div>
      </div>
      <p class="caption" style="margin:0;">Read the full public security overview at <a href="/security" class="docs-link">/security</a>.</p>
    `,
  },
  {
    id: "self-host",
    anchor: "self-host",
    category: "self-hosting",
    title: "1-Click Self-Host on Cloudflare (MIT)",
    summary: "Deploy the unlimited MIT control plane to your own Cloudflare account with zero VPS servers or Kubernetes.",
    keywords: "self-host selfhost cloudflare workers d1 r2 durable object wrangler jwt_secret turn_key_id turn_api_token mit open source migrate",
    render: () => `
      <p class="muted">Run the streamlined homelab control plane (<code>WIREBEAM_EDITION=selfhosted</code>) on your own Cloudflare account with unlimited devices and users—free forever under MIT.</p>
      <h4>Option A: 1-Command Automated Deploy (Recommended)</h4>
      ${codeBlock(`git clone https://github.com/workrr-ai/wirebeam.git\ncd wirebeam\n./scripts/self-host.sh`)}
      <p class="caption">Creates (or reuses) your D1 database and R2 bucket, writes <code>control-plane/.wrangler.selfhost.local.jsonc</code>, applies migrations, generates a random <code>JWT_SECRET</code>, and deploys the Worker.</p>

      <h4>Option B: AI Agent Setup (Claude Code / Codex / Antigravity)</h4>
      ${codeBlock(`cp .env.selfhost.example .env.selfhost\n# Edit optional custom domain / tunnel / TURN values, then prompt your agent:\n# "Read docs/AGENT-SELF-HOST.md and deploy Wirebeam to my Cloudflare account using .env.selfhost."`)}
      <p class="caption"><code>.env.selfhost</code> is gitignored. <code>docs/AGENT-SELF-HOST.md</code> guides Claude Code, Codex, or Antigravity to provision D1 &amp; R2, render <code>control-plane/.wrangler.selfhost.local.jsonc</code>, apply migrations, generate <code>JWT_SECRET</code>, configure optional custom domains/tunnels/TURN, and verify <code>/health</code>.</p>

      <h4>Option C: Manual Step-by-Step Deploy</h4>
      ${codeBlock(`cd control-plane && npm ci\nnpx wrangler login\nnpx wrangler d1 create wirebeam\n# Put the returned database_id into control-plane/wrangler.selfhost.jsonc\nnpx wrangler r2 bucket create wirebeam-releases\nnpx wrangler d1 migrations apply wirebeam --remote -c wrangler.selfhost.jsonc\nopenssl rand -hex 32 | npx wrangler secret put JWT_SECRET -c wrangler.selfhost.jsonc\nnpx wrangler deploy -c wrangler.selfhost.jsonc`)}

      <h4>Connect Clients, Optional TURN Relay &amp; HTTPS Tunnels</h4>
      ${codeBlock(`# Point CLI to your self-hosted Worker URL\nwirebeam up --control-plane https://wirebeam-selfhost.<your-subdomain>.workers.dev\n\n# Optional: enable Cloudflare Realtime TURN relay fallback\nnpx wrangler secret put TURN_KEY_ID -c .wrangler.selfhost.local.jsonc\nnpx wrangler secret put TURN_API_TOKEN -c .wrangler.selfhost.local.jsonc`)}
      <p class="muted"><strong>Included in MIT Self-Hosted Core:</strong> Unlimited users and devices, P2P WireGuard, BeamDNS, visual ACLs &amp; Default-Deny, Static Egress &amp; scoped CIDR routes, Teams &amp; Setup Keys, Alert Webhooks, optional Cloudflare TURN relay, and <strong>HTTPS Edge Tunnels</strong> (set <code>"TUNNEL_BASE_DOMAINS": "tunnels.example.com"</code> and add a wildcard route <code>*.tunnels.example.com/*</code>). <strong>Wirebeam Cloud Pro &amp; Fleet Ops</strong> add App Gate &amp; OIDC SSO, Wirebeam AI, Custom Tunnel Domains, BYO Cloudflare (BYOC), Pro Reports &amp; Audit Logs, and (on Fleet Ops) Quarantine, Auto-Hygiene, IPAM, IaC/GitOps, Scoped API Tokens, Signed Webhooks, and Org-Enforced OIDC SSO. Forks can also pin their own Ed25519 signing key via <code>RELEASE_SIGNING_KEY</code> and <code>WIREBEAM_RELEASE_PUBKEY</code>—see <code>docs/SELF-HOSTING.md</code>.</p>
      <div class="docs-callout tip">
        <strong>Custom Domain:</strong> Add <code>"routes": [{ "pattern": "vpn.example.com", "custom_domain": true }]</code> and update <code>DNS_ROOT_DOMAIN</code> under <code>"vars"</code> in your Wrangler config, then redeploy.
      </div>
      <div class="docs-callout">
        <strong>Coming Soon — Migrate to Self-Hosted:</strong> Guided migration from any Hosted Wirebeam tier (Free, Pro, Fleet, or Enterprise) to a self-hosted control plane is on the roadmap (pending end-to-end testing against a Linux deployment).
      </div>
    `,
  },
  {
    id: "troubleshooting",
    anchor: "troubleshooting",
    category: "troubleshooting",
    title: "Troubleshooting Checklist",
    summary: "Fast fixes for pending devices, offline daemons, blocked ports, high relay usage, Wirebeam AI, Static Egress, BeamDNS, and expired keys.",
    keywords: "troubleshoot fix broken pending offline blocked port acl relay symmetric dns beamdns expired key wirebeam ai mesh ai 402 403 static egress exit.sh ip_forward support",
    cta: { label: "Open Reports", tab: "reports" },
    render: ({ dnsSuffix }) => `
      <div class="table-wrap">
        <table>
          <thead><tr><th>Symptom</th><th>Likely Cause</th><th>Fix</th></tr></thead>
          <tbody>
            <tr><td>Device stuck on <strong>Pending</strong></td><td>Joined interactively or with a non-pre-approved Setup Key</td><td>Open <strong>Devices</strong> and click <strong>Approve</strong> next to the device.</td></tr>
            <tr><td>Device shows <strong>Offline</strong></td><td>Daemon stopped, container missing <code>/dev/net/tun</code>, or machine asleep</td><td>Check <code>launchctl</code> (macOS), <code>systemctl status wirebeam-daemon</code> (Linux), or <code>Get-ScheduledTask WirebeamDaemon</code> (Windows). Run <code>wirebeam up</code>.</td></tr>
            <tr><td>Ping works or times out on a specific port</td><td>Access Rule / Default-Deny blocking traffic or local OS firewall</td><td>Run <code>wirebeam rules</code> to inspect active rules and check <strong>Default policy</strong>. Verify tags, priority (lowest wins), and UFW/Windows Firewall.</td></tr>
            <tr><td>Wirebeam AI returns <code>402</code> or <code>403</code></td><td>Empty prepaid wallet (<code>402</code>), or missing/disallowed Tag AI Policy (<code>403</code>)</td><td>Run <code>wirebeam ai status</code>. Top up credits in <strong>Wirebeam AI → AI Billing Mode → Wirebeam Credits</strong> or add a matching <strong>Tag AI Policy</strong> permitting the device's tag and model.</td></tr>
            <tr><td>OIDC / Device Gate shows <strong>VPN Required</strong></td><td>Wirebeam VPN is disconnected or browser blocked <code>localhost</code> fetch</td><td>Connect Wirebeam and click <strong>Try Again</strong>. The local attest listener (<code>127.0.0.1:41823</code>) stays active when VPN is off; Safari automatically falls back to top-level redirect.</td></tr>
            <tr><td>HTTPS Tunnel shows <strong>DNS drift</strong></td><td>Custom domain DNS record was changed or removed in Cloudflare</td><td>Open <strong>Tunnels</strong> and click <strong>Repair DNS</strong> to restore the record automatically (requires <code>Zone:Read</code> &amp; <code>DNS:Edit</code> in <strong>Settings → Cloudflare Account</strong>).</td></tr>
            <tr><td>HTTPS Tunnel returns <code>401</code>, <code>413</code>, or <code>502</code></td><td>Private tunnel sign-in required (<code>401</code>), body &gt; 10 MiB (<code>413</code>), or device/target unreachable (<code>502</code>)</td><td>Sign in as a network member (or switch access mode to <code>public</code>). Ensure the host device is online and target is loopback (<code>127.0.0.1</code> / <code>localhost</code>) or inside the mesh <code>/16</code> CIDR.</td></tr>
            <tr><td>Static Egress node isn't forwarding traffic</td><td><code>net.ipv4.ip_forward</code> disabled or <code>iptables</code> missing</td><td>Deploy via <code>curl -fsSL https://wirebeam.io/exit.sh | sudo sh -s -- &lt;wb_join_...&gt;</code> which persists <code>ip_forward=1</code> before starting the daemon. Verify with <code>sysctl net.ipv4.ip_forward</code>.</td></tr>
            <tr><td>High relay usage</td><td>One or both peers are behind Symmetric NAT / CGNAT</td><td>Open <strong>Reports → By NAT Type</strong> (and <strong>Top Relay Consumers</strong> on Pro). Enable port forwarding or IPv6 where possible to upgrade back to direct P2P.</td></tr>
            <tr><td>BeamDNS name won't resolve</td><td>BeamDNS disabled or hostname renamed</td><td>Confirm <strong>BeamDNS</strong> is enabled in the BeamDNS tab and test with <code>wirebeam ping &lt;name&gt;.${dnsSuffix}</code>. Re-run <code>wirebeam up</code> if stale.</td></tr>
            <tr><td><strong>Key expired</strong> badge</td><td>180-day WireGuard device key reached expiry</td><td>Open <strong>Devices</strong> and click <strong>Renew 180d</strong> (or <strong>Disable expiry</strong> for unattended servers).</td></tr>
          </tbody>
        </table>
      </div>
      <div class="docs-callout note">
        <strong>Still stuck?</strong> Click <strong>Ask Ava</strong> (in the console topbar, the in-app Help/Docs tab, and <a href="https://wirebeam.io/docs" class="docs-link">wirebeam.io/docs</a>) for instant setup &amp; troubleshooting help with direct handoff to Shawn. You can also check <strong>Reports</strong> for fleet NAT breakdowns, event history, and audit logs (on Pro &amp; Fleet Ops), or email <a href="mailto:support@wirebeam.io" class="docs-link">support@wirebeam.io</a>.
      </div>
    `,
  },
];

function codeBlock(code) {
  return `
    <div class="docs-code-wrap">
      <button type="button" class="docs-copy-btn" data-docs-copy="${esc(code)}">Copy</button>
      <pre class="code-box">${esc(code)}</pre>
    </div>
  `;
}

function buildSectionContext(network) {
  return {
    dnsSuffix: network?.dns_suffix || "homelab.wirebeam.io",
    networkName: network?.name || "your network",
  };
}

function getSectionSearchText(section, ctx) {
  const html = section.render(ctx);
  const plain = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
  return `${section.title} ${section.summary} ${section.keywords || ""} ${plain}`.toLowerCase();
}

export function renderDocsHub(container, options = {}) {
  if (!container) return;
  const {
    isInApp = false,
    network = null,
    onNavigateTab = null,
    onCopy = null,
  } = options;

  const ctx = buildSectionContext(network);
  const state = {
    query: container.dataset.docsQuery || "",
    category: container.dataset.docsCategory || "all",
  };

  container.innerHTML = `
    <div class="docs-hub">
      <div class="docs-toolbar">
        <div class="docs-search-row">
          <input id="docs-search" class="docs-search-input" type="search" placeholder="Search guides, CLI commands, flags, self-hosting, troubleshooting..." value="${esc(state.query)}" aria-label="Search documentation" />
          <span id="docs-match-count" class="caption docs-match-count"></span>
        </div>
        <div class="chip-row docs-chips" role="tablist" aria-label="Documentation categories">
          ${DOCS_CATEGORIES.map((c) => `<button type="button" class="chip ${c.id === state.category ? "active" : ""}" data-docs-cat="${esc(c.id)}">${esc(c.label)}</button>`).join("")}
        </div>
      </div>

      <div class="docs-layout">
        <aside class="docs-toc" aria-label="Documentation table of contents">
          <div class="docs-toc-head">On this page</div>
          <nav id="docs-toc-nav" class="docs-toc-nav">
            ${DOCS_SECTIONS.map((s) => `<button type="button" class="docs-toc-link" data-docs-jump="${esc(s.id)}">${esc(s.title)}</button>`).join("")}
          </nav>
        </aside>

        <div id="docs-content" class="docs-content">
          ${DOCS_SECTIONS.map((s) => {
            const ctaHtml = s.cta
              ? isInApp
                ? `<button type="button" class="btn sm" data-docs-tab="${esc(s.cta.tab)}">${esc(s.cta.label)} →</button>`
                : `<a class="btn sm" href="https://app.wirebeam.io/?view=${esc(s.cta.tab)}">${esc(s.cta.label)} →</a>`
              : "";
            const catLabel = DOCS_CATEGORIES.find((c) => c.id === s.category)?.label || s.category;
            return `
              <article id="${esc(s.anchor)}" data-doc-id="${esc(s.id)}" data-doc-cat="${esc(s.category)}" class="card docs-section">
                <header class="docs-section-head">
                  <div>
                    <div class="row gap wrap" style="margin-bottom:4px;">
                      <span class="eyebrow">${esc(catLabel)}</span>
                    </div>
                    <h3>${esc(s.title)}</h3>
                    <p class="card-desc">${esc(s.summary)}</p>
                  </div>
                  ${ctaHtml}
                </header>
                <div class="docs-section-body">
                  ${s.render(ctx)}
                </div>
              </article>
            `;
          }).join("")}
          <div id="docs-empty" class="card muted hidden" style="text-align:center;">
            No documentation sections match your search. Try clearing the filter.
          </div>
        </div>
      </div>
    </div>
  `;

  const searchIndex = new Map(
    DOCS_SECTIONS.map((s) => [s.id, getSectionSearchText(s, ctx)]),
  );

  function applyFilter() {
    const q = state.query.trim().toLowerCase();
    container.dataset.docsQuery = state.query;
    container.dataset.docsCategory = state.category;

    let visibleCount = 0;
    container.querySelectorAll(".docs-section").forEach((el) => {
      const id = el.dataset.docId;
      const cat = el.dataset.docCat;
      const matchesCat = state.category === "all" || cat === state.category;
      const matchesQuery = !q || (searchIndex.get(id) || "").includes(q);
      const show = matchesCat && matchesQuery;
      el.classList.toggle("hidden", !show);
      if (show) visibleCount += 1;

      const tocBtn = container.querySelector(`.docs-toc-link[data-docs-jump="${id}"]`);
      if (tocBtn) tocBtn.classList.toggle("hidden", !show);
    });

    container.querySelectorAll("[data-docs-cat]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.docsCat === state.category);
    });

    const countEl = container.querySelector("#docs-match-count");
    if (countEl) {
      countEl.textContent =
        q || state.category !== "all"
          ? `${visibleCount} of ${DOCS_SECTIONS.length} sections`
          : `${DOCS_SECTIONS.length} guides`;
    }

    const emptyEl = container.querySelector("#docs-empty");
    if (emptyEl) emptyEl.classList.toggle("hidden", visibleCount > 0);
  }

  function setActiveToc(id) {
    container.querySelectorAll(".docs-toc-link").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.docsJump === id);
    });
  }

  // Bind controls once per render
  const searchInput = container.querySelector("#docs-search");
  searchInput?.addEventListener("input", (e) => {
    state.query = e.target.value || "";
    applyFilter();
  });

  container.querySelector(".docs-hub")?.addEventListener("click", async (e) => {
    const catBtn = e.target.closest("[data-docs-cat]");
    if (catBtn) {
      state.category = catBtn.dataset.docsCat || "all";
      applyFilter();
      return;
    }

    const jumpBtn = e.target.closest("[data-docs-jump]");
    if (jumpBtn) {
      const id = jumpBtn.dataset.docsJump;
      jumpToDocSection(container, id);
      return;
    }

    const tabBtn = e.target.closest("[data-docs-tab]");
    if (tabBtn && typeof onNavigateTab === "function") {
      onNavigateTab(tabBtn.dataset.docsTab);
      return;
    }

    const copyBtn = e.target.closest("[data-docs-copy]");
    if (copyBtn) {
      const text = copyBtn.dataset.docsCopy || "";
      if (typeof onCopy === "function") {
        await onCopy(text, "Command copied");
      } else {
        try {
          await navigator.clipboard.writeText(text);
        } catch {}
      }
      const prev = copyBtn.textContent;
      copyBtn.textContent = "Copied";
      copyBtn.classList.add("copied");
      setTimeout(() => {
        copyBtn.textContent = prev;
        copyBtn.classList.remove("copied");
      }, 1400);
    }
  });

  // Track active section in TOC while scrolling
  if (typeof IntersectionObserver === "function") {
    if (container._docsObserver) container._docsObserver.disconnect();
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((en) => en.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible[0]?.target?.dataset?.docId) {
          setActiveToc(visible[0].target.dataset.docId);
        }
      },
      { rootMargin: "-15% 0px -65% 0px", threshold: 0 },
    );
    container.querySelectorAll(".docs-section").forEach((el) => observer.observe(el));
    container._docsObserver = observer;
  }

  // Expose filter reset helper for jumpToDocSection
  container._docsResetFilter = () => {
    state.query = "";
    state.category = "all";
    if (searchInput) searchInput.value = "";
    applyFilter();
  };
  container._docsSetActiveToc = setActiveToc;

  applyFilter();
  if (DOCS_SECTIONS[0]) setActiveToc(DOCS_SECTIONS[0].id);
}

const DOC_ANCHOR_ALIASES = {
  "wirebeam-ai": "mesh-ai",
  "static-egress": "exit-nodes",
  "beamdns": "magic-dns",
  "https-tunnels": "tunnels",
  "oidc": "sso-apps",
  "device-gate": "sso-apps",
  "settings": "settings-alerts",
  "alerts": "settings-alerts",
  "enterprise": "fleet",
};

export function jumpToDocSection(container, sectionId) {
  if (!container || !sectionId) return;
  const raw = String(sectionId).replace(/^#/, "");
  const clean = DOC_ANCHOR_ALIASES[raw] || raw;
  const target =
    container.querySelector(`.docs-section[data-doc-id="${clean}"]`) ||
    container.querySelector(`#${CSS.escape(clean)}`);
  if (!target) return;

  if (target.classList.contains("hidden") && typeof container._docsResetFilter === "function") {
    container._docsResetFilter();
  }

  target.scrollIntoView({ behavior: "smooth", block: "start" });
  target.classList.remove("docs-highlight");
  // Force reflow so repeat jumps re-trigger the subtle ring
  void target.offsetWidth;
  target.classList.add("docs-highlight");
  clearTimeout(jumpToDocSection._t);
  jumpToDocSection._t = setTimeout(() => target.classList.remove("docs-highlight"), 1800);

  if (typeof container._docsSetActiveToc === "function" && target.dataset.docId) {
    container._docsSetActiveToc(target.dataset.docId);
  }
}
