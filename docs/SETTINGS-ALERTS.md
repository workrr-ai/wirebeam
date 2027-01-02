# Settings, Cloudflare Integration & Alerts

The **Settings** tab (`Dashboard → Settings`) consolidates per-network integrations, notifications, and display preferences into three sub-tabs.

---

## 1. Cloudflare Account

Connect **one Cloudflare account per network** to unlock both zero-fee **Wirebeam AI** and 1-click **Custom Tunnel Domains** from a single encrypted credential:

| Field | Notes |
| :--- | :--- |
| **Cloudflare Account ID** | 32-character hex Account ID from your Cloudflare dashboard. |
| **Cloudflare API Token** | Scoped token encrypted at rest with **AES-256-GCM + AAD** (`BYOC_ENCRYPTION_KEY`) and never returned after saving. Required scopes: `Workers AI` / `AI Gateway` for zero-fee Wirebeam AI, plus `Zone:Read` & `DNS:Edit` for 1-click custom tunnel domains. |
| **AI Gateway ID** *(optional)* | Custom AI Gateway slug in your account. Leave blank to use `default` for Frontier models (Workers AI `@cf/*` models run directly without a Gateway ID). |
| **Use for Wirebeam AI** | Toggle to route Wirebeam AI calls directly through your connected Cloudflare account with **$0 Wirebeam fees**. |

Use **Test Connection** to verify scopes before saving, or **Disconnect** to remove stored credentials anytime.

> **Plan requirement:** Connecting your own Cloudflare account on Wirebeam Cloud requires **Wirebeam Pro ($20/mo)**. Self-hosted instances can configure bindings directly in `wrangler.selfhost.jsonc` (see [`SELF-HOSTING.md`](SELF-HOSTING.md)).

---

## 2. Alerts & Notifications

Deliver real-time network lifecycle and security alerts via **free email** (Cloudflare Email Sending) and/or **webhooks** (**Slack**, **Discord**, or **Generic JSON**).

### Trigger Events

| Event Key | Label | Default |
| :--- | :--- | :--- |
| `device.pending` | Device awaiting approval | Enabled |
| `device.registered` | New device registered | Optional |
| `member.joined` | Team member joined | Enabled |
| `key.created` | Setup key created | Optional |
| `tunnel.created` | HTTPS tunnel created | Optional |
| `tunnel.public_enabled` | Public tunnel enabled | Enabled |
| `tunnel.dns_drift` | Tunnel DNS drift detected | Enabled |

Defaults match `DEFAULT_ALERT_EVENTS` in `control-plane/src/alerts.ts`: `device.pending`, `member.joined`, `tunnel.public_enabled`, and `tunnel.dns_drift`.

Click **Send Test Alert** to verify email and webhook delivery immediately.

### Webhook SSRF Guardrails

Alert webhooks (`control-plane/src/alerts.ts`) strictly require `https://` URLs and block private, loopback, link-local, CGNAT, and multicast IPv4 targets (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`) to prevent SSRF.

---

## 3. Display & Timezone

Wirebeam stores all timestamps in **UTC** for consistent auditing, billing cycles, and log correlation. Choose your preferred IANA timezone in **Settings → Display & Timezone** to render dashboard timestamps, events, and expiry dates in local time.
