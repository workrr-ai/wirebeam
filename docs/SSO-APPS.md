# SSO Apps (OIDC & Device Gate)

**SSO Apps** turns Wirebeam into a standard **OpenID Connect 1.0 (OIDC)** identity and device-posture provider—letting any web app enforce live Wirebeam VPN membership and device tags with **zero DNS changes required**.

> **Availability:** Included on **Hosted Relay Pro (`$20/mo`) & Hosted Fleet Ops (`$99/mo`) — unlimited users** via the private `CLOUD_PRO` extension (`wirebeam-cloud`). OIDC discovery/JWKS/OAuth endpoints are not served by self-hosted MIT Workers (they return `404`).

Manage apps in **Dashboard → SSO Apps**.

---

## Two Modes

| Mode | Best For | How It Works |
| :--- | :--- | :--- |
| **Device Gate (VPN-only, default)** | Apps that already own their own login (admin panels, internal SaaS, self-hosted tools) | Wirebeam verifies the caller is on a live, approved Wirebeam device matching your tag policy and returns `wb_device_gate: true`—without replacing the app's own user login. |
| **Full SSO (User + Device)** | Apps that delegate user login to Wirebeam | Wirebeam authenticates the team member (email OTP or `@username` invite) **and** verifies their Wirebeam device & tags before issuing tokens. |

---

## Registering an App

Open **Dashboard → SSO Apps → + New SSO App**:

| Field | Example | Notes |
| :--- | :--- | :--- |
| **App Name** | `Reclaira Admin` | Human-readable label shown on consent/error screens. |
| **Redirect URI** | `https://admin.example.com/auth/wirebeam/callback` | Exact HTTPS or `localhost` callback URL. |
| **Required Device Tags** | `office, prod-ops` | Optional comma-separated tags required on the caller's device. |
| **Tag Match** | `Any` / `All` | Match any one required tag or require all listed tags. |
| **Mode** | `Device Gate` / `Full SSO` | Choose VPN-only gate (default) or full user + device SSO. |
| **Exempt Emails or Usernames** | `admin@example.com, @alice` | Optional identities exempt from device checks (supports username-only invites). |
| **Network Admins** | `Require connected device` / `Exempt` | Recommended: require connected devices even for network admins. |

Client secrets are shown **once** on creation and can be rotated anytime via **Rotate Secret**.

---

## Endpoints & Discovery

| Endpoint | Purpose |
| :--- | :--- |
| `GET /.well-known/openid-configuration` | Standard OIDC discovery document. |
| `GET /.well-known/jwks.json` | Active `ES256` public signing keys. |
| `GET /oauth/authorize` | Authorization endpoint (supports PKCE `S256`). |
| `POST /oauth/token` | Exchanges `authorization_code` or `refresh_token` (`client_secret_basic` / `client_secret_post`). |
| `GET /oauth/userinfo` | Returns standard and Wirebeam device claims. |
| `POST /oauth/introspect` | Token introspection endpoint. |
| `POST /oauth/revoke` | Token revocation endpoint. |

- **Signing Algorithm:** `ES256`
- **PKCE:** `S256` (`code_challenge_method=S256`)
- **Grant Types:** `authorization_code`, `refresh_token`
- **Scopes:** `openid`, `email`, `profile`, `offline_access`

---

## Supported Claims

| Claim | Description |
| :--- | :--- |
| `sub` | Subject identifier for the authenticated user or device-gated session. |
| `email` / `email_verified` | Member email (nullable for username-only invites). |
| `preferred_username` | Handle for username-only and email-backed team members. |
| `name` | Display name. |
| `wb_node_id` | Attested Wirebeam device ID. |
| `wb_device_name` | Attested Wirebeam device hostname. |
| `wb_tags` | Authoritative list of tags assigned to the attested device. |
| `wb_device_required` | Whether device attestation was required by the app's policy. |
| `wb_device_gate` | `true` when operating in **Device Gate (VPN-only)** mode. |

---

## Local Daemon Device Attestation (`v0.2.13+`)

Desktop browser logins prove device ownership locally through `wirebeam-daemon` (`client/crates/wirebeam-daemon/src/attest.rs`):

- **Loopback-only listener:** Listens on `127.0.0.1:41823` (override with `WIREBEAM_ATTEST_ADDR`).
- **Always-alive when VPN is off:** Even when the WireGuard tunnel is disconnected, the attest listener stays up so browsers can verify the client is installed and redirect cleanly to a branded **VPN Required** page with **Try Again** and **Back to Login** actions.
- **Browser-proof flow & Safari compatibility:** Uses a top-level `127.0.0.1/authorize` redirect to bypass strict third-party/mixed-content blocks, automatically falling back to redirect in Safari when `localhost` `fetch()` is blocked.
- **Server-side offline auto-poll:** When `require_online` is enabled and the device is temporarily disconnected, the authorize page detects offline status server-side and auto-polls until the VPN comes online.

---

## Username-Only Invites

Team owners/admins can invite members using only a handle (`@username`, nullable email). Username-only members appear in OIDC responses via `preferred_username` and can be listed in **Exempt Emails or Usernames** on any SSO App.

---

## Quick Example: Gate a Cloudflare Worker

Drop standard OIDC verification in front of any Cloudflare Worker, Pages Function, or edge middleware with **zero DNS changes**. Wirebeam verifies the caller's live VPN session (`wb_device_gate: true`) and device tags (`wb_tags`), redirecting disconnected users to the branded **VPN Required** screen that auto-unlocks once connected.

```ts
// Drop in front of any Cloudflare Worker — zero DNS changes
export default {
  async fetch(req: Request, env: Env) {
    const session = await verifyWirebeamCookie(req, env.WB_JWKS_URL);
    if (!session?.wb_device_gate) {
      // Redirects to /oauth/authorize (attests 127.0.0.1 daemon in Chrome, Safari & Firefox)
      return Response.redirect(wirebeamAuthorizeUrl(env, req.url), 302);
    }

    // Optional: enforce device tag inside the Worker too
    // if (!session.wb_tags?.includes("prod-ops")) return new Response("Forbidden", { status: 403 });

    return handleYourApp(req, session);
  },
};
```

> **Tip:** Point `env.WB_JWKS_URL` at `https://api.wirebeam.io/.well-known/jwks.json` and register your Worker's callback URL under **Dashboard → SSO Apps**. OIDC/JWKS endpoints require Hosted Wirebeam Cloud (`CLOUD_PRO`); self-hosted MIT Workers return `404`.
