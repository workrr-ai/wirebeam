# Wirebeam Fleet Ops & Enterprise

Wirebeam keeps **unlimited users, unlimited devices, and zero per-seat tax** across every tier. Power-user client tools (Ping, Port Check, Netcheck, Copy All, SSH Config Export) stay free for everyone. All **paywalled Fleet features live in the private `wirebeam-cloud` Worker** (reached via the `CLOUD_PRO` Service Binding), keeping the public MIT `control-plane` clean and self-hostable.

---

## Tier Ladder

| Tier | `subscriptions.tier` | Price | Hosted Relay Allowance | Where Served |
| :--- | :--- | :--- | :--- | :--- |
| **Self-Hosted (MIT)** | `selfhosted` | **$0 forever** | Own TURN | Public `wirebeam/control-plane` |
| **Hosted Free** | `free` | **$0/mo** | 5 GB/mo | Core + `wirebeam-cloud` |
| **Hosted Relay Pro** | `paid` | **$20/mo flat** | 100 GB/mo | Core + `wirebeam-cloud` |
| **Hosted Fleet Ops** | `fleet` | **$99/mo flat** *(self-serve)* | 500 GB/mo | Core + `wirebeam-cloud` (includes all Pro features: Wirebeam AI, SSO Apps, Custom Tunnel Domains, BYOC, Pro Reports; `upgrade_required: "fleet"`) |
| **Enterprise** | `enterprise` | **Custom** | Custom | Core + `wirebeam-cloud` |

> **Compatibility note:** Existing Pro subscriptions remain `tier = 'paid'` in D1 and Stripe. Access checks use `hasFleetAccess(tier)` (`fleet` / `enterprise`) and `isPaidTier(tier)` (`paid` / `fleet` / `enterprise`).

---

## Public MIT Core (`wirebeam/control-plane`)

Included for everyone (Self-Hosted & Hosted Free+):
- **Explicit Multi-Select Bulk Operations:** `POST /v1/networks/:networkId/nodes/bulk` (`approve`, `revoke`, `tag_add`, `tag_remove`, `tag_replace`, `extend_key`, `disable_key_expiry`, `delete` + tunnel cleanup + audit logging).
- **Basic Device Exports:** `GET /v1/networks/:networkId/nodes/export?format=csv|json|ssh_config` (CSV formula-injection neutralized).
- **Multi-Network CIDR Overlap Guard:** `POST /v1/networks` rejects overlapping explicit `cidr_prefix` values (`409 cidr_overlap`).
- **Consumer Social OAuth Scaffolding:** `GET /v1/auth/oauth/:provider/start` (`google`, `apple`, `microsoft` — returns `501` until OAuth client IDs are configured).
- **Dashboard UI:** Row checkboxes, Select All, basic Bulk Action Bar, clickable **Fleet Version Strip**, and empty mount slots (`#pro-fleet-bulk-slot`, `#pro-ipam-slot`, `#pro-fleet-settings-slot`).
- **Low-level `NetworkDO` RPC Primitives:** `quarantined` peer-map isolation, `setFleetPolicyMeta`, `pruneStaleNodesNow`, `bulkOperateNodes`, `replaceAllRules`, `preferred_ipv4`, `pool_cidr`, `reserved_ips`, and `collision_policy` (`suffix` / `replace` / `reject`).

---

## Paywalled Wirebeam Fleet Ops (Private `wirebeam-cloud`)

All routes below are forwarded from `control-plane` via `CLOUD_PRO` (`404` when unbound/self-hosted) and enforce `hasFleetAccess(sub?.tier)` (`402` with `upgrade_required: "fleet"` for `free` and `paid` tiers). The **Fleet Ops** dashboard UI includes scope/event pill selectors for API tokens & webhooks, auto-populated IPAM defaults, clickable BeamDNS links, the unified **Tag Picker**, and self-serve Stripe upgrade/portal controls in **Billing**:

### Phase 1: Bulk Automation, Quarantine & Hygiene *(Implemented in `wirebeam-cloud`)*
- `POST /v1/networks/:networkId/fleet/nodes/bulk` — filter-wide bulk operations + `quarantine`/`unquarantine`.
- `POST /v1/networks/:networkId/fleet/nodes/:nodeId/quarantine` — isolate compromised devices to `quarantine_admin_tag` peers only (`mesh_ai_enabled: false`, `egress_routes: []`).
- `GET /v1/networks/:networkId/fleet/nodes/export?format=ansible|terraform|csv|json|ssh_config` — IaC inventory exports.
- `GET/PATCH /v1/networks/:networkId/fleet-policy` & `POST /v1/networks/:networkId/fleet-policy/prune` — `stale_prune_days`, `ephemeral_prune_minutes`, `min_client_version`, `quarantine_admin_tag`.

### Phase 2: Enrollment Profiles & IPAM *(Implemented in `wirebeam-cloud`)*
- Schema in `wirebeam-cloud/migrations/0015_fleet.sql`: `auth_keys` profile columns (`auto_approve_until`, `hostname_prefix`, `collision_policy`, `ip_pool_id`, `key_ttl_days`), `ip_pools`, and `ip_reservations`.
- `GET /v1/networks/:networkId/auth-keys/:keyId/snippets?target=shell|cloud_init|docker|k8s|ansible|terraform|macos_mdm|windows_mdm`.
- `GET /v1/networks/:networkId/ipam`
- `POST/DELETE /v1/networks/:networkId/ipam/pools` (subnet + overlap validation).
- `POST/DELETE /v1/networks/:networkId/ipam/reservations`
- `POST /v1/networks/:networkId/ipam/preprovision` (CSV parser for `hostname,tags,ipv4,owner_email`).

### Phase 3: Automation, Webhooks & GitOps *(Implemented in `wirebeam-cloud`)*
- `GET/POST/DELETE /v1/networks/:networkId/api-tokens` — scoped `wb_api_...` tokens (`nodes:read`, `nodes:write`, `nodes:approve`, `rules:write`, `ipam:write`, `keys:write`, `config:read`, `config:write`).
- `GET/POST/DELETE /v1/networks/:networkId/webhooks` — SSRF-guarded HTTPS webhooks signed with HMAC-SHA256 (`whsec_...`).
- `GET /v1/networks/:networkId/config/export` & `POST /v1/networks/:networkId/config/import` — GitOps JSON sync for ACL rules, default policy, IPAM, and Fleet policy.

### Phase 4: Org-Enforced OIDC SSO *(Implemented in `wirebeam-cloud`)*
- `GET/POST/DELETE /v1/networks/:networkId/sso-providers` — Google Workspace, Microsoft Entra ID, Okta, and Custom OIDC.
- `GET /v1/auth/sso/discover?email=...` — domain discovery for org-enforced SSO login.
- `/pro/manifest` exposes `fleet_unlocked` and feature flags (`fleet`, `ipam`, `api_tokens`, `org_sso`).

---

## Enterprise — Roadmap & Status

Enterprise (`tier = 'enterprise'`) is documented for custom deployments and regulated organizations:

| Feature | Status | Description |
| :--- | :--- | :--- |
| **SCIM 2.0 Provisioning** | Planned | Automatic user/group sync from Okta, Microsoft Entra ID, and Google Workspace; IdP groups map to Wirebeam tags & ACLs, and offboarding instantly revokes device access. |
| **SAML 2.0 Workforce SSO** | Planned | Enterprise SAML 2.0 IdP integration, verified domain capture, and configurable session/re-auth policies. |
| **SIEM Audit Log Streaming** | Planned | Real-time export of structured `audit_logs` to Datadog, Splunk, S3/R2, or custom HTTP collectors. |
| **Dedicated / BYO-Cloud Control Plane** | Planned | Isolated single-tenant Workers + D1 deployment managed under SLA or hosted in the customer's Cloudflare account. |
| **Custom Relay Quotas & Retention** | Planned | Contracted TURN relay quotas beyond 500 GB/mo and configurable audit/telemetry retention windows (1–7 years). |
| **Compliance & SLA** | Planned | Dedicated support channel, uptime SLA, DPA, and BAA options. |
