import { authenticateRequest, extractCookieToken, readJwtSecret, readJwtSecrets } from "./auth";
import { resolveEdition } from "./edition";
import { signJwt, verifyJwt } from "./crypto";
import { currentMonthKey, recordTurnBytes } from "./turn";
import {
  FREE_LIMITS,
  type AuthClaims,
  type TunnelAccessMode,
  type TunnelDnsStatus,
  type TunnelRecord,
  type TunnelScheme,
} from "./types";

const TUNNEL_COOKIE_NAME = "__Host-wb_tunnel";
const TUNNEL_HANDOFF_TTL_SECONDS = 60;
const TUNNEL_SESSION_TTL_SECONDS = 60 * 60 * 12; // 12 hours
const MAX_TUNNEL_REQUEST_BYTES = 10 * 1024 * 1024; // 10 MiB

export const RESERVED_TUNNEL_SLUGS = new Set([
  "www",
  "app",
  "api",
  "dev",
  "admin",
  "staging",
  "mail",
  "smtp",
  "imap",
  "pop",
  "ns1",
  "ns2",
  "dns",
  "auth",
  "login",
  "sso",
  "status",
  "docs",
  "cdn",
  "static",
  "assets",
  "ai",
  "turn",
  "relay",
  "wirebeam",
  "tunnel",
  "tunnels",
]);

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "host",
  "content-length",
]);

const SINGLE_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const VALID_SLUG_RE = /^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/;
const VALID_SLUG_CHOICE_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;

export type TunnelJoinedRow = {
  id: string;
  network_id: string;
  node_id: string;
  slug: string;
  domain: string;
  label: string;
  target_host: string;
  target_port: number;
  target_scheme: TunnelScheme;
  access_mode: TunnelAccessMode;
  enabled: number;
  created_by: string | null;
  created_at: number;
  updated_at: number;
  custom_hostname?: string | null;
  cf_zone_id?: string | null;
  cf_dns_record_id?: string | null;
  cf_dns_target?: string | null;
  cf_dns_status?: TunnelDnsStatus;
  cf_dns_checked_at?: number | null;
  owner_user_id: string;
  do_id: string;
  cidr_prefix: string;
  owner_sub_status?: string | null;
  owner_turn_quota_bytes?: number | null;
  owner_turn_used_bytes?: number | null;
};

export function rowToTunnel(
  row: {
    id: string;
    network_id: string;
    node_id: string;
    slug: string;
    domain: string;
    label: string;
    target_host: string;
    target_port: number;
    target_scheme: TunnelScheme;
    access_mode: TunnelAccessMode;
    enabled: number;
    created_by: string | null;
    created_at: number;
    updated_at: number;
    custom_hostname?: string | null;
    cf_zone_id?: string | null;
    cf_dns_record_id?: string | null;
    cf_dns_target?: string | null;
    cf_dns_status?: TunnelDnsStatus;
    cf_dns_checked_at?: number | null;
  },
  defaultBaseDomain: string | null,
): TunnelRecord {
  const effectiveDomain = (row.domain || defaultBaseDomain || "").trim().toLowerCase();
  const customHost = (row.custom_hostname ?? "").trim().toLowerCase() || null;
  return {
    id: row.id,
    network_id: row.network_id,
    node_id: row.node_id,
    slug: row.slug,
    domain: effectiveDomain,
    label: row.label,
    target_host: row.target_host,
    target_port: row.target_port,
    target_scheme: row.target_scheme,
    access_mode: row.access_mode,
    enabled: row.enabled === 1,
    created_by: row.created_by,
    created_at: row.created_at,
    updated_at: row.updated_at,
    url: effectiveDomain ? `https://${row.slug}.${effectiveDomain}` : null,
    custom_hostname: customHost,
    custom_url: customHost ? `https://${customHost}` : null,
    cf_zone_id: row.cf_zone_id ?? null,
    cf_dns_record_id: row.cf_dns_record_id ?? null,
    cf_dns_target: row.cf_dns_target ?? null,
    cf_dns_status: row.cf_dns_status ?? "",
    cf_dns_checked_at: row.cf_dns_checked_at ?? null,
  };
}

export function isControlPlaneHost(hostname: string, env: Env): boolean {
  const h = hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (!h) return true;
  if (h === "localhost" || h === "127.0.0.1" || h === "::1") return true;
  const root = (((env as unknown as Record<string, unknown>).DNS_ROOT_DOMAIN as string | undefined) ?? "wirebeam.io")
    .trim()
    .toLowerCase()
    .replace(/^\.+|\.+$/g, "");
  if (root && (h === root || h.endsWith(`.${root}`))) {
    return true;
  }
  const pubBase = ((env as unknown as Record<string, unknown>).PUBLIC_BASE_URL as string | undefined) ?? "";
  if (pubBase) {
    try {
      const pubHost = new URL(pubBase).hostname.toLowerCase().replace(/\.+$/, "");
      if (pubHost && h === pubHost) return true;
    } catch {
      // Ignore malformed PUBLIC_BASE_URL.
    }
  }
  // 0.19: Reject base tunnel domains and multi-level subdomains as custom domains.
  for (const baseDomain of getTunnelBaseDomains(env)) {
    if (h === baseDomain || h.endsWith(`.${baseDomain}`)) {
      return true;
    }
  }
  return false;
}

export function getTunnelBaseDomains(env: Env): string[] {
  const rec = env as unknown as Record<string, unknown>;
  const rawList = typeof rec.TUNNEL_BASE_DOMAINS === "string" ? rec.TUNNEL_BASE_DOMAINS : "";
  const rawSingle = typeof rec.TUNNEL_BASE_DOMAIN === "string" ? rec.TUNNEL_BASE_DOMAIN : "";
  const source = rawList.trim().length > 0 ? rawList : rawSingle;
  const out: string[] = [];
  const seen = new Set<string>();
  for (const part of source.split(",")) {
    const cleaned = part.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
    if (!cleaned || !cleaned.includes(".") || seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
  }
  return out;
}

export function getTunnelBaseDomain(env: Env): string | null {
  return getTunnelBaseDomains(env)[0] ?? null;
}

function getPublicBaseUrl(env: Env, fallbackUrl?: string): string {
  const raw = (env as unknown as Record<string, unknown>).PUBLIC_BASE_URL;
  if (typeof raw === "string" && raw.trim().length > 0) {
    return raw.trim().replace(/\/+$/, "");
  }
  const dnsRoot = (env as unknown as Record<string, unknown>).DNS_ROOT_DOMAIN;
  if (typeof dnsRoot === "string" && dnsRoot.trim().length > 0) {
    return `https://${dnsRoot.trim().replace(/^\.+|\.+$/g, "")}`;
  }
  if (fallbackUrl) {
    try {
      return new URL(fallbackUrl).origin;
    } catch {
      // Fall through to default.
    }
  }
  return "https://app.wirebeam.io";
}

export function matchTunnelHost(requestUrl: string, env: Env): { slug: string; baseDomain: string } | null {
  const domains = getTunnelBaseDomains(env).slice().sort((a, b) => b.length - a.length);
  if (domains.length === 0) return null;
  let hostname: string;
  try {
    hostname = new URL(requestUrl).hostname.toLowerCase();
  } catch {
    return null;
  }
  for (const baseDomain of domains) {
    const suffix = `.${baseDomain}`;
    if (!hostname.endsWith(suffix)) continue;
    const slug = hostname.slice(0, hostname.length - suffix.length);
    if (!slug || slug.includes(".") || !SINGLE_LABEL_RE.test(slug)) continue;
    return { slug, baseDomain };
  }
  return null;
}

export function isValidTunnelSlug(slug: string): boolean {
  const normalized = slug.trim().toLowerCase();
  if (normalized.length < 3 || normalized.length > 50) return false;
  if (!VALID_SLUG_RE.test(normalized)) return false;
  if (RESERVED_TUNNEL_SLUGS.has(normalized)) return false;
  return true;
}

export function getNetworkTunnelSuffix(network: { id: string; dns_suffix?: string | null }): string {
  const firstLabel = (network.dns_suffix ?? "").trim().toLowerCase().split(".")[0] ?? "";
  const sanitized = firstLabel
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 31)
    .replace(/-+$/g, "");
  if (sanitized) return sanitized;
  const fallback = network.id
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "")
    .slice(-6);
  return fallback || "net";
}

export function composeNetworkTunnelSlug(
  rawChoice: string | undefined,
  nodeName: string,
  networkSuffix: string,
): string | null {
  const suffix = networkSuffix
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 31);
  if (!suffix) return null;

  if (rawChoice !== undefined) {
    const choice = rawChoice.trim().toLowerCase();
    if (!VALID_SLUG_CHOICE_RE.test(choice)) {
      // Allow already-scoped full slug (e.g. demo-acme-f8a3c1) up to 63 chars if it ends with -<suffix>
      const alreadyScoped =
        choice.endsWith(`-${suffix}`) &&
        choice.length > suffix.length + 1 &&
        choice.length <= 63 &&
        SINGLE_LABEL_RE.test(choice) &&
        !RESERVED_TUNNEL_SLUGS.has(choice);
      return alreadyScoped ? choice : null;
    }
    const alreadyHasSuffix =
      choice.endsWith(`-${suffix}`) && choice.length > suffix.length + 1;
    const full = alreadyHasSuffix ? choice : `${choice}-${suffix}`;
    if (full.length > 63 || !SINGLE_LABEL_RE.test(full) || RESERVED_TUNNEL_SLUGS.has(full)) {
      return null;
    }
    return full;
  }

  const maxBase = Math.max(3, 63 - suffix.length - 6); // reserve "-xxxx-<suffix>"
  const baseLimit = Math.min(18, maxBase);
  const base =
    nodeName
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, baseLimit)
      .replace(/-+$/g, "") || "app";
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  let rand = "";
  for (const b of bytes) {
    rand += chars[b % chars.length]!;
  }
  const candidate = `${base}-${rand}-${suffix}`;
  if (candidate.length <= 63 && SINGLE_LABEL_RE.test(candidate) && !RESERVED_TUNNEL_SLUGS.has(candidate)) {
    return candidate;
  }
  return `app-${rand}-${suffix}`.slice(0, 63).replace(/-+$/g, "");
}

export function generateTunnelSlug(nodeName: string): string {
  const base = nodeName
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 24) || "app";
  const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  let suffix = "";
  for (const b of bytes) {
    suffix += chars[b % chars.length]!;
  }
  const candidate = `${base}-${suffix}`;
  return isValidTunnelSlug(candidate) ? candidate : `app-${suffix}`;
}

function parseIpv4Int(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    num = ((num << 8) + n) >>> 0;
  }
  return num >>> 0;
}

function isIpv4InCidr(ip: string, cidr: string): boolean {
  const ipInt = parseIpv4Int(ip);
  if (ipInt === null) return false;
  const [netStr, maskStr] = cidr.trim().split("/");
  if (!netStr || !maskStr) return false;
  const netInt = parseIpv4Int(netStr);
  const maskBits = Number(maskStr);
  if (netInt === null || !Number.isInteger(maskBits) || maskBits < 0 || maskBits > 32) return false;
  const mask = maskBits === 0 ? 0 : ((0xffffffff << (32 - maskBits)) >>> 0);
  return ((ipInt & mask) >>> 0) === ((netInt & mask) >>> 0);
}

/** Allows loopback (`127.0.0.1` / `localhost`) or an IPv4 strictly inside the network's mesh CIDR. */
export function validateTunnelTargetHost(rawHost: string, meshCidr: string): string {
  const host = rawHost.trim().toLowerCase();
  if (!host) return "127.0.0.1";
  if (host === "127.0.0.1" || host === "localhost") return host;
  if (isIpv4InCidr(host, meshCidr)) return host;
  throw new Error(`Invalid target host "${rawHost}". Must be 127.0.0.1, localhost, or an IP within ${meshCidr}.`);
}

export function safeReturnTo(raw: string | null): string {
  if (!raw || !raw.startsWith("/") || raw.startsWith("//")) return "/";
  if (/[\\\x00-\x1f\x7f]/.test(raw)) return "/";
  try {
    const parsed = new URL(raw, "https://placeholder.invalid");
    if (parsed.origin !== "https://placeholder.invalid") return "/";
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return "/";
  }
}

export function stripTunnelAuthCookie(cookieHeader: string): string {
  const parts = cookieHeader
    .split(";")
    .map((p) => p.trim())
    .filter(
      (p) =>
        p.length > 0 &&
        !p.startsWith(`${TUNNEL_COOKIE_NAME}=`) &&
        !p.startsWith("wb_tunnel=") &&
        !p.startsWith("wb_session="),
    );
  return parts.join("; ");
}

function sanitizeUpstreamSetCookie(rawCookie: string): string | null {
  const segments = rawCookie
    .split(";")
    .map((s) => s.trim())
    .filter(Boolean);
  if (segments.length === 0) return null;
  const pair = segments[0]!;
  const eq = pair.indexOf("=");
  const name = (eq === -1 ? pair : pair.slice(0, eq)).trim().toLowerCase();
  if (name === TUNNEL_COOKIE_NAME.toLowerCase() || name === "wb_tunnel" || name === "wb_session") {
    return null;
  }
  const kept = [pair];
  for (let i = 1; i < segments.length; i++) {
    const attr = segments[i]!;
    if (/^domain\s*=/i.test(attr)) continue;
    kept.push(attr);
  }
  return kept.join("; ");
}

function applyTunnelSecurityHeaders(
  headers: Headers,
  opts?: { noReferrer?: boolean; denyFrame?: boolean },
): void {
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  if (!headers.has("X-Content-Type-Options")) {
    headers.set("X-Content-Type-Options", "nosniff");
  }
  if (opts?.noReferrer) {
    headers.set("Referrer-Policy", "no-referrer");
  }
  if (opts?.denyFrame) {
    headers.set("X-Frame-Options", "DENY");
  }
}

const SENSITIVE_INGRESS_HEADERS = new Set([
  "x-wirebeam-user",
  "cf-connecting-ip",
  "cf-ray",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
  "true-client-ip",
]);

export function stripHopByHopHeaders(
  headers: Headers | ReadonlyArray<readonly string[]>,
  opts?: { stripTunnelCookie?: boolean; stripSensitiveIngress?: boolean; stripAuthorization?: boolean },
): Array<[string, string]> {
  const entries = headers instanceof Headers ? Array.from(headers.entries()) : headers;
  const out: Array<[string, string]> = [];
  const dynamicHop = new Set<string>();
  for (const entry of entries) {
    if (entry.length < 2) continue;
    const k = entry[0]!;
    const v = entry[1]!;
    if (k.toLowerCase() === "connection") {
      for (const token of v.split(",")) {
        const t = token.trim().toLowerCase();
        if (t) dynamicHop.add(t);
      }
    }
  }
  for (const entry of entries) {
    if (entry.length < 2) continue;
    const k = entry[0]!;
    const v = entry[1]!;
    const lower = k.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || dynamicHop.has(lower)) continue;
    if (opts?.stripSensitiveIngress && SENSITIVE_INGRESS_HEADERS.has(lower)) {
      continue;
    }
    if (opts?.stripAuthorization && lower === "authorization") {
      continue;
    }
    if (opts?.stripTunnelCookie && lower === "cookie") {
      const cleaned = stripTunnelAuthCookie(v);
      if (cleaned) out.push([k, cleaned]);
      continue;
    }
    out.push([k, v]);
  }
  return out;
}

async function isUserMemberOfNetwork(db: D1Database, networkId: string, ownerUserId: string, userId: string): Promise<boolean> {
  if (ownerUserId === userId) return true;
  const row = await db
    .prepare("SELECT 1 AS ok FROM network_members WHERE network_id = ? AND user_id = ? LIMIT 1")
    .bind(networkId, userId)
    .first<{ ok: number }>();
  return Boolean(row);
}

async function verifyScopedTunnelJwt(
  token: string,
  expectedScope: "tunnel" | "tunnel_handoff",
  tunnel: TunnelJoinedRow,
  env: Env,
): Promise<AuthClaims | null> {
  let claims: AuthClaims | null;
  try {
    claims = await verifyJwt<AuthClaims>(token, readJwtSecrets(env));
  } catch {
    return null;
  }
  if (!claims || claims.scope !== expectedScope) return null;
  if (claims.tunnel_id !== tunnel.id || claims.network_id !== tunnel.network_id) return null;
  if (typeof claims.sub !== "string" || !claims.sub) return null;
  if (typeof claims.tv !== "number" || !Number.isInteger(claims.tv)) return null;
  // 5.11: Combine token_version, suspension status, and network membership check into one D1 query.
  const row = await env.DB.prepare(
    `SELECT
       u.token_version,
       s.status AS sub_status,
       CASE
         WHEN ? = u.id THEN 1
         ELSE (SELECT 1 FROM network_members nm WHERE nm.network_id = ? AND nm.user_id = u.id LIMIT 1)
       END AS is_member
     FROM users u
     LEFT JOIN subscriptions s ON s.user_id = u.id
     WHERE u.id = ?`,
  )
    .bind(tunnel.owner_user_id, tunnel.network_id, claims.sub)
    .first<{ token_version: number; sub_status: string | null; is_member: number | null }>();
  if (!row || row.token_version !== claims.tv) return null;
  if (row.sub_status === "suspended") return null;
  if (row.is_member !== 1) return null;
  return claims;
}

function wantsHtml(request: Request): boolean {
  const accept = request.headers.get("accept") ?? "";
  return accept.includes("text/html");
}

function renderTunnelError(status: number, title: string, message: string, request: Request): Response {
  const headers = new Headers({
    "cache-control": "no-store",
  });
  applyTunnelSecurityHeaders(headers, { noReferrer: true, denyFrame: true });
  if (wantsHtml(request)) {
    const escapeHtml = (s: string) =>
      s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    headers.set("content-type", "text/html; charset=utf-8");
    return new Response(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)} — Wirebeam Tunnel</title><style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0b1020;color:#e5e7eb;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px}.card{max-width:460px;background:#111827;border:1px solid #1f2937;border-radius:14px;padding:28px}.code{color:#60a5fa;font-size:13px;font-weight:600;letter-spacing:.04em;text-transform:uppercase}h1{font-size:20px;margin:8px 0 10px}p{color:#9ca3af;font-size:14px;line-height:1.5;margin:0}</style></head><body><div class="card"><div class="code">HTTP ${status}</div><h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p><div style="margin-top:18px;padding-top:14px;border-top:1px solid #1f2937;font-size:12px;color:#9ca3af;">Powered by <a href="https://wirebeam.io/?ref=tunnel" target="_blank" rel="noopener noreferrer" style="color:#60a5fa;text-decoration:none;font-weight:600;">Wirebeam</a> &mdash; Free WireGuard mesh &amp; HTTPS tunnels &rarr;</div></div></body></html>`,
      { status, headers },
    );
  }
  headers.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify({ error: message }), { status, headers });
}

async function lookupTunnelBySlug(db: D1Database, slug: string, domain: string): Promise<TunnelJoinedRow | null> {
  const normSlug = slug.trim().toLowerCase();
  const normDomain = domain.trim().toLowerCase();
  if (!normSlug || !normDomain) return null;
  return db
    .prepare(
      `SELECT t.*, n.owner_user_id, n.do_id, n.cidr_prefix,
              s.status AS owner_sub_status,
              s.turn_quota_bytes AS owner_turn_quota_bytes,
              COALESCE(tu.estimated_bytes, 0) AS owner_turn_used_bytes
       FROM tunnels t
       JOIN networks n ON n.id = t.network_id
       LEFT JOIN subscriptions s ON s.user_id = n.owner_user_id
       LEFT JOIN turn_usage tu ON tu.user_id = n.owner_user_id AND tu.month_key = ?
       WHERE t.slug = ? AND t.domain = ?
       LIMIT 1`,
    )
    .bind(currentMonthKey(), normSlug, normDomain)
    .first<TunnelJoinedRow>();
}

export async function handleTunnelAuthHandoff(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const tunnelId = url.searchParams.get("tunnel_id")?.trim() ?? "";
  const returnTo = safeReturnTo(url.searchParams.get("return_to"));
  const defaultDomain = getTunnelBaseDomain(env);
  if (!defaultDomain) {
    return renderTunnelError(503, "Tunnels Not Configured", "TUNNEL_BASE_DOMAINS is not configured on this control plane.", request);
  }
  if (!tunnelId) {
    return renderTunnelError(400, "Missing Tunnel", "Missing tunnel_id parameter.", request);
  }

  let claims: AuthClaims | null;
  try {
    claims = await authenticateRequest(request, env);
  } catch {
    return renderTunnelError(403, "Account Suspended", "Your account is currently suspended.", request);
  }
  if (!claims || claims.scope !== "user") {
    const publicBase = getPublicBaseUrl(env, request.url);
    if (wantsHtml(request)) {
      const loginUrl = `${publicBase}/?next=${encodeURIComponent(request.url)}`;
      const redirHeaders = new Headers({
        Location: loginUrl,
        "Cache-Control": "no-store",
      });
      applyTunnelSecurityHeaders(redirHeaders, { noReferrer: true, denyFrame: true });
      return new Response(null, { status: 302, headers: redirHeaders });
    }
    return renderTunnelError(401, "Unauthorized", "Please sign in to Wirebeam first.", request);
  }

  const tunnel = await env.DB.prepare(
    `SELECT t.*, n.owner_user_id, n.do_id, n.cidr_prefix
     FROM tunnels t
     JOIN networks n ON n.id = t.network_id
     WHERE t.id = ?`,
  )
    .bind(tunnelId)
    .first<TunnelJoinedRow>();
  if (!tunnel || tunnel.enabled !== 1) {
    return renderTunnelError(404, "Tunnel Not Found", "This tunnel does not exist or is disabled.", request);
  }

  const allowed = await isUserMemberOfNetwork(env.DB, tunnel.network_id, tunnel.owner_user_id, claims.sub);
  if (!allowed) {
    return renderTunnelError(403, "Access Denied", "You are not a member of the network that owns this tunnel.", request);
  }

  const handoffJwt = await signJwt(
    {
      sub: claims.sub,
      scope: "tunnel_handoff" as const,
      tunnel_id: tunnel.id,
      network_id: tunnel.network_id,
      tv: claims.tv,
    },
    readJwtSecret(env),
    TUNNEL_HANDOFF_TTL_SECONDS,
  );

  const targetDomain = (tunnel.domain || defaultDomain).trim().toLowerCase();
  const requestedHost = (url.searchParams.get("host") ?? "").trim().toLowerCase();
  const customHost = (tunnel.custom_hostname ?? "").trim().toLowerCase();
  const callbackHost =
    requestedHost && customHost && requestedHost === customHost
      ? customHost
      : `${tunnel.slug}.${targetDomain}`;
  const callbackUrl = new URL(`https://${callbackHost}/__wirebeam_auth/callback`);
  callbackUrl.searchParams.set("token", handoffJwt);
  callbackUrl.searchParams.set("return_to", returnTo);
  const redirHeaders = new Headers({
    Location: callbackUrl.toString(),
    "Cache-Control": "no-store",
  });
  applyTunnelSecurityHeaders(redirHeaders, { noReferrer: true, denyFrame: true });
  return new Response(null, { status: 302, headers: redirHeaders });
}

export async function handleTunnelIngress(
  request: Request,
  env: Env,
  slug: string,
  baseDomain: string,
): Promise<Response> {
  const tunnel = await lookupTunnelBySlug(env.DB, slug, baseDomain);
  if (!tunnel || tunnel.enabled !== 1) {
    return renderTunnelError(404, "Tunnel Not Found", "No active Wirebeam tunnel is registered for this hostname.", request);
  }
  return proxyTunnelRequest(request, env, tunnel, null);
}

export async function handleCustomDomainTunnelIngress(
  request: Request,
  env: Env,
): Promise<Response | null> {
  let hostname: string;
  try {
    hostname = new URL(request.url).hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return null;
  }
  if (isControlPlaneHost(hostname, env)) return null;
  const tunnel = await env.DB.prepare(
    `SELECT t.*, n.owner_user_id, n.do_id, n.cidr_prefix,
            s.status AS owner_sub_status,
            s.turn_quota_bytes AS owner_turn_quota_bytes,
            COALESCE(tu.estimated_bytes, 0) AS owner_turn_used_bytes
     FROM tunnels t
     JOIN networks n ON n.id = t.network_id
     LEFT JOIN subscriptions s ON s.user_id = n.owner_user_id
     LEFT JOIN turn_usage tu ON tu.user_id = n.owner_user_id AND tu.month_key = ?
     WHERE t.custom_hostname = ?
     LIMIT 1`,
  )
    .bind(currentMonthKey(), hostname)
    .first<TunnelJoinedRow>();
  if (!tunnel) return null;
  if (tunnel.enabled !== 1) {
    return renderTunnelError(404, "Tunnel Not Found", "This Wirebeam custom-domain tunnel is disabled.", request);
  }
  return proxyTunnelRequest(request, env, tunnel, hostname);
}

async function proxyTunnelRequest(
  request: Request,
  env: Env,
  tunnel: TunnelJoinedRow,
  customHost: string | null,
): Promise<Response> {
  const url = new URL(request.url);

  // Step 1: Handle auth handoff callback from the control plane.
  if (url.pathname === "/__wirebeam_auth/callback") {
    const token = url.searchParams.get("token") ?? "";
    const returnTo = safeReturnTo(url.searchParams.get("return_to"));
    if (!token) {
      return renderTunnelError(400, "Invalid Callback", "Missing handoff token.", request);
    }
    const verified = await verifyScopedTunnelJwt(token, "tunnel_handoff", tunnel, env);
    if (!verified) {
      return renderTunnelError(403, "Invalid or Expired Token", "Authentication handoff expired or access was denied.", request);
    }
    const sessionJwt = await signJwt(
      {
        sub: verified.sub,
        scope: "tunnel" as const,
        tunnel_id: tunnel.id,
        network_id: tunnel.network_id,
        tv: verified.tv,
      },
      readJwtSecret(env),
      TUNNEL_SESSION_TTL_SECONDS,
    );
    const headers = new Headers({
      Location: returnTo,
      "Set-Cookie": `${TUNNEL_COOKIE_NAME}=${encodeURIComponent(sessionJwt)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${TUNNEL_SESSION_TTL_SECONDS}`,
      "Cache-Control": "no-store",
    });
    applyTunnelSecurityHeaders(headers, { noReferrer: true, denyFrame: true });
    return new Response(null, { status: 302, headers });
  }

  // Step 2: Private tunnel authentication check.
  let authedUserId: string | null = null;
  let authSource: "cookie" | "bearer" | null = null;
  if (tunnel.access_mode === "private") {
    let candidate = extractCookieToken(request, TUNNEL_COOKIE_NAME);
    if (candidate) {
      authSource = "cookie";
    } else {
      const authHeader = request.headers.get("authorization");
      if (authHeader) {
        const m = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
        if (m?.[1]?.trim()) {
          candidate = m[1].trim();
          authSource = "bearer";
        }
      }
    }
    const verified = candidate ? await verifyScopedTunnelJwt(candidate, "tunnel", tunnel, env) : null;
    if (!verified) {
      const method = request.method.toUpperCase();
      if ((method === "GET" || method === "HEAD") && wantsHtml(request)) {
        const publicBase = getPublicBaseUrl(env);
        const authUrl = new URL(`${publicBase}/v1/tunnels/auth`);
        authUrl.searchParams.set("tunnel_id", tunnel.id);
        authUrl.searchParams.set("return_to", `${url.pathname}${url.search}`);
        if (customHost) authUrl.searchParams.set("host", customHost);
        const redirHeaders = new Headers({
          Location: authUrl.toString(),
          "Cache-Control": "no-store",
        });
        applyTunnelSecurityHeaders(redirHeaders, { noReferrer: true, denyFrame: true });
        return new Response(null, { status: 302, headers: redirHeaders });
      }
      return renderTunnelError(401, "Authentication Required", "Sign in to access this private Wirebeam tunnel.", request);
    }
    // 0.7: Mitigate same-site CSRF from sibling *.wirebeam.app / *.wirebeam.dev tunnels.
    const reqMethod = request.method.toUpperCase();
    if (authSource === "cookie" && reqMethod !== "GET" && reqMethod !== "HEAD" && reqMethod !== "OPTIONS") {
      const secFetchSite = request.headers.get("sec-fetch-site")?.trim().toLowerCase();
      if (secFetchSite === "cross-site" || secFetchSite === "same-site") {
        return renderTunnelError(403, "Forbidden", "Cross-site tunnel request rejected.", request);
      }
      const origin = request.headers.get("origin");
      if (origin) {
        try {
          if (new URL(origin).origin.toLowerCase() !== url.origin.toLowerCase()) {
            return renderTunnelError(403, "Forbidden", "Cross-origin tunnel request rejected.", request);
          }
        } catch {
          return renderTunnelError(403, "Forbidden", "Invalid Origin header.", request);
        }
      } else if (secFetchSite !== "same-origin") {
        return renderTunnelError(403, "Forbidden", "Cross-origin tunnel request rejected.", request);
      }
    }
    authedUserId = verified.sub;
  }

  // Step 3: Hosted edition quota & suspension check (shares monthly relay cap; loaded via lookup JOIN).
  const { edition } = resolveEdition(env);
  if (edition === "hosted") {
    if (tunnel.owner_sub_status === "suspended") {
      return renderTunnelError(403, "Account Suspended", "This tunnel's owner account is suspended.", request);
    }
    const quotaBytes = tunnel.owner_turn_quota_bytes ?? FREE_LIMITS.turn_quota_bytes;
    const usedBytes = Number(tunnel.owner_turn_used_bytes ?? 0);
    if (usedBytes >= quotaBytes) {
      return renderTunnelError(
        429,
        "Monthly Data Cap Reached",
        "Monthly relay & tunnel data cap reached. Direct P2P WireGuard still works normally.",
        request,
      );
    }
  }

  // Step 4: Read and bound request body.
  const rawContentLen = request.headers.get("content-length");
  if (rawContentLen) {
    const parsedLen = Number(rawContentLen);
    if (Number.isFinite(parsedLen) && parsedLen > MAX_TUNNEL_REQUEST_BYTES) {
      return renderTunnelError(413, "Payload Too Large", "Request body exceeds the 10 MB tunnel limit.", request);
    }
  }

  const method = request.method.toUpperCase();
  let bodyBytes = new Uint8Array(0);
  if (method !== "GET" && method !== "HEAD" && request.body) {
    // 0.12: Stream request body with hard byte bound so chunked uploads cannot OOM the Worker.
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > MAX_TUNNEL_REQUEST_BYTES) {
          await reader.cancel().catch(() => {});
          return renderTunnelError(413, "Payload Too Large", "Request body exceeds the 10 MB tunnel limit.", request);
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    if (total > 0) {
      bodyBytes = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        bodyBytes.set(chunk, offset);
        offset += chunk.byteLength;
      }
    }
  }

  // Step 5: Sanitize forwarded headers and proxy through NetworkDO.
  const forwardHeaders = stripHopByHopHeaders(request.headers, {
    stripTunnelCookie: true,
    stripSensitiveIngress: true,
    stripAuthorization: authSource === "bearer",
  });
  forwardHeaders.push(["x-forwarded-proto", "https"]);
  forwardHeaders.push(["x-forwarded-host", url.host]);
  const clientIp = request.headers.get("cf-connecting-ip");
  if (clientIp) {
    forwardHeaders.push(["x-forwarded-for", clientIp]);
  }
  if (authedUserId) {
    forwardHeaders.push(["x-wirebeam-user", authedUserId]);
  }

  const stub = env.NETWORK_DO.getByName(tunnel.do_id);
  // 5.1: Pass raw Uint8Array directly across Worker->DO RPC (no base64 round-trips).
  const proxyRes = await stub.proxyTunnelHttp({
    tunnel_id: tunnel.id,
    node_id: tunnel.node_id,
    target_scheme: tunnel.target_scheme,
    target_host: tunnel.target_host,
    target_port: tunnel.target_port,
    method,
    path: `${url.pathname}${url.search}`,
    headers: forwardHeaders,
    body: bodyBytes,
  });

  if (edition === "hosted" && proxyRes.bytes_tx + proxyRes.bytes_rx > 0) {
    try {
      await recordTurnBytes(env.DB, {
        owner_user_id: tunnel.owner_user_id,
        network_id: tunnel.network_id,
        node_id: tunnel.node_id,
        tx_delta: proxyRes.bytes_tx,
        rx_delta: proxyRes.bytes_rx,
      });
    } catch {
      // Non-fatal metering error should not drop an already-completed response.
    }
  }

  if (!proxyRes.ok) {
    const title =
      proxyRes.status === 504
        ? "Gateway Timeout"
        : proxyRes.status === 429
          ? "Too Many Requests"
          : proxyRes.status === 503
            ? "Service Unavailable"
            : proxyRes.status === 413
              ? "Payload Too Large"
              : "Bad Gateway";
    return renderTunnelError(
      proxyRes.status || 502,
      title,
      proxyRes.error || "Unable to reach the target device.",
      request,
    );
  }

  const resHeaders = new Headers();
  for (const [k, v] of stripHopByHopHeaders(proxyRes.headers)) {
    try {
      if (k.toLowerCase() === "set-cookie") {
        const sanitized = sanitizeUpstreamSetCookie(v);
        if (sanitized) resHeaders.append(k, sanitized);
        continue;
      }
      resHeaders.append(k, v);
    } catch {
      // Skip invalid header names/values from upstream.
    }
  }
  applyTunnelSecurityHeaders(resHeaders);

  const noBodyStatus = proxyRes.status === 204 || proxyRes.status === 304 || method === "HEAD";
  if (noBodyStatus) {
    return new Response(null, { status: proxyRes.status, headers: resHeaders });
  }

  let responseBody = proxyRes.body;
  if (edition === "hosted" && tunnel.access_mode === "public" && !customHost) {
    resHeaders.set("X-Powered-By", "Wirebeam");
    const quotaBytes = tunnel.owner_turn_quota_bytes ?? FREE_LIMITS.turn_quota_bytes;
    const isFreeTier = quotaBytes <= FREE_LIMITS.turn_quota_bytes;
    const contentType = (resHeaders.get("content-type") ?? "").toLowerCase();
    if (
      isFreeTier &&
      method === "GET" &&
      proxyRes.status >= 200 &&
      proxyRes.status < 300 &&
      !resHeaders.has("content-encoding") &&
      contentType.startsWith("text/html")
    ) {
      try {
        const html = new TextDecoder().decode(proxyRes.body);
        const closeIdx = html.toLowerCase().lastIndexOf("</body>");
        if (closeIdx !== -1) {
          const badge = `<a href="https://wirebeam.io/?ref=tunnel&amp;utm_source=tunnel_badge" target="_blank" rel="noopener noreferrer" style="position:fixed;right:14px;bottom:14px;z-index:2147483647;display:inline-flex;align-items:center;gap:6px;padding:6px 11px;border-radius:999px;background:rgba(15,23,42,.92);color:#e2e8f0;border:1px solid rgba(148,163,184,.28);font:600 12px/1 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;text-decoration:none;box-shadow:0 6px 20px rgba(0,0,0,.28);backdrop-filter:blur(8px);"><span style="color:#60a5fa;">&#9889;</span><span>Wirebeam Tunnel</span></a>`;
          responseBody = new TextEncoder().encode(
            `${html.slice(0, closeIdx)}${badge}${html.slice(closeIdx)}`,
          );
        }
      } catch {
        // Leave original bytes untouched if decoding fails.
      }
    }
  }
  return new Response(responseBody, { status: proxyRes.status, headers: resHeaders });
}
