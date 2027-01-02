import { authenticateRequest, extractCookieToken, isUserSuspended, readJwtSecret } from "./auth";
import { resolveEdition } from "./edition";
import { signJwt, verifyJwt } from "./crypto";
import { getMonthlyTurnUsage, recordTurnBytes } from "./turn";
import {
  FREE_LIMITS,
  type AuthClaims,
  type SubscriptionRecord,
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
  created_by: string;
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
    created_by: string;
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
    .toLowerCase();
  if (
    h === root ||
    h === `www.${root}` ||
    h === `app.${root}` ||
    h === `api.${root}` ||
    h === `dev.${root}` ||
    h === `ai.${root}`
  ) {
    return true;
  }
  const pubBase = ((env as unknown as Record<string, unknown>).PUBLIC_BASE_URL as string | undefined) ?? "";
  if (pubBase) {
    try {
      if (h === new URL(pubBase).hostname.toLowerCase()) return true;
    } catch {
      // Ignore malformed PUBLIC_BASE_URL.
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
  if (/[\r\n\0]/.test(raw)) return "/";
  return raw;
}

export function stripTunnelAuthCookie(cookieHeader: string): string {
  const parts = cookieHeader
    .split(";")
    .map((p) => p.trim())
    .filter((p) => p.length > 0 && !p.startsWith(`${TUNNEL_COOKIE_NAME}=`));
  return parts.join("; ");
}

export function stripHopByHopHeaders(
  headers: Headers | ReadonlyArray<readonly string[]>,
  opts?: { stripTunnelCookie?: boolean; stripSensitiveIngress?: boolean },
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
    if (opts?.stripSensitiveIngress && (lower === "x-wirebeam-user" || lower === "cf-connecting-ip" || lower === "cf-ray")) {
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

function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.byteLength));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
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
    claims = await verifyJwt<AuthClaims>(token, readJwtSecret(env));
  } catch {
    return null;
  }
  if (!claims || claims.scope !== expectedScope) return null;
  if (claims.tunnel_id !== tunnel.id || claims.network_id !== tunnel.network_id) return null;
  if (typeof claims.sub !== "string" || !claims.sub) return null;
  if (typeof claims.tv === "number") {
    const userRow = await env.DB.prepare("SELECT token_version FROM users WHERE id = ?")
      .bind(claims.sub)
      .first<{ token_version: number }>();
    if (!userRow || userRow.token_version !== claims.tv) return null;
  }
  if (await isUserSuspended(env.DB, claims.sub)) return null;
  const isMember = await isUserMemberOfNetwork(env.DB, tunnel.network_id, tunnel.owner_user_id, claims.sub);
  if (!isMember) return null;
  return claims;
}

function wantsHtml(request: Request): boolean {
  const accept = request.headers.get("accept") ?? "";
  return accept.includes("text/html");
}

function renderTunnelError(status: number, title: string, message: string, request: Request): Response {
  if (wantsHtml(request)) {
    const escapeHtml = (s: string) =>
      s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
    return new Response(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)} — Wirebeam Tunnel</title><style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0b1020;color:#e5e7eb;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px}.card{max-width:460px;background:#111827;border:1px solid #1f2937;border-radius:14px;padding:28px}.code{color:#60a5fa;font-size:13px;font-weight:600;letter-spacing:.04em;text-transform:uppercase}h1{font-size:20px;margin:8px 0 10px}p{color:#9ca3af;font-size:14px;line-height:1.5;margin:0}</style></head><body><div class="card"><div class="code">HTTP ${status}</div><h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p></div></body></html>`,
      {
        status,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "x-content-type-options": "nosniff",
          "cache-control": "no-store",
        },
      },
    );
  }
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "x-content-type-options": "nosniff",
      "cache-control": "no-store",
    },
  });
}

async function lookupTunnelBySlug(db: D1Database, slug: string, domain: string): Promise<TunnelJoinedRow | null> {
  const normSlug = slug.toLowerCase();
  const normDomain = domain.toLowerCase();
  return db
    .prepare(
      `SELECT t.*, n.owner_user_id, n.do_id, n.cidr_prefix
       FROM tunnels t
       JOIN networks n ON n.id = t.network_id
       WHERE t.slug = ? AND (t.domain = ? OR t.domain = '')
       ORDER BY CASE WHEN t.domain = ? THEN 0 ELSE 1 END
       LIMIT 1`,
    )
    .bind(normSlug, normDomain, normDomain)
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
      return Response.redirect(loginUrl, 302);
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
  return Response.redirect(callbackUrl.toString(), 302);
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
    `SELECT t.*, n.owner_user_id, n.do_id, n.cidr_prefix
     FROM tunnels t
     JOIN networks n ON n.id = t.network_id
     WHERE t.custom_hostname = ?
     LIMIT 1`,
  )
    .bind(hostname)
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
    return new Response(null, { status: 302, headers });
  }

  // Step 2: Private tunnel authentication check.
  let authedUserId: string | null = null;
  if (tunnel.access_mode === "private") {
    let candidate = extractCookieToken(request, TUNNEL_COOKIE_NAME);
    if (!candidate) {
      const authHeader = request.headers.get("authorization");
      if (authHeader) {
        const m = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
        if (m?.[1]?.trim()) candidate = m[1].trim();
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
        return Response.redirect(authUrl.toString(), 302);
      }
      return renderTunnelError(401, "Authentication Required", "Sign in to access this private Wirebeam tunnel.", request);
    }
    authedUserId = verified.sub;
  }

  // Step 3: Hosted edition quota & suspension check (shares monthly relay cap).
  const { edition } = resolveEdition(env);
  if (edition === "hosted") {
    const sub = await env.DB.prepare("SELECT * FROM subscriptions WHERE user_id = ?")
      .bind(tunnel.owner_user_id)
      .first<SubscriptionRecord>();
    if (sub?.status === "suspended") {
      return renderTunnelError(403, "Account Suspended", "This tunnel's owner account is suspended.", request);
    }
    const quotaBytes = sub?.turn_quota_bytes ?? FREE_LIMITS.turn_quota_bytes;
    const usage = await getMonthlyTurnUsage(env.DB, tunnel.owner_user_id);
    if (usage.estimated_bytes >= quotaBytes) {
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
    const buf = new Uint8Array(await request.arrayBuffer());
    if (buf.byteLength > MAX_TUNNEL_REQUEST_BYTES) {
      return renderTunnelError(413, "Payload Too Large", "Request body exceeds the 10 MB tunnel limit.", request);
    }
    bodyBytes = buf;
  }

  // Step 5: Sanitize forwarded headers and proxy through NetworkDO.
  const forwardHeaders = stripHopByHopHeaders(request.headers, {
    stripTunnelCookie: true,
    stripSensitiveIngress: true,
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
  const proxyRes = await stub.proxyTunnelHttp({
    tunnel_id: tunnel.id,
    node_id: tunnel.node_id,
    target_scheme: tunnel.target_scheme,
    target_host: tunnel.target_host,
    target_port: tunnel.target_port,
    method,
    path: `${url.pathname}${url.search}`,
    headers: forwardHeaders,
    body_b64: bytesToBase64(bodyBytes),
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
    return renderTunnelError(
      proxyRes.status || 502,
      proxyRes.status === 504 ? "Gateway Timeout" : "Bad Gateway",
      proxyRes.error || "Unable to reach the target device.",
      request,
    );
  }

  const resHeaders = new Headers();
  for (const [k, v] of stripHopByHopHeaders(proxyRes.headers)) {
    try {
      resHeaders.append(k, v);
    } catch {
      // Skip invalid header names/values from upstream.
    }
  }
  if (!resHeaders.has("x-content-type-options")) {
    resHeaders.set("x-content-type-options", "nosniff");
  }

  const noBodyStatus = proxyRes.status === 204 || proxyRes.status === 304 || method === "HEAD";
  if (noBodyStatus) {
    return new Response(null, { status: proxyRes.status, headers: resHeaders });
  }
  const respBytes = base64ToBytes(proxyRes.body_b64);
  return new Response(respBytes, { status: proxyRes.status, headers: resHeaders });
}
