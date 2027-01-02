import { WorkerEntrypoint } from "cloudflare:workers";
import { Hono, type Context } from "hono";
import { z } from "zod";
import {
  ALL_ALERT_EVENTS,
  deliverNetworkAlert,
  dispatchNetworkAlert,
  validateAlertWebhookUrl,
} from "./alerts";
import {
  extractCountry,
  extractHost,
  recordAnalyticsEvent,
  sanitizePath,
  sanitizeReferrerHost,
  sanitizeToken,
} from "./analytics";
import {
  AccountSuspendedError,
  CsrfOriginError,
  USERNAME_REGEX,
  authenticateRequest,
  consumeAuthKeyById,
  consumeMagicLink,
  consumeMagicLinkByCode,
  createAuthKey,
  createMagicLink,
  ensureUserWithFreeSubscription,
  formatUserLabel,
  isUserSuspended,
  lookupAuthKey,
  mintDeviceJwt,
  mintStreamTicket,
  mintUserJwt,
  normalizeUsername,
  readJwtSecret,
  readJwtSecrets,
  refundAuthKeyById,
  verifyCookieCsrf,
  verifyTurnstileIfConfigured,
} from "./auth";
import { resolveEdition } from "./edition";
import {
  randomId,
  randomToken,
  sha256Hex,
  verifyJwt,
} from "./crypto";
import { renderLoginEmail, sendEmailIfConfigured } from "./email";
import {
  acceptNetworkInvite,
  createNetworkInvite,
  listNetworkMembersAndInvites,
} from "./teams";
import { currentMonthKey, getMonthlyTurnUsage, mintTurnCredentials } from "./turn";
import {
  composeNetworkTunnelSlug,
  getNetworkTunnelSuffix,
  getTunnelBaseDomain,
  getTunnelBaseDomains,
  handleCustomDomainTunnelIngress,
  handleTunnelAuthHandoff,
  handleTunnelIngress,
  matchTunnelHost,
  rowToTunnel,
  validateTunnelTargetHost,
} from "./tunnels";
import {
  FREE_LIMITS,
  type AlertEventType,
  type AuthClaims,
  type NetworkAlertsConfig,
  type NodeRecord,
  type SubscriptionRecord,
  type TunnelAccessMode,
  type TunnelDnsStatus,
  type TunnelScheme,
} from "./types";

function safeExecutionCtx(c: { executionCtx: { waitUntil(promise: Promise<unknown>): void } }): { waitUntil(promise: Promise<unknown>): void } | undefined {
  try {
    return c.executionCtx;
  } catch {
    return undefined;
  }
}

export { NetworkDO } from "./network-do";

/** Optional Service Binding forwarder to private wirebeam-cloud Worker (returns 404 when self-hosted). */
function getCloudProBinding(env: Env): Fetcher | undefined {
  return (env as unknown as { CLOUD_PRO?: Fetcher }).CLOUD_PRO;
}

function normalizeProPathForGuard(rawUrl: string): string | null {
  let decoded: string;
  try {
    decoded = new URL(rawUrl).pathname;
  } catch {
    return null;
  }
  for (let i = 0; i < 5; i++) {
    let next: string;
    try {
      next = decodeURIComponent(decoded);
    } catch {
      return null;
    }
    if (next === decoded) break;
    decoded = next;
  }
  // Reject paths that still contain decodable percent sequences after 5 passes.
  if (/%[0-9a-f]{2}/i.test(decoded)) {
    try {
      if (decodeURIComponent(decoded) !== decoded) return null;
    } catch {
      return null;
    }
  }
  if (decoded.includes("\0")) return null;
  const rawSegments = decoded.replace(/\\/g, "/").replace(/\/+/g, "/").split("/");
  const resolved: string[] = [];
  for (const seg of rawSegments) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      resolved.pop();
      continue;
    }
    resolved.push(seg.split(";")[0]!.toLowerCase());
  }
  return "/" + resolved.join("/");
}

async function forwardToCloudPro(c: Context<AppEnv>): Promise<Response> {
  // Block any /pro/internal/* (or normalized /internal/) path from public forwarding.
  const normalizedPath = normalizeProPathForGuard(c.req.url);
  if (
    normalizedPath === null ||
    normalizedPath.includes("/internal/") ||
    normalizedPath.endsWith("/internal")
  ) {
    return c.json({ error: "Not found." }, 404);
  }
  const pro = getCloudProBinding(c.env);
  if (!pro) {
    return c.json({ error: "This feature requires Wirebeam Cloud Pro." }, 404);
  }
  return pro.fetch(c.req.raw);
}

type AppEnv = { Bindings: Env; Variables: { requestId: string } };

type NetworkRow = {
  id: string;
  owner_user_id: string;
  name: string;
  dns_suffix: string;
  magic_dns_enabled?: number;
  cidr_prefix: string;
  do_id: string;
  created_at: number;
};

const app = new Hono<AppEnv>();

function jsonLog(level: "info" | "warn" | "error", event: string, fields: Record<string, unknown>): void {
  const line = JSON.stringify({ level, event, ts: new Date().toISOString(), ...fields });
  if (level === "error") console.error(line);
  else if (level === "warn") console.warn(line);
  else console.log(line);
}

function setNoStore(c: Context<AppEnv>): void {
  c.header("Cache-Control", "no-store");
  c.header("Pragma", "no-cache");
}

function rateLimit429(c: Context<AppEnv>, message: string, retryAfterSec = 60): Response {
  c.header("Retry-After", String(retryAfterSec));
  return c.json({ error: message }, 429);
}

async function auditLog(
  c: Context<AppEnv>,
  entry: {
    network_id: string;
    actor_user_id?: string | null;
    actor_node_id?: string | null;
    action: string;
    target_type?: string | null;
    target_id?: string | null;
    metadata?: Record<string, unknown>;
    outcome?: "success" | "failure" | "denied";
  },
): Promise<void> {
  try {
    const actorIp = c.req.header("cf-connecting-ip") ?? null;
    const uaRaw = c.req.header("user-agent") ?? null;
    const userAgent = uaRaw ? uaRaw.slice(0, 256) : null;
    const requestId = c.get("requestId") || null;
    await c.env.DB.prepare(
      `INSERT INTO audit_logs (
         id, network_id, actor_user_id, actor_node_id, action, target_type, target_id,
         metadata_json, actor_ip, user_agent, request_id, outcome, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        randomId("aud"),
        entry.network_id,
        entry.actor_user_id ?? null,
        entry.actor_node_id ?? null,
        entry.action,
        entry.target_type ?? null,
        entry.target_id ?? null,
        JSON.stringify(entry.metadata ?? {}),
        actorIp,
        userAgent,
        requestId,
        entry.outcome ?? "success",
        Date.now(),
      )
      .run();
  } catch (err) {
    jsonLog("error", "audit.insert_failed", {
      action: entry.action,
      network_id: entry.network_id,
      error: err instanceof Error ? err.message : "unknown_error",
    });
  }
}

const WS_ALLOWED_FORWARD_HEADERS = [
  "upgrade",
  "connection",
  "sec-websocket-key",
  "sec-websocket-version",
  "sec-websocket-protocol",
  "sec-websocket-extensions",
  "origin",
  "host",
] as const;

function buildWsForwardHeaders(raw: Headers): Headers {
  const fresh = new Headers();
  for (const name of WS_ALLOWED_FORWARD_HEADERS) {
    const val = raw.get(name);
    if (val !== null) fresh.set(name, val);
  }
  return fresh;
}

async function cleanupTunnelDnsRecords(
  env: Env,
  network: { id: string; do_id: string },
  records: Array<{ cf_zone_id?: string | null; cf_dns_record_id?: string | null }>,
): Promise<void> {
  const cloudPro = getCloudProBinding(env);
  if (!cloudPro) return;
  const endpoint = `${publicBaseUrl(env, "https://app.wirebeam.io")}/pro/internal/cleanup-tunnel-dns`;
  const targets = records.filter((r) => Boolean(r.cf_zone_id && r.cf_dns_record_id));
  if (targets.length === 0) return;
  const results = await Promise.allSettled(
    targets.map((r) =>
      cloudPro.fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          network_id: network.id,
          do_id: network.do_id,
          cf_zone_id: r.cf_zone_id,
          cf_dns_record_id: r.cf_dns_record_id,
        }),
      }),
    ),
  );
  results.forEach((res, idx) => {
    const target = targets[idx]!;
    if (res.status === "rejected") {
      jsonLog("error", "tunnel.dns_cleanup_failed", {
        network_id: network.id,
        cf_zone_id: target.cf_zone_id,
        cf_dns_record_id: target.cf_dns_record_id,
        error: res.reason instanceof Error ? res.reason.message : String(res.reason),
      });
    } else if (!res.value.ok) {
      jsonLog("error", "tunnel.dns_cleanup_failed", {
        network_id: network.id,
        cf_zone_id: target.cf_zone_id,
        cf_dns_record_id: target.cf_dns_record_id,
        status: res.value.status,
      });
    }
  });
}

function csvEscapeCell(val: unknown): string {
  let s = val === null || val === undefined ? "" : String(val);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  return `"${s.replace(/"/g, '""')}"`;
}

// SC-03 / SC-15: Centralized error handling for suspended accounts and CSRF origin rejections.
app.onError((err, c) => {
  if (err instanceof AccountSuspendedError) {
    return c.json({ error: "Account suspended." }, 403);
  }
  if (err instanceof CsrfOriginError) {
    return c.json({ error: "Cross-origin request rejected." }, 403);
  }
  jsonLog("error", "http.unhandled_error", {
    request_id: c.get("requestId") || null,
    method: c.req.method,
    path: c.req.path,
    error_name: err instanceof Error ? err.name : "Error",
    error_message: err instanceof Error ? err.message : "unknown_error",
  });
  return c.json({ error: "Internal server error." }, 500);
});

const HOSTED_WIREBEAM_HOSTS = new Set(["wirebeam.io", "www.wirebeam.io", "app.wirebeam.io", "dev.wirebeam.io"]);

// Security headers & request correlation ID across all Worker responses
app.use("*", async (c, next) => {
  const requestId = c.req.header("cf-ray") ?? crypto.randomUUID();
  c.set("requestId", requestId);
  await next();
  c.header("X-Request-Id", requestId);
  let isHosted = false;
  try {
    isHosted = HOSTED_WIREBEAM_HOSTS.has(new URL(c.req.url).hostname.toLowerCase());
  } catch {
    isHosted = false;
  }
  const scriptSrc = isHosted
    ? "script-src 'self' https://challenges.cloudflare.com https://static.cloudflareinsights.com"
    : "script-src 'self' https://challenges.cloudflare.com";
  const frameSrc = "frame-src https://challenges.cloudflare.com";
  c.header("X-Content-Type-Options", "nosniff");
  c.header("X-Frame-Options", "DENY");
  if (!c.res.headers.has("Referrer-Policy")) {
    c.header("Referrer-Policy", "strict-origin-when-cross-origin");
  }
  c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  c.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  const connectSrc = c.req.path === "/oauth/authorize"
    ? "connect-src 'self' wss: https: http://127.0.0.1:41823 http://localhost:41823"
    : "connect-src 'self' wss: https:";
  c.header(
    "Content-Security-Policy",
    `default-src 'self'; ${scriptSrc}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; ${connectSrc}; ${frameSrc}; frame-ancestors 'none'; base-uri 'self'`,
  );
});

// Rate limit auth and enrollment endpoints when AUTH_LIMITER binding is present
app.use("/v1/auth/*", async (c, next) => {
  const limiter = (c.env as unknown as { AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> } }).AUTH_LIMITER;
  if (limiter && typeof limiter.limit === "function") {
    const ip = c.req.header("cf-connecting-ip") ?? "local";
    const res = await limiter.limit({ key: `auth:${ip}` });
    if (!res.success) {
      return rateLimit429(c, "Too many auth requests. Please try again in a minute.");
    }
  }
  await next();
});

app.use("/auth/callback", async (c, next) => {
  if (c.req.method === "POST") {
    const limiter = (c.env as unknown as { AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> } }).AUTH_LIMITER;
    if (limiter && typeof limiter.limit === "function") {
      const ip = c.req.header("cf-connecting-ip") ?? "local";
      const res = await limiter.limit({ key: `auth:${ip}` });
      if (!res.success) {
        c.header("Retry-After", "60");
        return c.text("Too many auth requests. Please try again in a minute.", 429);
      }
    }
  }
  await next();
});

// QC-15: Rate-limit invite acceptance endpoints when AUTH_LIMITER binding is present.
app.use("/v1/invites/accept", async (c, next) => {
  if (c.req.method === "POST") {
    const limiter = (c.env as unknown as { AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> } }).AUTH_LIMITER;
    if (limiter && typeof limiter.limit === "function") {
      const ip = c.req.header("cf-connecting-ip") ?? "local";
      const res = await limiter.limit({ key: `invite:${ip}` });
      if (!res.success) {
        return rateLimit429(c, "Too many invite requests. Please try again in a minute.");
      }
    }
  }
  await next();
});

app.use("/invites/accept", async (c, next) => {
  if (c.req.method === "POST") {
    const limiter = (c.env as unknown as { AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> } }).AUTH_LIMITER;
    if (limiter && typeof limiter.limit === "function") {
      const ip = c.req.header("cf-connecting-ip") ?? "local";
      const res = await limiter.limit({ key: `invite:${ip}` });
      if (!res.success) {
        c.header("Retry-After", "60");
        return c.text("Too many invite requests. Please try again in a minute.", 429);
      }
    }
  }
  await next();
});

app.use("/v1/networks/:networkId/nodes", async (c, next) => {
  // 0.9: Always rate-limit requests containing auth_key (even with Authorization/Cookie headers),
  // as well as unauthenticated requests.
  if (c.req.method === "POST") {
    let hasAuthKey = false;
    try {
      const cloned = await c.req.raw.clone().json() as { auth_key?: unknown } | null;
      hasAuthKey = typeof cloned?.auth_key === "string" && cloned.auth_key.length > 0;
    } catch {
      hasAuthKey = false;
    }
    if (hasAuthKey || (!c.req.header("authorization") && !c.req.header("cookie"))) {
      const limiter = (c.env as unknown as { AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> } }).AUTH_LIMITER;
      if (limiter && typeof limiter.limit === "function") {
        const ip = c.req.header("cf-connecting-ip") ?? "local";
        const res = await limiter.limit({ key: `enroll:${ip}` });
        if (!res.success) {
          return rateLimit429(c, "Too many enrollment requests. Please try again in a minute.");
        }
      }
    }
  }
  await next();
});

const emptyToUndefined = (val: unknown) =>
  typeof val === "string" && val.trim() === "" ? undefined : val;

const createInviteSchema = z
  .object({
    email: z.preprocess(emptyToUndefined, z.string().trim().email().optional()),
    username: z.preprocess(
      emptyToUndefined,
      z
        .string()
        .trim()
        .transform(normalizeUsername)
        .pipe(
          z
            .string()
            .regex(USERNAME_REGEX, "Username must be 2–32 characters (letters, numbers, ., _, -)."),
        )
        .optional(),
    ),
    display_name: z.preprocess(emptyToUndefined, z.string().trim().max(80).optional()),
    role: z.enum(["admin", "member"]).default("member"),
  })
  .refine((d) => Boolean(d.email) !== Boolean(d.username), {
    message: "Provide either an email address or a username (not both).",
  });

const acceptInviteSchema = z.object({
  token: z.string().min(10).max(256),
});

const patchMemberRoleSchema = z.object({
  role: z.enum(["admin", "member"]),
});

const createTunnelSchema = z.object({
  node_id: z.string().min(1).max(128).optional(),
  slug: z.string().min(1).max(63).optional(),
  domain: z.string().min(3).max(128).optional(),
  label: z.string().max(64).optional(),
  target_host: z.string().max(64).optional(),
  target_port: z.number().int().min(1).max(65535),
  target_scheme: z.enum(["http", "https"]).default("http"),
  access_mode: z.enum(["private", "public"]).default("private"),
  enabled: z.boolean().optional(),
});

const patchTunnelSchema = z.object({
  label: z.string().max(64).optional(),
  target_host: z.string().max(64).optional(),
  target_port: z.number().int().min(1).max(65535).optional(),
  target_scheme: z.enum(["http", "https"]).optional(),
  access_mode: z.enum(["private", "public"]).optional(),
  enabled: z.boolean().optional(),
});

type TunnelDbRow = {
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
};

const policySchema = z.object({
  default_action: z.enum(["allow", "deny"]),
});

const devLoginSchema = z.object({
  email: z.string().email(),
  display_name: z.string().min(1).max(80).optional(),
});

const magicLinkSchema = z.object({
  email: z.string().email(),
  turnstile_token: z.string().optional(),
});

const verifyMagicSchema = z.union([
  z.object({ token: z.string().min(10).max(256) }),
  z.object({ email: z.string().email(), code: z.string().min(6).max(8) }),
]);

function isValidMeshCidr(cidr: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr);
  if (!m) return false;
  const o1 = Number(m[1]);
  const o2 = Number(m[2]);
  const o3 = Number(m[3]);
  const o4 = Number(m[4]);
  const mask = Number(m[5]);
  if ([o1, o2, o3, o4].some((n) => n < 0 || n > 255)) return false;
  if (mask < 16 || mask > 24) return false;
  const isRfc1918 =
    o1 === 10 || (o1 === 172 && o2 >= 16 && o2 <= 31) || (o1 === 192 && o2 === 168);
  const isCgnat = o1 === 100 && o2 >= 64 && o2 <= 127;
  return isRfc1918 || isCgnat;
}

function parseCidrRange(cidr: string): { start: number; end: number } | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr.trim());
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  const mask = Number(m[5]);
  if (parts.some((n) => n < 0 || n > 255) || mask < 8 || mask > 32) return null;
  const raw = (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
  const size = 2 ** (32 - mask);
  const maskInt = (0xffffffff << (32 - mask)) >>> 0;
  const start = (raw & maskInt) >>> 0;
  return { start, end: (start + size - 1) >>> 0 };
}

function findOverlappingNetworkCidr(
  networks: Array<{ id: string; name: string; cidr_prefix: string }>,
  candidateCidr: string,
): { id: string; name: string; cidr_prefix: string } | null {
  const cand = parseCidrRange(candidateCidr);
  if (!cand) return null;
  for (const net of networks) {
    const existing = parseCidrRange(net.cidr_prefix);
    if (existing && cand.start <= existing.end && existing.start <= cand.end) {
      return net;
    }
  }
  return null;
}

function indexToMeshCidr(index: number): string | null {
  if (!Number.isInteger(index) || index < 0) return null;
  // Indices 0..255 -> 10.13.0.0/24 .. 10.13.255.0/24
  if (index < 256) return `10.13.${index}.0/24`;
  // Indices 256..16638 -> 100.64.1.0/24 .. 100.127.255.0/24 (skip 100.64.0.0/24)
  const offset = index - 255;
  const o2 = 64 + Math.floor(offset / 256);
  const o3 = offset % 256;
  if (o2 > 127) return null;
  return `100.${o2}.${o3}.0/24`;
}

function safeParseTagsJson(raw: unknown): string[] {
  if (typeof raw !== "string") return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((t): t is string => typeof t === "string") : [];
  } catch {
    return [];
  }
}

async function listAllNodes(stub: DurableObjectStub<import("./network-do").NetworkDO>): Promise<NodeRecord[]> {
  const PAGE_SIZE = 5000;
  const MAX_PAGES = 100;
  const all: NodeRecord[] = [];
  for (let page = 0; page < MAX_PAGES; page++) {
    const batch = await stub.listNodes({ limit: PAGE_SIZE, offset: page * PAGE_SIZE });
    all.push(...batch);
    if (batch.length < PAGE_SIZE) break;
  }
  return all;
}

async function allocateUniqueMeshCidr(db: D1Database, networkId: string): Promise<string> {
  const now = Date.now();
  await db
    .prepare("INSERT OR IGNORE INTO cidr_counter (id, next_index) VALUES (1, 0)")
    .run();
  // Load existing non-/24 supernets so auto-allocated /24s never overlap legacy /16../23 networks.
  const supernetRows = await db
    .prepare(
      `SELECT cidr_prefix FROM networks WHERE cidr_prefix NOT LIKE '%/24'
       UNION
       SELECT cidr_prefix FROM cidr_allocations WHERE cidr_prefix NOT LIKE '%/24'`,
    )
    .all<{ cidr_prefix: string }>();
  const supernets = (supernetRows.results ?? []).map((r, i) => ({
    id: `supernet_${i}`,
    name: r.cidr_prefix,
    cidr_prefix: r.cidr_prefix,
  }));

  for (let attempt = 0; attempt < 64; attempt++) {
    const row = await db
      .prepare(
        "UPDATE cidr_counter SET next_index = next_index + 1 WHERE id = 1 RETURNING next_index - 1 AS idx",
      )
      .first<{ idx: number }>();
    if (!row || typeof row.idx !== "number") break;
    let idx = row.idx;
    let candidate = indexToMeshCidr(idx);
    if (!candidate) {
      throw new Error("Mesh CIDR allocation pool exhausted.");
    }
    if (supernets.length > 0 && findOverlappingNetworkCidr(supernets, candidate)) {
      let skipped = false;
      while (candidate && findOverlappingNetworkCidr(supernets, candidate)) {
        idx += 1;
        candidate = indexToMeshCidr(idx);
        skipped = true;
      }
      if (!candidate) {
        throw new Error("Mesh CIDR allocation pool exhausted.");
      }
      if (skipped) {
        await db
          .prepare("UPDATE cidr_counter SET next_index = MAX(next_index, ?) WHERE id = 1")
          .bind(idx + 1)
          .run();
      }
    }
    const inserted = await db
      .prepare(
        "INSERT OR IGNORE INTO cidr_allocations (cidr_prefix, network_id, created_at) VALUES (?, ?, ?)",
      )
      .bind(candidate, networkId, now)
      .run();
    if (inserted.meta.changes > 0) {
      return candidate;
    }
  }
  throw new Error("Unable to allocate a unique mesh CIDR subnet.");
}

function networkSlug(name: string): string {
  return (
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 24) || "mesh"
  );
}

const RESERVED_HOSTED_DNS_LABELS = new Set(["ai", "app", "api", "dev", "www", "mail", "admin", "staging"]);

function isAllowedHostedDnsSuffix(suffix: string, env: Env): boolean {
  const root = rootDomain(env).toLowerCase();
  const allowedPrivate = [".internal", ".lan", ".mesh", ".home.arpa"];
  const lower = suffix.toLowerCase();
  if (lower.endsWith(`.${root}`)) {
    const prefix = lower.slice(0, -(root.length + 1));
    const labels = prefix.split(".");
    const topLabel = labels[labels.length - 1] ?? "";
    if (!topLabel || RESERVED_HOSTED_DNS_LABELS.has(topLabel)) return false;
    return true;
  }
  return allowedPrivate.some((p) => lower.endsWith(p));
}

function escapeHtmlAttr(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch] ?? ch);
}

const createNetworkSchema = z.object({
  name: z.string().min(1).max(64),
  dns_suffix: z
    .string()
    .regex(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/)
    .max(253)
    .optional(),
  cidr_prefix: z
    .string()
    .refine(isValidMeshCidr, {
      message: "cidr_prefix must be an RFC 1918 or CGNAT (100.64.0.0/10) subnet with mask /16 to /24.",
    })
    .optional(),
});

const updateNetworkSchema = z.object({
  name: z.string().trim().min(1).max(64),
  update_dns_suffix: z.boolean().optional(),
});

const moveNodeSchema = z.object({
  target_network_id: z.string().min(1),
});

const updateDnsSchema = z.object({
  dns_suffix: z
    .string()
    .regex(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/)
    .max(253)
    .optional(),
  magic_dns_enabled: z.boolean().optional(),
  beam_dns_enabled: z.boolean().optional(),
});

const createAuthKeySchema = z.object({
  label: z.string().min(1).max(64),
  ephemeral: z.boolean().optional(),
  pre_approved: z.boolean().optional(),
  is_exit_node: z.boolean().optional(),
  tags: z.array(z.string().min(1).max(32)).optional(),
  expires_in_seconds: z.number().int().positive().max(60 * 60 * 24 * 365).optional(),
  max_uses: z.number().int().positive().max(10_000).optional(),
});

const upsertEgressRouteSchema = z.object({
  id: z.string().min(1).max(64).optional(),
  cidr: z.string().min(7).max(32),
  exit_node_id: z.string().min(1).max(64),
  label: z.string().max(64).optional(),
  src_tag: z.string().min(1).max(32).default("*"),
  enabled: z.boolean().optional(),
});

const registerNodeSchema = z.object({
  name: z.string().regex(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/),
  wg_public_key: z.string().regex(/^[A-Za-z0-9+/]{43}=$/, "Invalid Curve25519 WireGuard public key."),
  tags: z.array(z.string().min(1).max(32)).max(16).optional(),
  endpoints: z.array(z.string().max(128)).max(16).optional(),
  is_exit_node: z.boolean().optional(),
  ephemeral: z.boolean().optional(),
  client_version: z.string().max(32).optional(),
  os: z.string().max(32).optional(),
  auth_key: z.string().optional(),
});

const patchNodeSchema = z.object({
  name: z
    .string()
    .regex(/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/)
    .optional(),
  approved: z.boolean().optional(),
  is_exit_node: z.boolean().optional(),
  tags: z.array(z.string().min(1).max(32)).max(16).optional(),
  disable_key_expiry: z.boolean().optional(),
  renew_key_days: z.number().int().min(1).max(3650).optional(),
});

const bulkNodesSchema = z.object({
  node_ids: z.array(z.string().min(1).max(128)).min(1).max(500),
  action: z.enum([
    "approve",
    "revoke",
    "tag_add",
    "tag_remove",
    "tag_replace",
    "extend_key",
    "disable_key_expiry",
    "delete",
  ]),
  tags: z.array(z.string().min(1).max(32)).max(16).optional(),
  renew_key_days: z.number().int().min(1).max(3650).optional(),
});

const upsertRuleSchema = z.object({
  id: z.string().min(1).max(64).optional(),
  description: z.string().min(1).max(200),
  src_tag: z.string().min(1).max(32),
  dst_tag: z.string().min(1).max(32),
  protocol: z.enum(["any", "tcp", "udp", "icmp"]),
  port_range: z.string().min(1).max(32).default("*"),
  action: z.enum(["allow", "deny"]),
  enabled: z.boolean().optional(),
  priority: z.number().int().min(1).max(10_000).optional(),
});

const applyRulesBatchSchema = z.object({
  rules: z.array(upsertRuleSchema).min(1).max(50),
});

const turnCredsSchema = z.object({
  reason: z.enum(["symmetric_nat", "handshake_timeout"]).optional(),
  peer_id: z.string().optional(),
});

function rootDomain(env: Env): string {
  const val = (env as unknown as Record<string, unknown>).DNS_ROOT_DOMAIN;
  return typeof val === "string" && val.length > 0 ? val : "wirebeam.io";
}

function encodeJoinToken(payload: { u: string; n: string; k: string }): string {
  const bytes = new TextEncoder().encode(JSON.stringify(payload));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  const b64url = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `wb_join_${b64url}`;
}

function publicBaseUrl(env: Env, fallbackOrigin: string): string {
  const val = (env as unknown as Record<string, unknown>).PUBLIC_BASE_URL;
  return (typeof val === "string" && val.length > 0 ? val : fallbackOrigin).replace(/\/+$/, "");
}

async function requireNetworkMember(
  db: D1Database,
  networkId: string,
  userId: string,
): Promise<{ network: NetworkRow; role: string } | null> {
  const row = await db
    .prepare(
      `SELECT n.*, m.role
       FROM networks n
       JOIN network_members m ON m.network_id = n.id
       WHERE n.id = ? AND m.user_id = ?`,
    )
    .bind(networkId, userId)
    .first<NetworkRow & { role: string }>();
  if (!row) return null;
  const { role, ...network } = row;
  return { network, role };
}

async function getOwnerSubscription(db: D1Database, ownerUserId: string): Promise<SubscriptionRecord | null> {
  return db
    .prepare("SELECT * FROM subscriptions WHERE user_id = ?")
    .bind(ownerUserId)
    .first<SubscriptionRecord>();
}

// ---- Health & Readiness ----

app.get("/health", (c) => {
  const { edition, features } = resolveEdition(c.env);
  return c.json({
    ok: true,
    service: "wirebeam-control-plane",
    domain: rootDomain(c.env),
    env: c.env.APP_ENV,
    edition,
    features,
    version: c.env.APP_VERSION || "dev",
  });
});

app.get("/ready", async (c) => {
  const { edition } = resolveEdition(c.env);
  try {
    await c.env.DB.prepare("SELECT 1 AS ok").first<{ ok: number }>();
    return c.json({
      ok: true,
      db: "ok",
      service: "wirebeam-control-plane",
      edition,
      env: c.env.APP_ENV,
      version: c.env.APP_VERSION || "dev",
    });
  } catch (err) {
    jsonLog("error", "readiness.db_failed", {
      request_id: c.get("requestId") || null,
      error: err instanceof Error ? err.message : "unknown_error",
    });
    return c.json({ ok: false, db: "error" }, 503);
  }
});

// ---- Zero-Cookie Aggregate Telemetry (Workers Analytics Engine) ----

app.post("/v1/telemetry/pageview", async (c) => {
  setNoStore(c);
  const body = (await c.req.json().catch(() => null)) as {
    path?: unknown;
    referrer?: unknown;
    utm_source?: unknown;
    ref?: unknown;
  } | null;
  const host = extractHost(c.req.url);
  const path = sanitizePath(typeof body?.path === "string" ? body.path : "/");
  const rawRef = typeof body?.referrer === "string" && body.referrer
    ? body.referrer
    : c.req.header("referer");
  const referrerHost = sanitizeReferrerHost(rawRef);
  const utmSource = sanitizeToken(typeof body?.utm_source === "string" ? body.utm_source : "");
  const refCode = sanitizeToken(typeof body?.ref === "string" ? body.ref : "");
  recordAnalyticsEvent(c.env, {
    event: "web.pageview",
    host,
    path,
    country: extractCountry(c.req.raw),
    referrerHost,
    utmSource,
    refCode,
    indexKey: path,
  });
  return c.body(null, 204);
});

// ---- Auth ----

app.post("/v1/auth/dev-login", async (c) => {
  setNoStore(c);
  if (c.env.ALLOW_DEV_AUTH !== "true") {
    return c.json({ error: "Dev auth is disabled." }, 403);
  }
  const parsed = devLoginSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }
  const user = await ensureUserWithFreeSubscription(
    c.env.DB,
    parsed.data.email,
    parsed.data.display_name,
  );
  if (await isUserSuspended(c.env.DB, user.user_id)) {
    await auditLog(c, {
      network_id: "_auth",
      actor_user_id: user.user_id,
      action: "auth.dev_login",
      target_type: "user",
      target_id: user.user_id,
      outcome: "denied",
      metadata: { reason: "suspended" },
    });
    return c.json({ error: "Account suspended." }, 403);
  }
  const token = await mintUserJwt(user.user_id, c.env);
  await auditLog(c, {
    network_id: "_auth",
    actor_user_id: user.user_id,
    action: "auth.dev_login",
    target_type: "user",
    target_id: user.user_id,
  });
  return c.json({
    token,
    user: { id: user.user_id, email: user.email, display_name: user.display_name },
    subscription: user.subscription,
  });
});

app.post("/v1/auth/magic-link", async (c) => {
  setNoStore(c);
  const parsed = magicLinkSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid email address." }, 400);
  }
  // SC-10: Per-email rate-limit check when AUTH_LIMITER binding is present.
  const normalizedEmail = parsed.data.email.trim().toLowerCase();
  const limiter = (c.env as unknown as { AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> } }).AUTH_LIMITER;
  if (limiter && typeof limiter.limit === "function") {
    const emailHash = await sha256Hex(normalizedEmail);
    const emailLimit = await limiter.limit({ key: `email:${emailHash}` });
    if (!emailLimit.success) {
      return rateLimit429(c, "Too many sign-in link requests for this email. Please wait a minute.");
    }
  }
  // D1-backed per-email issuance cooldown so self-hosted deployments without AUTH_LIMITER stay protected.
  const recentMagicLinks = await c.env.DB.prepare(
    "SELECT COUNT(*) AS cnt FROM magic_links WHERE email = ? AND created_at > ?",
  )
    .bind(normalizedEmail, Date.now() - 60_000)
    .first<{ cnt: number }>();
  if ((recentMagicLinks?.cnt ?? 0) >= 3) {
    return rateLimit429(c, "Too many sign-in link requests for this email. Please wait a minute.");
  }
  const ip = c.req.header("cf-connecting-ip") ?? null;
  const humanOk = await verifyTurnstileIfConfigured(c.env, parsed.data.turnstile_token, ip);
  if (!humanOk) {
    await auditLog(c, {
      network_id: "_auth",
      action: "auth.magic_link_requested",
      outcome: "denied",
      metadata: { reason: "turnstile_failed" },
    });
    return c.json({ error: "Turnstile verification failed." }, 403);
  }
  const link = await createMagicLink(c.env.DB, parsed.data.email);
  const base = publicBaseUrl(c.env, new URL(c.req.url).origin);
  const callbackUrl = `${base}/auth/callback?token=${encodeURIComponent(link.raw_token)}`;
  const emailMsg = renderLoginEmail(callbackUrl, link.code, c.env);
  const emailRes = await sendEmailIfConfigured(c.env, {
    to: parsed.data.email,
    ...emailMsg,
  });

  if (!emailRes.sent && c.env.ALLOW_DEV_AUTH !== "true") {
    await auditLog(c, {
      network_id: "_auth",
      action: "auth.magic_link_requested",
      outcome: "failure",
      metadata: { reason: "email_send_failed" },
    });
    return c.json(
      { error: "Unable to send sign-in email right now. Please try again shortly." },
      503,
    );
  }

  await auditLog(c, {
    network_id: "_auth",
    action: "auth.magic_link_requested",
    metadata: { email_sent: emailRes.sent },
  });
  recordAnalyticsEvent(c.env, {
    event: "funnel.auth_start",
    host: extractHost(c.req.url),
    path: "/v1/auth/magic-link",
    country: extractCountry(c.req.raw),
    indexKey: "funnel.auth_start",
  });

  return c.json({
    ok: true,
    expires_at: link.expires_at,
    callback_domain: base,
    email_sent: emailRes.sent,
    ...(c.env.ALLOW_DEV_AUTH === "true"
      ? { dev_callback_url: callbackUrl, dev_token: link.raw_token, dev_code: link.code }
      : {}),
  });
});

app.post("/v1/auth/verify", async (c) => {
  setNoStore(c);
  const parsed = verifyMagicSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "Provide a valid sign-in token or 6-digit code." }, 400);

  // 0.10: Per-email rate-limit on 6-digit code verification when AUTH_LIMITER is present.
  if ("email" in parsed.data) {
    const limiter = (c.env as unknown as { AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> } }).AUTH_LIMITER;
    if (limiter && typeof limiter.limit === "function") {
      const emailHash = await sha256Hex(parsed.data.email.trim().toLowerCase());
      const emailLimit = await limiter.limit({ key: `verify-email:${emailHash}` });
      if (!emailLimit.success) {
        return rateLimit429(c, "Too many verification attempts for this email. Please wait a minute.");
      }
    }
  }

  const email =
    "token" in parsed.data
      ? await consumeMagicLink(c.env.DB, parsed.data.token)
      : await consumeMagicLinkByCode(c.env.DB, parsed.data.email, parsed.data.code);
  if (!email) {
    await auditLog(c, {
      network_id: "_auth",
      action: "auth.verified",
      outcome: "denied",
      metadata: { method: "token" in parsed.data ? "link" : "code" },
    });
    return c.json({ error: "Sign-in code or link is invalid, expired, or already used." }, 401);
  }

  const user = await ensureUserWithFreeSubscription(c.env.DB, email);
  if (await isUserSuspended(c.env.DB, user.user_id)) {
    await auditLog(c, {
      network_id: "_auth",
      actor_user_id: user.user_id,
      action: "auth.verified",
      target_type: "user",
      target_id: user.user_id,
      outcome: "denied",
      metadata: { reason: "suspended" },
    });
    return c.json({ error: "Account suspended." }, 403);
  }
  const token = await mintUserJwt(user.user_id, c.env);
  c.header(
    "Set-Cookie",
    `wb_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`,
  );
  await auditLog(c, {
    network_id: "_auth",
    actor_user_id: user.user_id,
    action: "auth.verified",
    target_type: "user",
    target_id: user.user_id,
    metadata: { method: "token" in parsed.data ? "link" : "code" },
  });
  recordAnalyticsEvent(c.env, {
    event: "funnel.auth_verified",
    host: extractHost(c.req.url),
    path: "/v1/auth/verify",
    country: extractCountry(c.req.raw),
    indexKey: "funnel.auth_verified",
  });
  return c.json({
    token,
    user: { id: user.user_id, email: user.email, display_name: user.display_name },
    subscription: user.subscription,
  });
});

app.post("/v1/auth/logout", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (claims && claims.scope === "user") {
    await c.env.DB.prepare("UPDATE users SET token_version = token_version + 1 WHERE id = ?")
      .bind(claims.sub)
      .run();
    // 6.13: Best-effort disconnect active dashboard viewer WebSockets across joined networks.
    const memberNets = await c.env.DB.prepare(
      `SELECT n.do_id
       FROM network_members m
       JOIN networks n ON n.id = m.network_id
       WHERE m.user_id = ?`,
    )
      .bind(claims.sub)
      .all<{ do_id: string }>();
    await Promise.allSettled(
      (memberNets.results ?? []).map((n) => c.env.NETWORK_DO.getByName(n.do_id).disconnectViewer(claims.sub)),
    );
    await auditLog(c, {
      network_id: "_auth",
      actor_user_id: claims.sub,
      action: "auth.logout",
      target_type: "user",
      target_id: claims.sub,
    });
  }
  c.header(
    "Set-Cookie",
    "wb_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
  );
  return c.json({ ok: true });
});

app.get("/auth/callback", (c) => {
  setNoStore(c);
  const rawToken = c.req.query("token");
  if (!rawToken || rawToken.length > 256) return c.text("Missing token", 400);
  const safeTok = escapeHtmlAttr(rawToken);
  return c.html(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in to Wirebeam</title></head><body style="font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#fafafa;color:#111"><form method="POST" action="/auth/callback" style="background:#fff;border:1px solid #e4e4e7;border-radius:12px;padding:28px;max-width:380px;text-align:center"><h1 style="font-size:18px;margin:0 0 10px">Confirm sign-in</h1><p style="font-size:14px;color:#52525b;margin:0 0 20px">Click below to finish signing into Wirebeam.</p><input type="hidden" name="token" value="${safeTok}"><button type="submit" style="background:#111;color:#fff;border:0;border-radius:8px;padding:10px 18px;font-size:14px;font-weight:600;cursor:pointer">Continue to Wirebeam</button></form></body></html>`,
  );
});

app.post("/auth/callback", async (c) => {
  setNoStore(c);
  verifyCookieCsrf(c.req.raw, c.env, { requireOriginOrSameOriginFetchSite: true });
  const form = await c.req.parseBody().catch(() => null);
  const rawToken = typeof form?.token === "string" ? form.token : "";
  if (!rawToken) return c.text("Missing token", 400);
  const email = await consumeMagicLink(c.env.DB, rawToken);
  if (!email) {
    await auditLog(c, { network_id: "_auth", action: "auth.callback", outcome: "denied" });
    return c.text("Magic link expired or already used.", 401);
  }

  const user = await ensureUserWithFreeSubscription(c.env.DB, email);
  if (await isUserSuspended(c.env.DB, user.user_id)) {
    await auditLog(c, {
      network_id: "_auth",
      actor_user_id: user.user_id,
      action: "auth.callback",
      target_type: "user",
      target_id: user.user_id,
      outcome: "denied",
      metadata: { reason: "suspended" },
    });
    return c.text("Account suspended.", 403);
  }
  const jwt = await mintUserJwt(user.user_id, c.env);
  c.header(
    "Set-Cookie",
    `wb_session=${encodeURIComponent(jwt)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`,
  );
  await auditLog(c, {
    network_id: "_auth",
    actor_user_id: user.user_id,
    action: "auth.callback",
    target_type: "user",
    target_id: user.user_id,
  });
  // 0.13: Never place session JWTs in URL fragments — rely solely on HttpOnly wb_session cookie.
  return c.redirect("/", 303);
});

const updatePreferencesSchema = z
  .object({
    timezone: z.string().trim().min(1).max(64).optional(),
    onboarding_completed: z.boolean().optional(),
    onboarding_goals: z.array(z.enum(["mesh", "tunnels", "ai", "egress"])).max(4).optional(),
  })
  .refine(
    (v) => v.timezone !== undefined || v.onboarding_completed !== undefined || v.onboarding_goals !== undefined,
    { message: "Provide timezone, onboarding_completed, or onboarding_goals." },
  );

function parseOnboardingGoals(raw: string | null | undefined): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const allowed = new Set(["mesh", "tunnels", "ai", "egress"]);
    return Array.from(new Set(parsed.filter((x): x is string => typeof x === "string" && allowed.has(x))));
  } catch {
    return [];
  }
}

function isValidTimeZone(tz: string): boolean {
  if (tz === "local" || tz === "UTC") return true;
  if (tz.length < 1 || tz.length > 64) return false;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

app.get("/v1/me", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const user = await c.env.DB.prepare(
    "SELECT id, email, username, display_name, timezone, onboarding_completed_at, onboarding_goals_json FROM users WHERE id = ?",
  )
    .bind(claims.sub)
    .first<{
      id: string;
      email: string | null;
      username: string | null;
      display_name: string | null;
      timezone: string | null;
      onboarding_completed_at: number | null;
      onboarding_goals_json: string | null;
    }>();
  if (!user) return c.json({ error: "User not found." }, 404);
  const sub = await getOwnerSubscription(c.env.DB, user.id);
  const turnUsage = await getMonthlyTurnUsage(c.env.DB, user.id);
  const { edition, features } = resolveEdition(c.env);
  // Keep HttpOnly SameSite=Lax session cookie synced when authenticated via Bearer token
  // so top-level OAuth/OIDC redirects to /oauth/authorize are recognized immediately.
  const authHeader = c.req.header("authorization") ?? "";
  const bearerMatch = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  if (bearerMatch?.[1]?.trim()) {
    c.header(
      "Set-Cookie",
      `wb_session=${encodeURIComponent(bearerMatch[1].trim())}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`,
    );
  }
  return c.json({
    user: {
      id: user.id,
      email: user.email,
      username: user.username,
      display_name: user.display_name,
      timezone: user.timezone || "local",
      onboarding_completed: Boolean(user.onboarding_completed_at),
      onboarding_completed_at: user.onboarding_completed_at ?? null,
      onboarding_goals: parseOnboardingGoals(user.onboarding_goals_json),
    },
    subscription: sub,
    turn_usage: turnUsage,
    edition,
    features,
  });
});

app.patch("/v1/me/preferences", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const parsed = updatePreferencesSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: parsed.error.issues[0]?.message || "Invalid preferences payload." }, 400);
  }
  if (parsed.data.timezone !== undefined && !isValidTimeZone(parsed.data.timezone)) {
    return c.json(
      { error: "Invalid timezone. Use 'local', 'UTC', or a valid IANA timezone (e.g. America/Denver)." },
      400,
    );
  }

  const existing = await c.env.DB.prepare(
    "SELECT timezone, onboarding_completed_at, onboarding_goals_json FROM users WHERE id = ?",
  )
    .bind(claims.sub)
    .first<{
      timezone: string | null;
      onboarding_completed_at: number | null;
      onboarding_goals_json: string | null;
    }>();
  if (!existing) return c.json({ error: "User not found." }, 404);

  const now = Date.now();
  const nextTz = parsed.data.timezone ?? existing.timezone ?? "local";
  const nextCompletedAt =
    parsed.data.onboarding_completed === undefined
      ? existing.onboarding_completed_at
      : parsed.data.onboarding_completed
        ? now
        : null;
  const nextGoals =
    parsed.data.onboarding_goals === undefined
      ? parseOnboardingGoals(existing.onboarding_goals_json)
      : Array.from(new Set(parsed.data.onboarding_goals));

  await c.env.DB.prepare(
    "UPDATE users SET timezone = ?, onboarding_completed_at = ?, onboarding_goals_json = ?, updated_at = ? WHERE id = ?",
  )
    .bind(nextTz, nextCompletedAt, JSON.stringify(nextGoals), now, claims.sub)
    .run();

  return c.json({
    ok: true,
    timezone: nextTz,
    onboarding_completed: Boolean(nextCompletedAt),
    onboarding_goals: nextGoals,
  });
});

// ---- GDPR Self-Service Export & Erasure ----

app.get("/v1/me/export", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const [user, sub, memberships, tunnels, auditRows] = await Promise.all([
    c.env.DB.prepare(
      "SELECT id, email, username, display_name, timezone, onboarding_completed_at, onboarding_goals_json, created_at, updated_at FROM users WHERE id = ?",
    )
      .bind(claims.sub)
      .first(),
    getOwnerSubscription(c.env.DB, claims.sub),
    c.env.DB.prepare(
      `SELECT m.network_id, n.name AS network_name, n.dns_suffix, m.role, m.joined_at
       FROM network_members m
       JOIN networks n ON n.id = m.network_id
       WHERE m.user_id = ?
       ORDER BY m.joined_at DESC`,
    )
      .bind(claims.sub)
      .all(),
    c.env.DB.prepare(
      "SELECT id, network_id, node_id, slug, domain, label, access_mode, enabled, created_at FROM tunnels WHERE created_by = ?",
    )
      .bind(claims.sub)
      .all(),
    c.env.DB.prepare(
      `SELECT id, network_id, action, target_type, target_id, outcome, created_at
       FROM audit_logs
       WHERE actor_user_id = ?
       ORDER BY created_at DESC
       LIMIT 500`,
    )
      .bind(claims.sub)
      .all(),
  ]);

  if (!user) return c.json({ error: "User not found." }, 404);
  return c.json({
    exported_at: new Date().toISOString(),
    user,
    subscription: sub,
    memberships: memberships.results ?? [],
    tunnels_created: tunnels.results ?? [],
    audit_references: auditRows.results ?? [],
  });
});

app.delete("/v1/me", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const owned = await c.env.DB.prepare(
    "SELECT COUNT(*) AS cnt FROM networks WHERE owner_user_id = ?",
  )
    .bind(claims.sub)
    .first<{ cnt: number }>();
  if ((owned?.cnt ?? 0) > 0) {
    return c.json(
      { error: "Delete or transfer all networks you own before deleting your account." },
      409,
    );
  }

  const memberships = await c.env.DB.prepare(
    `SELECT n.id, n.do_id
     FROM network_members m
     JOIN networks n ON n.id = m.network_id
     WHERE m.user_id = ?`,
  )
    .bind(claims.sub)
    .all<{ id: string; do_id: string }>();

  for (const net of memberships.results ?? []) {
    const stub = c.env.NETWORK_DO.getByName(net.do_id);
    const userNodeIds = await stub.listNodeIdsForUser(claims.sub);
    if (userNodeIds.length > 0) {
      const chunkSize = 50;
      for (let i = 0; i < userNodeIds.length; i += chunkSize) {
        const chunk = userNodeIds.slice(i, i + chunkSize);
        const placeholders = chunk.map(() => "?").join(",");
        const tRows = await c.env.DB.prepare(
          `SELECT id, cf_zone_id, cf_dns_record_id FROM tunnels WHERE network_id = ? AND node_id IN (${placeholders})`,
        )
          .bind(net.id, ...chunk)
          .all<{ id: string; cf_zone_id: string | null; cf_dns_record_id: string | null }>();
        await cleanupTunnelDnsRecords(c.env, net, tRows.results ?? []);
        await c.env.DB.prepare(
          `DELETE FROM tunnels WHERE network_id = ? AND node_id IN (${placeholders})`,
        )
          .bind(net.id, ...chunk)
          .run();
      }
    }
    await stub.deleteNodesForUser(claims.sub);
  }

  // Anonymize user reference in audit_logs, revoke auth_keys minted by the erased user
  // (matching member removal/demotion so no orphaned keys remain), and remove the user row.
  // Note: ON DELETE SET NULL clears remaining created_by / invited_by FKs on network_invites and tunnels;
  // historical event metadata_json (e.g. member.invited email/username) follows network audit retention.
  const deletedTargetHash = `sha256:${(await sha256Hex(claims.sub)).slice(0, 16)}`;
  await c.env.DB.batch([
    c.env.DB.prepare("UPDATE audit_logs SET actor_user_id = NULL, actor_ip = NULL, user_agent = NULL WHERE actor_user_id = ?").bind(claims.sub),
    c.env.DB.prepare("DELETE FROM auth_keys WHERE created_by = ?").bind(claims.sub),
    c.env.DB.prepare("DELETE FROM users WHERE id = ?").bind(claims.sub),
  ]);

  try {
    await c.env.DB.prepare(
      `INSERT INTO audit_logs (
         id, network_id, actor_user_id, actor_node_id, action, target_type, target_id,
         metadata_json, actor_ip, user_agent, request_id, outcome, created_at
       ) VALUES (?, '_auth', NULL, NULL, 'user.deleted', 'user', ?, '{}', NULL, NULL, ?, 'success', ?)`,
    )
      .bind(randomId("aud"), deletedTargetHash, c.get("requestId") || null, Date.now())
      .run();
  } catch (err) {
    jsonLog("error", "audit.insert_failed", {
      action: "user.deleted",
      network_id: "_auth",
      error: err instanceof Error ? err.message : "unknown_error",
    });
  }

  c.header("Set-Cookie", "wb_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0");
  return c.json({ ok: true, deleted: true });
});

// ---- Networks ----

app.post("/v1/networks", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const parsed = createNetworkSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  if (parsed.data.dns_suffix && resolveEdition(c.env).edition === "hosted") {
    if (!isAllowedHostedDnsSuffix(parsed.data.dns_suffix, c.env)) {
      return c.json(
        { error: `DNS suffix must end with .${rootDomain(c.env).toLowerCase()} or a private suffix (.internal, .lan, .mesh, .home.arpa).` },
        400,
      );
    }
  }

  const networkId = randomId("net");
  const slug = networkSlug(parsed.data.name);
  const dnsSuffix = parsed.data.dns_suffix ?? `${slug}-${networkId.slice(-6)}.${rootDomain(c.env)}`;
  const allocatedCidr = !parsed.data.cidr_prefix;
  if (parsed.data.cidr_prefix) {
    const userNets = await c.env.DB.prepare(
      `SELECT n.id, n.name, n.cidr_prefix
       FROM networks n
       JOIN network_members m ON m.network_id = n.id
       WHERE m.user_id = ?`,
    )
      .bind(claims.sub)
      .all<{ id: string; name: string; cidr_prefix: string }>();
    const overlap = findOverlappingNetworkCidr(userNets.results ?? [], parsed.data.cidr_prefix);
    if (overlap) {
      return c.json(
        {
          error: `CIDR ${parsed.data.cidr_prefix} overlaps with existing network "${overlap.name}" (${overlap.cidr_prefix}).`,
          code: "cidr_overlap",
          overlapping_network_id: overlap.id,
        },
        409,
      );
    }
  }
  const cidrPrefix = parsed.data.cidr_prefix ?? (await allocateUniqueMeshCidr(c.env.DB, networkId));
  const now = Date.now();

  const batchStmts = [
    c.env.DB.prepare(
      `INSERT INTO networks (id, owner_user_id, name, dns_suffix, cidr_prefix, do_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).bind(networkId, claims.sub, parsed.data.name, dnsSuffix, cidrPrefix, networkId, now),
    c.env.DB.prepare(
      `INSERT INTO network_members (network_id, user_id, role, joined_at)
       VALUES (?, ?, 'owner', ?)`,
    ).bind(networkId, claims.sub, now),
  ];
  if (!allocatedCidr) {
    batchStmts.push(
      c.env.DB.prepare(
        "INSERT OR IGNORE INTO cidr_allocations (cidr_prefix, network_id, created_at) VALUES (?, ?, ?)",
      ).bind(cidrPrefix, networkId, now),
    );
  }
  try {
    await c.env.DB.batch(batchStmts);
  } catch (err) {
    if (allocatedCidr) {
      await c.env.DB.prepare("DELETE FROM cidr_allocations WHERE cidr_prefix = ? AND network_id = ?")
        .bind(cidrPrefix, networkId)
        .run()
        .catch(() => {});
    }
    throw err;
  }

  const network = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
    .bind(networkId)
    .first<NetworkRow>();
  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: "network.created",
    target_type: "network",
    target_id: networkId,
    metadata: { name: parsed.data.name, dns_suffix: dnsSuffix, cidr_prefix: cidrPrefix },
  });
  recordAnalyticsEvent(c.env, {
    event: "funnel.network_created",
    host: extractHost(c.req.url),
    path: "/v1/networks",
    country: extractCountry(c.req.raw),
    indexKey: "funnel.network_created",
  });
  return c.json({ network }, 201);
});

app.get("/v1/networks", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const rows = await c.env.DB.prepare(
    `SELECT n.*, m.role
     FROM networks n
     JOIN network_members m ON m.network_id = n.id
     WHERE m.user_id = ?
     ORDER BY n.created_at DESC`,
  )
    .bind(claims.sub)
    .all<NetworkRow & { role: string }>();

  return c.json({ networks: rows.results });
});

app.patch("/v1/networks/:networkId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const parsed = updateNetworkSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Enter a valid network name (1–64 characters).", details: parsed.error.flatten() }, 400);
  }

  const shouldUpdateDns = Boolean(parsed.data.update_dns_suffix);
  const nextSuffix = shouldUpdateDns
    ? `${networkSlug(parsed.data.name)}-${networkId.slice(-6)}.${rootDomain(c.env)}`.toLowerCase()
    : membership.network.dns_suffix;

  try {
    if (shouldUpdateDns) {
      await c.env.DB.prepare("UPDATE networks SET name = ?, dns_suffix = ? WHERE id = ?")
        .bind(parsed.data.name, nextSuffix, networkId)
        .run();
    } else {
      await c.env.DB.prepare("UPDATE networks SET name = ? WHERE id = ?")
        .bind(parsed.data.name, networkId)
        .run();
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : "";
    if (msg.toLowerCase().includes("unique")) {
      return c.json({ error: "You already have another network using that DNS suffix." }, 409);
    }
    throw err;
  }

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  await stub.setNetworkName(parsed.data.name);
  if (shouldUpdateDns && nextSuffix !== membership.network.dns_suffix) {
    await stub.updateDnsConfig(nextSuffix, (membership.network.magic_dns_enabled ?? 1) === 1);
  }

  const metadata: Record<string, string> = {
    previous_name: membership.network.name,
    name: parsed.data.name,
  };
  if (shouldUpdateDns) {
    metadata.previous_dns_suffix = membership.network.dns_suffix;
    metadata.dns_suffix = nextSuffix;
  }

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, 'network.renamed', 'network', ?, ?, ?)`,
  )
    .bind(
      randomId("aud"),
      networkId,
      claims.sub,
      networkId,
      JSON.stringify(metadata),
      Date.now(),
    )
    .run();

  const updated = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
    .bind(networkId)
    .first<NetworkRow>();
  return c.json({ network: updated });
});

app.patch("/v1/networks/:networkId/dns", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const parsed = updateDnsSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Enter a valid DNS suffix (e.g. homelab.wirebeam.io).", details: parsed.error.flatten() }, 400);
  }

  const nextSuffix = (parsed.data.dns_suffix ?? membership.network.dns_suffix).toLowerCase();
  const nextEnabled =
    parsed.data.beam_dns_enabled ??
    parsed.data.magic_dns_enabled ??
    ((membership.network.magic_dns_enabled ?? 1) === 1);

  if (resolveEdition(c.env).edition === "hosted" && parsed.data.dns_suffix !== undefined) {
    if (!isAllowedHostedDnsSuffix(nextSuffix, c.env)) {
      return c.json(
        { error: `DNS suffix must end with .${rootDomain(c.env).toLowerCase()} (not reserved) or a private suffix (.internal, .lan, .mesh, .home.arpa).` },
        400,
      );
    }
  }

  try {
    await c.env.DB.prepare(
      "UPDATE networks SET dns_suffix = ?, magic_dns_enabled = ? WHERE id = ?",
    )
      .bind(nextSuffix, nextEnabled ? 1 : 0, networkId)
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : "";
    if (msg.toLowerCase().includes("unique")) {
      return c.json({ error: "You already have another network using that DNS suffix." }, 409);
    }
    throw err;
  }

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  await stub.updateDnsConfig(nextSuffix, nextEnabled);

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, 'network.dns_updated', 'network', ?, ?, ?)`,
  )
    .bind(
      randomId("aud"),
      networkId,
      claims.sub,
      networkId,
      JSON.stringify({ dns_suffix: nextSuffix, magic_dns_enabled: nextEnabled }),
      Date.now(),
    )
    .run();

  const updated = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
    .bind(networkId)
    .first<NetworkRow>();
  return c.json({ network: updated });
});

app.delete("/v1/networks/:networkId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role !== "owner" || membership.network.owner_user_id !== claims.sub) {
    return c.json({ error: "Only the network owner can delete a network." }, 403);
  }

  // 0.18 / 6.10: Clean up any managed Cloudflare DNS records before cascading tunnel deletion.
  const tunnelRows = await c.env.DB.prepare(
    "SELECT cf_zone_id, cf_dns_record_id FROM tunnels WHERE network_id = ? AND cf_zone_id IS NOT NULL AND cf_dns_record_id IS NOT NULL",
  )
    .bind(networkId)
    .all<{ cf_zone_id: string | null; cf_dns_record_id: string | null }>();
  await cleanupTunnelDnsRecords(c.env, membership.network, tunnelRows.results ?? []);

  // 5.13 / 6.2: Delete D1 rows FIRST so a D1 failure never leaves a wiped DO behind a live network;
  // preserve audit_logs immutably on network deletion (do NOT delete from audit_logs).
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM network_invites WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM auth_keys WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM network_members WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM network_ai_wallets WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM network_ai_topups WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM ai_usage_rollup_hourly WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM anomaly_digests WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM turn_byte_reports WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM tunnels WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM cidr_allocations WHERE network_id = ?").bind(networkId),
    c.env.DB.prepare("DELETE FROM networks WHERE id = ?").bind(networkId),
  ]);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  try {
    await stub.purgeNetwork();
  } catch (err) {
    jsonLog("error", "network.do_purge_failed", {
      request_id: c.get("requestId") || null,
      network_id: networkId,
      do_id: membership.network.do_id,
      error: err instanceof Error ? err.message : "unknown_error",
    });
  }

  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: "network.deleted",
    target_type: "network",
    target_id: networkId,
    metadata: { name: membership.network.name },
  });

  return c.json({ deleted: true });
});

app.get("/v1/networks/:networkId/audit-logs", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const limitRaw = Number(c.req.query("limit") ?? 50);
  const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(200, Math.floor(limitRaw))) : 50;
  const beforeRaw = c.req.query("before");
  const action = c.req.query("action")?.trim() || "";

  const clauses: string[] = ["a.network_id = ?"];
  const binds: Array<string | number> = [networkId];
  if (beforeRaw !== undefined && beforeRaw !== "") {
    const before = Number(beforeRaw);
    if (!Number.isFinite(before) || before <= 0) {
      return c.json({ error: "Invalid before cursor." }, 400);
    }
    clauses.push("a.created_at < ?");
    binds.push(Math.floor(before));
  }
  if (action) {
    clauses.push("a.action = ?");
    binds.push(action);
  }
  binds.push(limit + 1);

  const rows = await c.env.DB.prepare(
    `SELECT a.id, a.network_id, a.actor_user_id,
            COALESCE(u.email, CASE WHEN u.username IS NOT NULL THEN '@' || u.username ELSE NULL END) AS actor_email,
            u.username AS actor_username,
            a.action, a.target_type, a.target_id, a.metadata_json, a.created_at
     FROM audit_logs a
     LEFT JOIN users u ON u.id = a.actor_user_id
     WHERE ${clauses.join(" AND ")}
     ORDER BY a.created_at DESC
     LIMIT ?`,
  )
    .bind(...binds)
    .all<{
      id: string;
      network_id: string;
      actor_user_id: string | null;
      actor_email: string | null;
      actor_username: string | null;
      action: string;
      target_type: string | null;
      target_id: string | null;
      metadata_json: string;
      created_at: number;
    }>();

  const hasMore = rows.results.length > limit;
  const auditLogs = hasMore ? rows.results.slice(0, limit) : rows.results;
  const nextBefore = hasMore && auditLogs.length > 0 ? auditLogs[auditLogs.length - 1]!.created_at : null;

  return c.json({ audit_logs: auditLogs, next_before: nextBefore });
});

app.get("/v1/networks/:networkId/audit-logs/export", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const format = (c.req.query("format") ?? "ndjson").toLowerCase();
  if (format !== "ndjson" && format !== "csv") {
    return c.json({ error: "format must be 'ndjson' or 'csv'." }, 400);
  }

  const rows = await c.env.DB.prepare(
    `SELECT a.id, a.network_id, a.actor_user_id, a.actor_node_id,
            COALESCE(u.email, CASE WHEN u.username IS NOT NULL THEN '@' || u.username ELSE NULL END) AS actor_email,
            a.action, a.target_type, a.target_id, a.metadata_json,
            a.actor_ip, a.user_agent, a.request_id, a.outcome, a.created_at
     FROM audit_logs a
     LEFT JOIN users u ON u.id = a.actor_user_id
     WHERE a.network_id = ?
     ORDER BY a.created_at DESC
     LIMIT 5000`,
  )
    .bind(networkId)
    .all<Record<string, unknown>>();
  const data = rows.results ?? [];

  if (format === "csv") {
    const cols = [
      "id",
      "created_at",
      "network_id",
      "actor_user_id",
      "actor_node_id",
      "actor_email",
      "action",
      "target_type",
      "target_id",
      "outcome",
      "actor_ip",
      "request_id",
      "user_agent",
      "metadata_json",
    ];
    const lines = [cols.join(",")];
    for (const row of data) {
      lines.push(cols.map((col) => csvEscapeCell(row[col])).join(","));
    }
    return new Response(lines.join("\n"), {
      status: 200,
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="audit-logs-${networkId}.csv"`,
        "Cache-Control": "no-store",
      },
    });
  }

  const ndjson = data.map((r) => JSON.stringify(r)).join("\n");
  return new Response(ndjson, {
    status: 200,
    headers: {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Content-Disposition": `attachment; filename="audit-logs-${networkId}.ndjson"`,
      "Cache-Control": "no-store",
    },
  });
});

// ---- Team Members & Invites ----

app.get("/v1/networks/:networkId/members", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  const limitRaw = Number(c.req.query("limit") ?? 200);
  const offsetRaw = Number(c.req.query("offset") ?? 0);
  const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(500, Math.floor(limitRaw))) : 200;
  const offset = Number.isFinite(offsetRaw) ? Math.max(0, Math.floor(offsetRaw)) : 0;
  const data = await listNetworkMembersAndInvites(c.env.DB, networkId, { limit, offset });
  return c.json(data);
});

app.post("/v1/networks/:networkId/invites", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  // 0.9: Rate-limit invite creation per user and network.
  const limiter = (c.env as unknown as { AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> } }).AUTH_LIMITER;
  if (limiter && typeof limiter.limit === "function") {
    const [uLim, nLim] = await Promise.all([
      limiter.limit({ key: `invite-create:${claims.sub}` }),
      limiter.limit({ key: `invite-create-net:${networkId}` }),
    ]);
    if (!uLim.success || !nLim.success) {
      return rateLimit429(c, "Too many invite requests. Please try again in a minute.");
    }
  }

  const parsed = createInviteSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: parsed.error.issues[0]?.message || "Invalid invite request." }, 400);
  }

  const res = await createNetworkInvite(c.env, {
    network_id: networkId,
    network_name: membership.network.name,
    owner_user_id: membership.network.owner_user_id,
    invited_by: claims.sub,
    email: parsed.data.email,
    username: parsed.data.username,
    display_name: parsed.data.display_name,
    role: parsed.data.role,
    base_url: publicBaseUrl(c.env, new URL(c.req.url).origin),
    enforce_user_limit: false,
  });
  if (!res.ok) {
    if (res.code === "username_unavailable") {
      return c.json({ error: "That username is already registered. Invite them by email or choose a unique username.", code: res.code }, 409);
    }
    return c.json(
      {
        error: "Team user limit reached for this plan. Upgrade to Wirebeam Pro for unlimited users.",
        code: res.code,
        user_limit: res.user_limit,
        current_seats: res.current_seats,
      },
      403,
    );
  }
  return c.json(
    {
      invite_id: res.invite_id,
      email_sent: res.email_sent,
      ...(res.invite_url ? { invite_url: res.invite_url } : {}),
      ...(c.env.ALLOW_DEV_AUTH === "true" ? { dev_token: res.raw_token } : {}),
    },
    201,
  );
});

app.post("/v1/invites/accept", async (c) => {
  setNoStore(c);
  const parsed = acceptInviteSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "Invalid invite token." }, 400);

  let authUserId: string | null = null;
  try {
    const existingClaims = await authenticateRequest(c.req.raw, c.env);
    if (existingClaims?.scope === "user") authUserId = existingClaims.sub;
  } catch (err) {
    if (err instanceof CsrfOriginError) return c.json({ error: "Cross-origin request rejected." }, 403);
    if (err instanceof AccountSuspendedError) return c.json({ error: "Account suspended." }, 403);
  }

  const res = await acceptNetworkInvite(c.env.DB, parsed.data.token, { authenticatedUserId: authUserId });
  if (!res.ok) {
    const status =
      res.code === "account_suspended" || res.code === "identity_mismatch"
        ? 403
        : res.code === "auth_required"
          ? 401
          : 400;
    return c.json({ error: res.error, code: res.code }, status);
  }
  if (await isUserSuspended(c.env.DB, res.user_id)) {
    return c.json({ error: "Account suspended." }, 403);
  }

  let mintedToken: string | undefined;
  if (res.session_allowed) {
    mintedToken = await mintUserJwt(res.user_id, c.env);
    c.header(
      "Set-Cookie",
      `wb_session=${encodeURIComponent(mintedToken)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`,
    );
  }
  const netRow = await c.env.DB.prepare("SELECT id, name, do_id FROM networks WHERE id = ?")
    .bind(res.network_id)
    .first<{ id: string; name: string; do_id: string }>();
  if (netRow) {
    const actorLabel = formatUserLabel(res);
    dispatchNetworkAlert(c.env, safeExecutionCtx(c), netRow, {
      type: "member.joined",
      title: "New team member joined",
      summary: `${actorLabel} joined ${netRow.name} as ${res.role}.`,
      actor: actorLabel,
      metadata: { role: res.role, user_id: res.user_id },
    });
  }
  return c.json({
    ok: true,
    network_id: res.network_id,
    role: res.role,
    ...(mintedToken ? { token: mintedToken } : {}),
  });
});

app.get("/invites/accept", (c) => {
  setNoStore(c);
  const rawToken = c.req.query("token");
  if (!rawToken || rawToken.length > 256) return c.text("Missing invite token", 400);
  const safeTok = escapeHtmlAttr(rawToken);
  return c.html(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Accept Wirebeam Invite</title></head><body style="font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#fafafa;color:#111"><form method="POST" action="/invites/accept" style="background:#fff;border:1px solid #e4e4e7;border-radius:12px;padding:28px;max-width:380px;text-align:center"><h1 style="font-size:18px;margin:0 0 10px">Accept network invite</h1><p style="font-size:14px;color:#52525b;margin:0 0 20px">Click below to join this Wirebeam network. Email invites require signing in with the invited email first.</p><input type="hidden" name="token" value="${safeTok}"><button type="submit" style="background:#111;color:#fff;border:0;border-radius:8px;padding:10px 18px;font-size:14px;font-weight:600;cursor:pointer">Join Network</button></form></body></html>`,
  );
});

app.post("/invites/accept", async (c) => {
  setNoStore(c);
  verifyCookieCsrf(c.req.raw, c.env);
  const form = await c.req.parseBody().catch(() => null);
  const rawToken = typeof form?.token === "string" ? form.token : "";
  if (!rawToken) return c.text("Missing invite token", 400);

  let authUserId: string | null = null;
  try {
    const existingClaims = await authenticateRequest(c.req.raw, c.env);
    if (existingClaims?.scope === "user") authUserId = existingClaims.sub;
  } catch (err) {
    if (err instanceof CsrfOriginError) return c.text("Cross-origin request rejected.", 403);
    if (err instanceof AccountSuspendedError) return c.text("Account suspended.", 403);
  }

  const res = await acceptNetworkInvite(c.env.DB, rawToken, { authenticatedUserId: authUserId });
  if (!res.ok) {
    const status =
      res.code === "account_suspended" || res.code === "identity_mismatch"
        ? 403
        : res.code === "auth_required"
          ? 401
          : 400;
    return c.text(res.error, status);
  }
  if (await isUserSuspended(c.env.DB, res.user_id)) return c.text("Account suspended.", 403);

  if (res.session_allowed) {
    const jwt = await mintUserJwt(res.user_id, c.env);
    c.header(
      "Set-Cookie",
      `wb_session=${encodeURIComponent(jwt)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`,
    );
  }
  const netRow = await c.env.DB.prepare("SELECT id, name, do_id FROM networks WHERE id = ?")
    .bind(res.network_id)
    .first<{ id: string; name: string; do_id: string }>();
  if (netRow) {
    const actorLabel = formatUserLabel(res);
    dispatchNetworkAlert(c.env, safeExecutionCtx(c), netRow, {
      type: "member.joined",
      title: "New team member joined",
      summary: `${actorLabel} joined ${netRow.name} as ${res.role}.`,
      actor: actorLabel,
      metadata: { role: res.role, user_id: res.user_id },
    });
  }
  // 0.13: Never place session JWTs in URL fragments — rely solely on HttpOnly wb_session cookie.
  return c.redirect("/", 303);
});

app.delete("/v1/networks/:networkId/invites/:inviteId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const inviteId = c.req.param("inviteId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const res = await c.env.DB.prepare(
    "DELETE FROM network_invites WHERE id = ? AND network_id = ? AND accepted_at IS NULL",
  )
    .bind(inviteId, networkId)
    .run();
  if (!res.meta.changes) return c.json({ error: "Pending invite not found." }, 404);

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, 'invite.revoked', 'invite', ?, '{}', ?)`,
  )
    .bind(randomId("aud"), networkId, claims.sub, inviteId, Date.now())
    .run();

  return c.json({ deleted: true });
});

app.patch("/v1/networks/:networkId/members/:userId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const targetUserId = c.req.param("userId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);
  if (targetUserId === membership.network.owner_user_id) {
    return c.json({ error: "Cannot change the role of the network owner." }, 400);
  }

  const parsed = patchMemberRoleSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Role must be 'admin' or 'member'." }, 400);
  }

  const res = await c.env.DB.prepare(
    "UPDATE network_members SET role = ? WHERE network_id = ? AND user_id = ?",
  )
    .bind(parsed.data.role, networkId, targetUserId)
    .run();
  if (!res.meta.changes) return c.json({ error: "Member not found." }, 404);

  // 0.18: Deactivate/delete auth_keys minted by a user when demoted from admin to member.
  if (parsed.data.role === "member") {
    await c.env.DB.prepare("DELETE FROM auth_keys WHERE network_id = ? AND created_by = ?")
      .bind(networkId, targetUserId)
      .run();
  }

  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: "member.role_updated",
    target_type: "user",
    target_id: targetUserId,
    metadata: { role: parsed.data.role },
  });

  return c.json({ user_id: targetUserId, role: parsed.data.role });
});

app.delete("/v1/networks/:networkId/members/:userId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const targetUserId = c.req.param("userId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);
  if (targetUserId === membership.network.owner_user_id) {
    return c.json({ error: "Cannot remove the network owner." }, 400);
  }

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const memberNodeIds = await stub.listNodeIdsForUser(targetUserId);
  const tunnelRows: Array<{ cf_zone_id: string | null; cf_dns_record_id: string | null }> = [];
  const chunkSize = 50;
  for (let i = 0; i < memberNodeIds.length; i += chunkSize) {
    const chunk = memberNodeIds.slice(i, i + chunkSize);
    const placeholders = chunk.map(() => "?").join(",");
    const tRes = await c.env.DB.prepare(
      `SELECT cf_zone_id, cf_dns_record_id FROM tunnels WHERE network_id = ? AND node_id IN (${placeholders})`,
    )
      .bind(networkId, ...chunk)
      .all<{ cf_zone_id: string | null; cf_dns_record_id: string | null }>();
    tunnelRows.push(...(tRes.results ?? []));
  }

  // 5.13: Revoke DO nodes & close viewer sockets BEFORE removing D1 membership so a DO failure
  // never leaves ghost nodes retaining mesh access and allows clean retry.
  const revokedNodes = await stub.deleteNodesForUser(targetUserId);

  if (tunnelRows.length > 0) {
    await cleanupTunnelDnsRecords(c.env, membership.network, tunnelRows);
  }
  const d1Batch: D1PreparedStatement[] = [
    c.env.DB.prepare("DELETE FROM network_members WHERE network_id = ? AND user_id = ?")
      .bind(networkId, targetUserId),
    c.env.DB.prepare("DELETE FROM auth_keys WHERE network_id = ? AND created_by = ?")
      .bind(networkId, targetUserId),
  ];
  for (let i = 0; i < memberNodeIds.length; i += chunkSize) {
    const chunk = memberNodeIds.slice(i, i + chunkSize);
    const placeholders = chunk.map(() => "?").join(",");
    d1Batch.push(
      c.env.DB.prepare(
        `DELETE FROM tunnels WHERE network_id = ? AND node_id IN (${placeholders})`,
      ).bind(networkId, ...chunk),
    );
  }
  await c.env.DB.batch(d1Batch);

  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: "member.removed",
    target_type: "user",
    target_id: targetUserId,
    metadata: { revoked_nodes: revokedNodes },
  });

  return c.json({ removed: true, revoked_nodes: revokedNodes });
});

// ---- Auth Keys ----

app.get("/v1/networks/:networkId/auth-keys", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  const limitRaw = Number(c.req.query("limit") ?? 200);
  const offsetRaw = Number(c.req.query("offset") ?? 0);
  const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(500, Math.floor(limitRaw))) : 200;
  const offset = Number.isFinite(offsetRaw) ? Math.max(0, Math.floor(offsetRaw)) : 0;
  const rows = await c.env.DB.prepare(
    `SELECT id, network_id, label, ephemeral, pre_approved, is_exit_node, tags_json, expires_at, max_uses, used_count, created_at
     FROM auth_keys WHERE network_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?`,
  )
    .bind(networkId, limit, offset)
    .all<{ tags_json?: string } & Record<string, unknown>>();
  const authKeys = (rows.results ?? []).map((row) => ({
    ...row,
    tags: safeParseTagsJson(row.tags_json),
  }));
  return c.json({ auth_keys: authKeys });
});

app.post("/v1/networks/:networkId/auth-keys", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const parsed = createAuthKeySchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  const key = await createAuthKey(c.env.DB, {
    network_id: networkId,
    created_by: claims.sub,
    label: parsed.data.label,
    ephemeral: parsed.data.ephemeral,
    pre_approved: parsed.data.pre_approved,
    is_exit_node: parsed.data.is_exit_node,
    tags: parsed.data.tags,
    expires_in_seconds: parsed.data.expires_in_seconds,
    max_uses: parsed.data.max_uses,
  });

  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: "auth_key.created",
    target_type: "auth_key",
    target_id: key.id,
    metadata: {
      label: parsed.data.label,
      ephemeral: Boolean(parsed.data.ephemeral),
      pre_approved: parsed.data.pre_approved !== false,
      is_exit_node: key.is_exit_node,
      max_uses: key.max_uses,
    },
  });

  const baseUrl = publicBaseUrl(c.env, new URL(c.req.url).origin);
  const joinToken = encodeJoinToken({ u: baseUrl, n: networkId, k: key.raw_key });
  const joinCommand = `wirebeam up --key ${joinToken}`;
  const installCommand = `curl -fsSL ${baseUrl}/install.sh | sh -s -- ${joinToken}`;
  const exitInstallCommand = key.is_exit_node
    ? `curl -fsSL ${baseUrl}/exit.sh | sudo sh -s -- ${joinToken}`
    : undefined;

  dispatchNetworkAlert(
    c.env,
    safeExecutionCtx(c),
    { id: membership.network.id, name: membership.network.name, do_id: membership.network.do_id },
    {
      type: "key.created",
      title: "Setup key created",
      summary: `A new setup key${parsed.data.label ? ` ("${parsed.data.label}")` : ""} was created.`,
      actor: claims.sub,
      metadata: {
        key_id: key.id,
        label: parsed.data.label || null,
        pre_approved: Boolean(parsed.data.pre_approved),
        ephemeral: Boolean(parsed.data.ephemeral),
        is_exit_node: key.is_exit_node,
      },
    },
  );

  return c.json(
    {
      auth_key: key,
      join_token: joinToken,
      join_command: joinCommand,
      install_command: installCommand,
      ...(exitInstallCommand ? { exit_install_command: exitInstallCommand } : {}),
    },
    201,
  );
});

app.delete("/v1/networks/:networkId/auth-keys/:keyId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const keyId = c.req.param("keyId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const res = await c.env.DB.prepare("DELETE FROM auth_keys WHERE id = ? AND network_id = ?")
    .bind(keyId, networkId)
    .run();
  if (!res.meta.changes) return c.json({ error: "Auth key not found." }, 404);

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, 'auth_key.revoked', 'auth_key', ?, '{}', ?)`,
  )
    .bind(randomId("aud"), networkId, claims.sub, keyId, Date.now())
    .run();

  return c.json({ deleted: true });
});

// ---- Nodes ----

app.post("/v1/networks/:networkId/nodes", async (c) => {
  setNoStore(c);
  const networkId = c.req.param("networkId");
  const parsed = registerNodeSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  let actorUserId: string;
  let callerIsAdmin = false;
  let preApproved = false;
  let ephemeral = parsed.data.ephemeral ?? false;
  let tags: string[] = [];
  let isExitNode = false;
  let nodeName = parsed.data.name;
  let network: NetworkRow | null = null;
  let pendingAuthKeyId: string | null = null;

  if (parsed.data.auth_key) {
    // Read-only lookup first so rejected enrollments never burn single-use / max_uses keys.
    const keyRow = await lookupAuthKey(c.env.DB, networkId, parsed.data.auth_key);
    if (!keyRow) return c.json({ error: "Invalid or expired auth key." }, 401);
    if (!keyRow.created_by) {
      return c.json({ error: "Auth key creator account no longer exists." }, 403);
    }
    // 6.13: Reject auth keys minted by a suspended creator.
    if (await isUserSuspended(c.env.DB, keyRow.created_by)) {
      return c.json({ error: "Auth key creator account is suspended." }, 403);
    }
    network = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
      .bind(networkId)
      .first<NetworkRow>();
    if (!network) return c.json({ error: "Network not found." }, 404);
    actorUserId = keyRow.created_by;
    pendingAuthKeyId = keyRow.id;
    preApproved = keyRow.pre_approved === 1;
    ephemeral = keyRow.ephemeral === 1 || ephemeral;
    // Security: auth-key enrollments inherit tags and exit-node flag exclusively from the admin-minted key.
    tags = safeParseTagsJson(keyRow.tags_json);
    isExitNode = keyRow.is_exit_node === 1;
    if (nodeName === "wirebeam-node" && keyRow.label) {
      const slug = keyRow.label
        .toLowerCase()
        .replace(/[^a-z0-9-]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, 32);
      if (slug) nodeName = slug;
    }
  } else {
    const claims = await authenticateRequest(c.req.raw, c.env);
    if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
    const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
    if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
    network = membership.network;
    actorUserId = claims.sub;
    callerIsAdmin = membership.role !== "member";
    // Security: only network owners/admins may assign ACL tags or exit-node status.
    if (callerIsAdmin) {
      tags = parsed.data.tags ?? [];
      isExitNode = parsed.data.is_exit_node ?? false;
    }
  }

  if (await isUserSuspended(c.env.DB, network.owner_user_id)) {
    return c.json({ error: "Account suspended." }, 403);
  }

  const { edition } = resolveEdition(c.env);
  const stub = c.env.NETWORK_DO.getByName(network.do_id);
  const existingNode = await stub.getNodeByPublicKey(parsed.data.wg_public_key);
  // 0.2: Never allow auth_key enrollments to re-register or mint a device_token for an existing node.
  if (existingNode) {
    if (parsed.data.auth_key) {
      return c.json(
        { error: "Public key is already registered. Use an authenticated user session to re-register an existing device." },
        409,
      );
    }
    if (!callerIsAdmin && existingNode.user_id !== actorUserId) {
      return c.json({ error: "Public key is already registered to another user." }, 409);
    }
  }
  const keyExists = Boolean(existingNode);
  if (edition === "hosted" && !keyExists) {
    const sub = await getOwnerSubscription(c.env.DB, network.owner_user_id);
    const deviceLimit = sub?.device_limit ?? FREE_LIMITS.device_limit;
    if (deviceLimit > 0) {
      const currentCount = await stub.countNodes();
      if (currentCount >= deviceLimit) {
        return c.json(
          {
            error: "Device limit reached for this plan.",
            code: "device_limit_exceeded",
            device_limit: deviceLimit,
            current_devices: currentCount,
          },
          403,
        );
      }
    }
  }

  let consumedAuthKeyId: string | null = null;
  if (pendingAuthKeyId) {
    const consumed = await consumeAuthKeyById(c.env.DB, pendingAuthKeyId);
    if (!consumed) return c.json({ error: "Invalid or expired auth key." }, 401);
    consumedAuthKeyId = pendingAuthKeyId;
  }

  const nodeId = randomId("node");
  try {
    const node = await stub.registerNode({
      id: nodeId,
      user_id: actorUserId,
      name: nodeName,
      wg_public_key: parsed.data.wg_public_key,
      cidr_prefix: network.cidr_prefix,
      dns_suffix: network.dns_suffix,
      network_name: network.name,
      tags,
      endpoints: parsed.data.endpoints,
      approved: preApproved,
      is_exit_node: isExitNode,
      ephemeral,
      client_version: parsed.data.client_version ?? null,
      os: parsed.data.os ?? null,
      egress_ip: c.req.header("cf-connecting-ip") ?? null,
      caller_is_admin: callerIsAdmin,
    });

    const deviceToken = await mintDeviceJwt(node.user_id, networkId, node.id, c.env);
    await auditLog(c, {
      network_id: networkId,
      actor_user_id: parsed.data.auth_key ? null : actorUserId,
      actor_node_id: node.id,
      action: "node.registered",
      target_type: "node",
      target_id: node.id,
      metadata: {
        name: node.name,
        via_auth_key: Boolean(parsed.data.auth_key),
        approved: node.approved,
        re_registered: keyExists,
      },
    });
    if (!keyExists) {
      dispatchNetworkAlert(
        c.env,
        safeExecutionCtx(c),
        { id: network.id, name: network.name, do_id: network.do_id },
        node.approved
          ? {
              type: "device.registered",
              title: `Device registered: ${node.name}`,
              summary: `${node.name} joined ${network.name} (${node.ipv4_cidr}).`,
              actor: actorUserId,
              metadata: { node_id: node.id, os: node.os || null, ip: node.ipv4_cidr },
            }
          : {
              type: "device.pending",
              title: `Device awaiting approval: ${node.name}`,
              summary: `${node.name} registered on ${network.name} and requires admin approval.`,
              actor: actorUserId,
              metadata: { node_id: node.id, os: node.os || null },
            },
      );
    }
    return c.json(
      {
        node,
        device_token: deviceToken,
        dns_suffix: network.dns_suffix,
        network_name: network.name,
        cidr_prefix: network.cidr_prefix,
      },
      201,
    );
  } catch (err) {
    if (consumedAuthKeyId) {
      await refundAuthKeyById(c.env.DB, consumedAuthKeyId).catch((refundErr) => {
        jsonLog("error", "auth_key.refund_failed", {
          request_id: c.get("requestId") || null,
          network_id: networkId,
          auth_key_id: consumedAuthKeyId,
          error: refundErr instanceof Error ? refundErr.message : "unknown_error",
        });
      });
    }
    const rawMsg = err instanceof Error ? err.message : "";
    jsonLog("error", "node.register_failed", {
      request_id: c.get("requestId") || null,
      network_id: networkId,
      error: rawMsg,
    });
    if (rawMsg.includes("UNIQUE")) {
      return c.json({ error: "Public key or device name is already registered." }, 409);
    }
    return c.json({ error: "Failed to register node." }, 400);
  }
});

app.get("/v1/networks/:networkId/nodes", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const membership = await requireNetworkMember(c.env.DB, c.req.param("networkId"), claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const nodes = await listAllNodes(stub);
  return c.json({ nodes });
});

app.post("/v1/networks/:networkId/nodes/bulk", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const parsed = bulkNodesSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const key_expires_at =
    parsed.data.action === "disable_key_expiry"
      ? null
      : parsed.data.action === "extend_key"
        ? Date.now() + (parsed.data.renew_key_days ?? 180) * 86_400_000
        : undefined;

  const result = await stub.bulkOperateNodes({
    node_ids: parsed.data.node_ids,
    action: parsed.data.action,
    tags: parsed.data.tags,
    key_expires_at,
  });

  if (result.deleted_ids.length > 0) {
    const chunkSize = 50;
    for (let i = 0; i < result.deleted_ids.length; i += chunkSize) {
      const chunk = result.deleted_ids.slice(i, i + chunkSize);
      const placeholders = chunk.map(() => "?").join(",");
      const tunnelRows = await c.env.DB.prepare(
        `SELECT cf_zone_id, cf_dns_record_id FROM tunnels WHERE network_id = ? AND node_id IN (${placeholders})`,
      )
        .bind(networkId, ...chunk)
        .all<{ cf_zone_id: string | null; cf_dns_record_id: string | null }>();
      await cleanupTunnelDnsRecords(c.env, membership.network, tunnelRows.results ?? []);
      await c.env.DB.prepare(
        `DELETE FROM tunnels WHERE network_id = ? AND node_id IN (${placeholders})`,
      )
        .bind(networkId, ...chunk)
        .run();
    }
  }

  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: `nodes.bulk_${parsed.data.action}`,
    target_type: "network",
    target_id: networkId,
    metadata: {
      count: result.count,
      affected_ids: result.affected_ids.slice(0, 50),
      skipped_count: result.skipped_ids.length,
    },
  });

  return c.json({ ok: true, ...result });
});

app.get("/v1/networks/:networkId/nodes/export", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  const formatRaw = (c.req.query("format") ?? "csv").toLowerCase();
  if (formatRaw !== "csv" && formatRaw !== "json" && formatRaw !== "ssh_config") {
    return c.json({ error: "Invalid format. Use csv, json, or ssh_config (Ansible/Terraform require Wirebeam Fleet)." }, 400);
  }
  const format = formatRaw as "csv" | "json" | "ssh_config";

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const allNodes = await stub.listNodes({ limit: 5000 });
  const statusQ = c.req.query("status");
  const tagQ = (c.req.query("tag") ?? "").trim();
  const approvedQ = c.req.query("approved");
  const quarantinedQ = c.req.query("quarantined");
  const searchQ = (c.req.query("search") ?? "").trim().toLowerCase();

  const nodes = allNodes.filter((n: NodeRecord) => {
    if (statusQ === "online" && !n.online) return false;
    if (statusQ === "offline" && n.online) return false;
    if (approvedQ === "true" && !n.approved) return false;
    if (approvedQ === "false" && n.approved) return false;
    if (quarantinedQ === "true" && !n.quarantined) return false;
    if (quarantinedQ === "false" && n.quarantined) return false;
    if (tagQ && !(n.tags || []).includes(tagQ)) return false;
    if (searchQ) {
      const hay = `${n.name} ${n.ipv4_cidr} ${n.os ?? ""} ${n.client_version ?? ""} ${(n.tags || []).join(" ")}`.toLowerCase();
      if (!hay.includes(searchQ)) return false;
    }
    return true;
  });

  const slug = membership.network.name.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "") || "network";
  const dnsSuffix = membership.network.dns_suffix;

  setNoStore(c);
  if (format === "json") {
    c.header("Content-Type", "application/json; charset=utf-8");
    c.header("Content-Disposition", `attachment; filename="wirebeam-${slug}-devices.json"`);
    return c.body(JSON.stringify({ network: membership.network.name, dns_suffix: dnsSuffix, nodes }, null, 2));
  }

  if (format === "ssh_config") {
    const blocks = nodes.map((n) => {
      const ip = n.ipv4_cidr.split("/")[0];
      return `Host ${n.name}\n  HostName ${n.name}.${dnsSuffix}\n  # Wirebeam IP: ${ip}\n`;
    });
    c.header("Content-Type", "text/plain; charset=utf-8");
    c.header("Content-Disposition", `attachment; filename="wirebeam-${slug}-ssh_config"`);
    return c.body(blocks.join("\n"));
  }

  // Default: CSV (formula-injection safe)
  const header = ["id", "name", "fqdn", "ipv4", "online", "approved", "quarantined", "is_exit_node", "os", "client_version", "tags", "last_seen", "key_expires_at"];
  const rows = [
    header.map(csvEscapeCell).join(","),
    ...nodes.map((n) =>
      [
        n.id,
        n.name,
        `${n.name}.${dnsSuffix}`,
        n.ipv4_cidr.split("/")[0],
        n.online,
        n.approved,
        Boolean(n.quarantined),
        n.is_exit_node,
        n.os ?? "",
        n.client_version ?? "",
        (n.tags || []).join(";"),
        n.last_seen,
        n.key_expires_at ?? "",
      ]
        .map(csvEscapeCell)
        .join(","),
    ),
  ];
  c.header("Content-Type", "text/csv; charset=utf-8");
  c.header("Content-Disposition", `attachment; filename="wirebeam-${slug}-devices.csv"`);
  return c.body(rows.join("\n") + "\n");
});


app.patch("/v1/networks/:networkId/nodes/:nodeId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const nodeId = c.req.param("nodeId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const parsed = patchNodeSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const patch: {
    name?: string;
    approved?: boolean;
    is_exit_node?: boolean;
    tags?: string[];
    key_expires_at?: number | null;
  } = {};
  if (typeof parsed.data.name === "string") patch.name = parsed.data.name;
  if (typeof parsed.data.approved === "boolean") patch.approved = parsed.data.approved;
  if (typeof parsed.data.is_exit_node === "boolean") patch.is_exit_node = parsed.data.is_exit_node;
  if (Array.isArray(parsed.data.tags)) patch.tags = parsed.data.tags;
  if (typeof parsed.data.disable_key_expiry === "boolean") {
    patch.key_expires_at = parsed.data.disable_key_expiry ? null : Date.now() + 180 * 86_400_000;
  } else if (typeof parsed.data.renew_key_days === "number") {
    patch.key_expires_at = Date.now() + parsed.data.renew_key_days * 86_400_000;
  }

  let updateRes: Awaited<ReturnType<typeof stub.updateNode>>;
  try {
    updateRes = await stub.updateNode(nodeId, patch);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Could not update device.";
    return c.json({ error: msg }, 409);
  }
  const node = updateRes.node;
  if (!node) return c.json({ error: "Node not found." }, 404);

  const actorIp = c.req.header("cf-connecting-ip") ?? null;
  const uaRaw = c.req.header("user-agent") ?? null;
  const userAgent = uaRaw ? uaRaw.slice(0, 256) : null;
  const requestId = c.get("requestId") || null;
  const now = Date.now();
  const auditEntries: Array<{ action: string; metadata: Record<string, unknown> }> = [];
  if (typeof parsed.data.name === "string") {
    auditEntries.push({ action: "node.renamed", metadata: { name: parsed.data.name } });
  }
  if (typeof parsed.data.approved === "boolean") {
    auditEntries.push({ action: parsed.data.approved ? "node.approved" : "node.revoked", metadata: {} });
  }
  if (typeof parsed.data.is_exit_node === "boolean") {
    auditEntries.push({ action: "node.exit_node_updated", metadata: { is_exit_node: parsed.data.is_exit_node } });
  }
  if (Array.isArray(parsed.data.tags)) {
    auditEntries.push({ action: "node.tags_updated", metadata: { tags: parsed.data.tags } });
  }
  if (typeof parsed.data.disable_key_expiry === "boolean") {
    auditEntries.push({
      action: "node.key_expiry_updated",
      metadata: { disable_key_expiry: parsed.data.disable_key_expiry, key_expires_at: patch.key_expires_at ?? null },
    });
  } else if (typeof parsed.data.renew_key_days === "number") {
    auditEntries.push({
      action: "node.key_expiry_updated",
      metadata: { renew_key_days: parsed.data.renew_key_days, key_expires_at: patch.key_expires_at ?? null },
    });
  }
  if (auditEntries.length > 0) {
    try {
      await c.env.DB.batch(
        auditEntries.map((entry) =>
          c.env.DB.prepare(
            `INSERT INTO audit_logs (
               id, network_id, actor_user_id, actor_node_id, action, target_type, target_id,
               metadata_json, actor_ip, user_agent, request_id, outcome, created_at
             ) VALUES (?, ?, ?, NULL, ?, 'node', ?, ?, ?, ?, ?, 'success', ?)`,
          ).bind(
            randomId("aud"),
            networkId,
            claims.sub,
            entry.action,
            nodeId,
            JSON.stringify(entry.metadata),
            actorIp,
            userAgent,
            requestId,
            now,
          ),
        ),
      );
    } catch (err) {
      jsonLog("error", "audit.batch_insert_failed", {
        network_id: networkId,
        node_id: nodeId,
        error: err instanceof Error ? err.message : "unknown_error",
      });
    }
  }
  return c.json({ node });
});

app.delete("/v1/networks/:networkId/nodes/:nodeId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const nodeId = c.req.param("nodeId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const deleted = await stub.deleteNode(nodeId);
  if (!deleted) return c.json({ error: "Node not found." }, 404);

  // 0.18: Clean up tunnels and managed DNS associated with the deleted node.
  const tunnelRows = await c.env.DB.prepare(
    "SELECT cf_zone_id, cf_dns_record_id FROM tunnels WHERE network_id = ? AND node_id = ?",
  )
    .bind(networkId, nodeId)
    .all<{ cf_zone_id: string | null; cf_dns_record_id: string | null }>();
  await cleanupTunnelDnsRecords(c.env, membership.network, tunnelRows.results ?? []);
  await c.env.DB.prepare("DELETE FROM tunnels WHERE network_id = ? AND node_id = ?")
    .bind(networkId, nodeId)
    .run();

  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: "node.deleted",
    target_type: "node",
    target_id: nodeId,
  });

  return c.json({ deleted: true });
});

app.post("/v1/networks/:networkId/nodes/:nodeId/move", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const sourceNetworkId = c.req.param("networkId");
  const nodeId = c.req.param("nodeId");
  const parsed = moveNodeSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }
  const targetNetworkId = parsed.data.target_network_id;
  if (targetNetworkId === sourceNetworkId) {
    return c.json({ error: "Select a different destination network." }, 400);
  }

  const srcMembership = await requireNetworkMember(c.env.DB, sourceNetworkId, claims.sub);
  if (!srcMembership) return c.json({ error: "Source network not found or access denied." }, 404);
  if (srcMembership.role === "member") {
    return c.json({ error: "Owner or admin role required on source network." }, 403);
  }

  const dstMembership = await requireNetworkMember(c.env.DB, targetNetworkId, claims.sub);
  if (!dstMembership) return c.json({ error: "Destination network not found or access denied." }, 404);
  if (dstMembership.role === "member") {
    return c.json({ error: "Owner or admin role required on destination network." }, 403);
  }

  const srcStub = c.env.NETWORK_DO.getByName(srcMembership.network.do_id);
  const srcNode = await srcStub.getNode(nodeId);
  if (!srcNode) return c.json({ error: "Node not found." }, 404);

  const tunnelCount = await c.env.DB.prepare(
    "SELECT COUNT(*) as cnt FROM tunnels WHERE network_id = ? AND node_id = ?",
  )
    .bind(sourceNetworkId, nodeId)
    .first<{ cnt: number }>();
  if ((tunnelCount?.cnt ?? 0) > 0) {
    return c.json(
      { error: "Remove active HTTPS tunnels on this device before moving it to another network." },
      409,
    );
  }

  const dstStub = c.env.NETWORK_DO.getByName(dstMembership.network.do_id);
  const newNodeId = randomId("node");
  let newNode;
  try {
    newNode = await dstStub.registerNode({
      id: newNodeId,
      user_id: srcNode.user_id,
      name: srcNode.name,
      wg_public_key: srcNode.wg_public_key,
      cidr_prefix: dstMembership.network.cidr_prefix,
      dns_suffix: dstMembership.network.dns_suffix,
      network_name: dstMembership.network.name,
      tags: srcNode.tags,
      endpoints: srcNode.endpoints,
      approved: true,
      is_exit_node: srcNode.is_exit_node,
      ephemeral: srcNode.ephemeral,
      client_version: srcNode.client_version ?? null,
      os: srcNode.os ?? null,
      egress_ip: srcNode.egress_ip ?? null,
      caller_is_admin: true,
    });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : "";
    jsonLog("error", "node.move_failed", {
      request_id: c.get("requestId") || null,
      source_network_id: sourceNetworkId,
      target_network_id: targetNetworkId,
      node_id: nodeId,
      error: rawMsg,
    });
    if (rawMsg.includes("UNIQUE")) {
      return c.json({ error: "Device public key or name already exists on destination network." }, 409);
    }
    return c.json({ error: "Failed to register node on destination network." }, 400);
  }

  const deviceToken = await mintDeviceJwt(newNode.user_id, targetNetworkId, newNode.id, c.env);
  const liveNotified = await srcStub.notifyNodeMoved(nodeId, {
    target_network_id: targetNetworkId,
    target_network_name: dstMembership.network.name,
    node_id: newNode.id,
    node_name: newNode.name,
    dns_suffix: dstMembership.network.dns_suffix,
    cidr_prefix: dstMembership.network.cidr_prefix,
    ipv4_cidr: newNode.ipv4_cidr,
    device_token: deviceToken,
  });

  try {
    await srcStub.deleteNode(nodeId);
  } catch (err) {
    await dstStub.deleteNode(newNode.id).catch(() => {});
    jsonLog("error", "node.move_source_delete_failed", {
      request_id: c.get("requestId") || null,
      source_network_id: sourceNetworkId,
      target_network_id: targetNetworkId,
      node_id: nodeId,
      error: err instanceof Error ? err.message : "unknown_error",
    });
    return c.json({ error: "Failed to remove device from source network; move rolled back." }, 502);
  }

  const now = Date.now();
  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
       VALUES (?, ?, ?, 'node.moved', 'node', ?, ?, ?)`,
    ).bind(
      randomId("aud"),
      sourceNetworkId,
      claims.sub,
      nodeId,
      JSON.stringify({
        direction: "out",
        node_name: srcNode.name,
        target_network_id: targetNetworkId,
        target_node_id: newNode.id,
        live_notified: liveNotified,
      }),
      now,
    ),
    c.env.DB.prepare(
      `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
       VALUES (?, ?, ?, 'node.moved', 'node', ?, ?, ?)`,
    ).bind(
      randomId("aud"),
      targetNetworkId,
      claims.sub,
      newNode.id,
      JSON.stringify({
        direction: "in",
        node_name: newNode.name,
        source_network_id: sourceNetworkId,
        source_node_id: nodeId,
        live_notified: liveNotified,
      }),
      now,
    ),
  ]);

  return c.json({
    node: newNode,
    target_network: dstMembership.network,
    live_notified: liveNotified,
  });
});

// ---- Scoped Egress Routes & Public IP Discovery ----

app.get("/v1/my-ip", (c) => {
  return c.json({ ip: c.req.header("cf-connecting-ip") ?? null });
});

app.get("/v1/networks/:networkId/egress-routes", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const membership = await requireNetworkMember(c.env.DB, c.req.param("networkId"), claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const egress_routes = await stub.listEgressRoutes();
  return c.json({ egress_routes });
});

app.post("/v1/networks/:networkId/egress-routes", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const parsed = upsertEgressRouteSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  try {
    const egress_route = await stub.upsertEgressRoute({
      ...parsed.data,
      mesh_cidr: membership.network.cidr_prefix,
    });
    await auditLog(c, {
      network_id: networkId,
      actor_user_id: claims.sub,
      action: "egress_route.upserted",
      target_type: "egress_route",
      target_id: egress_route.id,
      metadata: {
        cidr: egress_route.cidr,
        exit_node_id: egress_route.exit_node_id,
        src_tag: egress_route.src_tag,
        enabled: egress_route.enabled,
      },
    });
    return c.json({ egress_route }, 201);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to save egress route.";
    return c.json({ error: msg }, 400);
  }
});

app.delete("/v1/networks/:networkId/egress-routes/:routeId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const routeId = c.req.param("routeId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const deleted = await stub.deleteEgressRoute(routeId);
  if (!deleted) return c.json({ error: "Egress route not found." }, 404);
  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: "egress_route.deleted",
    target_type: "egress_route",
    target_id: routeId,
  });
  return c.json({ deleted: true });
});

// ---- Hosted Pro Extension Routes (forwarded to private wirebeam-cloud via CLOUD_PRO) ----

app.all("/pro/internal/*", (c) => c.json({ error: "Not found." }, 404));
app.all("/pro/*", forwardToCloudPro);
app.get("/.well-known/openid-configuration", forwardToCloudPro);
app.get("/.well-known/jwks.json", forwardToCloudPro);
app.all("/oauth/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/apps", forwardToCloudPro);
app.all("/v1/networks/:networkId/apps/*", forwardToCloudPro);
app.all("/v1/billing/*", forwardToCloudPro);
app.all("/v1/mesh-ai/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/ai", forwardToCloudPro);
app.all("/v1/networks/:networkId/ai/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/integrations/cloudflare", forwardToCloudPro);
app.all("/v1/networks/:networkId/integrations/cloudflare/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/tunnels/:tunnelId/custom-domain", forwardToCloudPro);
app.all("/v1/networks/:networkId/tunnels/:tunnelId/verify-dns", forwardToCloudPro);
app.all("/v1/networks/:networkId/tunnels/:tunnelId/repair-dns", forwardToCloudPro);
app.all("/v1/networks/:networkId/reports", forwardToCloudPro);
// Hosted Fleet Extension Routes (paywalled behind wirebeam-cloud via CLOUD_PRO)
app.all("/v1/networks/:networkId/fleet", forwardToCloudPro);
app.all("/v1/networks/:networkId/fleet/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/fleet-policy", forwardToCloudPro);
app.all("/v1/networks/:networkId/fleet-policy/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/ipam", forwardToCloudPro);
app.all("/v1/networks/:networkId/ipam/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/api-tokens", forwardToCloudPro);
app.all("/v1/networks/:networkId/api-tokens/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/webhooks", forwardToCloudPro);
app.all("/v1/networks/:networkId/webhooks/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/config/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/sso-providers", forwardToCloudPro);
app.all("/v1/networks/:networkId/sso-providers/*", forwardToCloudPro);
app.all("/v1/networks/:networkId/auth-keys/:keyId/snippets", forwardToCloudPro);
app.get("/v1/auth/sso/discover", forwardToCloudPro);

// ---- HTTPS Edge Tunnels ----

app.get("/v1/tunnels/auth", async (c) => {
  return handleTunnelAuthHandoff(c.req.raw, c.env);
});

app.get("/v1/networks/:networkId/tunnels", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims) return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  let network: NetworkRow | null = null;
  let isAdmin = false;
  if (claims.scope === "user") {
    const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
    if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
    network = membership.network;
    isAdmin = membership.role !== "member";
  } else if (claims.scope === "device" && claims.network_id === networkId && claims.node_id) {
    network = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
      .bind(networkId)
      .first<NetworkRow>();
    if (!network) return c.json({ error: "Network not found." }, 404);
  } else {
    return c.json({ error: "Unauthorized" }, 401);
  }

  const stub = c.env.NETWORK_DO.getByName(network.do_id);
  const nodes = await listAllNodes(stub);
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));

  // 0.3: Device-authenticated GET must verify node exists, is approved, and key is not expired.
  if (claims.scope === "device") {
    const devNode = nodeMap.get(claims.node_id!);
    if (!devNode) return c.json({ error: "Node not found." }, 404);
    if (!devNode.approved) {
      return c.json({ error: "Node must be approved to list tunnels.", code: "node_not_approved" }, 403);
    }
    if (devNode.key_expired) {
      return c.json({ error: "Device key expired.", code: "key_expired" }, 403);
    }
  }

  const limitRaw = Number(c.req.query("limit") ?? 200);
  const offsetRaw = Number(c.req.query("offset") ?? 0);
  const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(500, Math.floor(limitRaw))) : 200;
  const offset = Number.isFinite(offsetRaw) ? Math.max(0, Math.floor(offsetRaw)) : 0;
  const baseDomain = getTunnelBaseDomain(c.env);
  const baseDomains = getTunnelBaseDomains(c.env);
  const rows = await c.env.DB.prepare(
    "SELECT * FROM tunnels WHERE network_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
  )
    .bind(networkId, limit, offset)
    .all<TunnelDbRow>();

  const tunnels = (rows.results ?? []).map((row) => {
    const node = nodeMap.get(row.node_id);
    const rec = rowToTunnel(row, baseDomain);
    // 0.18: Redact internal Cloudflare DNS identifiers from non-admin/device callers.
    if (!isAdmin) {
      rec.cf_zone_id = null;
      rec.cf_dns_record_id = null;
      rec.cf_dns_target = null;
    }
    return {
      ...rec,
      node_name: node?.name,
      node_online: node?.online ?? false,
    };
  });

  const tunnelNetworkSuffix = getNetworkTunnelSuffix(network);
  return c.json({
    tunnels,
    tunnel_base_domain: baseDomain,
    tunnel_base_domains: baseDomains,
    tunnel_network_suffix: tunnelNetworkSuffix,
  });
});

app.post("/v1/networks/:networkId/tunnels", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims) return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  let network: NetworkRow | null = null;
  let isDevice = false;

  if (claims.scope === "user") {
    const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
    if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
    if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);
    network = membership.network;
  } else if (claims.scope === "device" && claims.network_id === networkId && claims.node_id) {
    network = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
      .bind(networkId)
      .first<NetworkRow>();
    if (!network) return c.json({ error: "Network not found." }, 404);
    isDevice = true;
  } else {
    return c.json({ error: "Unauthorized" }, 401);
  }

  const parsed = createTunnelSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  const targetNodeId = isDevice ? claims.node_id! : (parsed.data.node_id ?? "");
  if (isDevice && parsed.data.node_id && parsed.data.node_id !== claims.node_id) {
    return c.json({ error: "Devices can only create tunnels for themselves." }, 403);
  }
  if (!targetNodeId) {
    return c.json({ error: "node_id is required." }, 400);
  }

  const stub = c.env.NETWORK_DO.getByName(network.do_id);
  const node = await stub.getNode(targetNodeId);
  if (!node) {
    return c.json({ error: "Target device not found in this network." }, 404);
  }

  // 0.3: Enforce node approval, key expiry, and member policy on device-scoped tunnel creation.
  let targetHost: string;
  try {
    targetHost = validateTunnelTargetHost(parsed.data.target_host ?? "127.0.0.1", network.cidr_prefix);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Invalid target host." }, 400);
  }

  if (isDevice) {
    if (!node.approved) {
      return c.json({ error: "Node must be approved to create tunnels.", code: "node_not_approved" }, 403);
    }
    if (node.key_expired) {
      return c.json({ error: "Device key expired.", code: "key_expired" }, 403);
    }
    const ownerMembership = await requireNetworkMember(c.env.DB, networkId, node.user_id);
    if (!ownerMembership || ownerMembership.role === "member") {
      if (parsed.data.access_mode === "public") {
        return c.json({ error: "Only owner/admin devices may create public tunnels." }, 403);
      }
      if (targetHost !== "127.0.0.1" && targetHost !== "localhost") {
        return c.json({ error: "Only owner/admin devices may target non-loopback hosts." }, 403);
      }
    }
  }

  // 6.12: Reject tunnel creation when TUNNEL_BASE_DOMAINS is unconfigured.
  const allowedDomains = getTunnelBaseDomains(c.env);
  if (allowedDomains.length === 0) {
    return c.json({ error: "Tunnels are not configured on this control plane." }, 503);
  }
  let domain = allowedDomains[0]!;
  if (parsed.data.domain !== undefined && parsed.data.domain.trim().length > 0) {
    const requested = parsed.data.domain.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
    if (!allowedDomains.includes(requested)) {
      return c.json(
        { error: `Invalid tunnel domain "${requested}". Allowed domains: ${allowedDomains.join(", ")}.` },
        400,
      );
    }
    domain = requested;
  }

  const networkSuffix = getNetworkTunnelSuffix(network);
  const slug = composeNetworkTunnelSlug(parsed.data.slug, node.name, networkSuffix);
  if (!slug) {
    return c.json(
      { error: "Invalid tunnel slug (1-32 chars, lowercase letters, digits, hyphens; combined hostname must be <= 63 chars)." },
      400,
    );
  }

  const id = randomId("tun");
  const now = Date.now();
  const enabled = parsed.data.enabled === false ? 0 : 1;
  const label = (parsed.data.label ?? "").trim().slice(0, 64);

  const customHostname: string | null = null;
  const cfZoneId: string | null = null;
  const cfDnsRecordId: string | null = null;
  const cfDnsTarget: string | null = null;
  const cfDnsStatus: TunnelDnsStatus = "";
  const cfDnsCheckedAt: number | null = null;

  try {
    await c.env.DB.prepare(
      `INSERT INTO tunnels (id, network_id, node_id, slug, domain, label, target_host, target_port, target_scheme, access_mode, enabled, created_by, created_at, updated_at, custom_hostname, cf_zone_id, cf_dns_record_id, cf_dns_target, cf_dns_status, cf_dns_checked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        id,
        networkId,
        targetNodeId,
        slug,
        domain,
        label,
        targetHost,
        parsed.data.target_port,
        parsed.data.target_scheme,
        parsed.data.access_mode,
        enabled,
        claims.sub,
        now,
        now,
        customHostname,
        cfZoneId,
        cfDnsRecordId,
        cfDnsTarget,
        cfDnsStatus,
        cfDnsCheckedAt,
      )
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/UNIQUE constraint/i.test(msg)) {
      const fqdn = domain ? `${slug}.${domain}` : slug;
      return c.json({ error: `Tunnel "${fqdn}" is already taken.` }, 409);
    }
    throw err;
  }

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, actor_node_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, ?, 'tunnel.created', 'tunnel', ?, ?, ?)`,
  )
    .bind(
      randomId("aud"),
      networkId,
      isDevice ? null : claims.sub,
      isDevice ? claims.node_id! : null,
      id,
      JSON.stringify({
        slug,
        domain,
        custom_hostname: customHostname,
        node_id: targetNodeId,
        target: `${parsed.data.target_scheme}://${targetHost}:${parsed.data.target_port}`,
        access_mode: parsed.data.access_mode,
      }),
      now,
    )
    .run();

  const row: TunnelDbRow = {
    id,
    network_id: networkId,
    node_id: targetNodeId,
    slug,
    domain,
    label,
    target_host: targetHost,
    target_port: parsed.data.target_port,
    target_scheme: parsed.data.target_scheme,
    access_mode: parsed.data.access_mode,
    enabled,
    created_by: claims.sub,
    created_at: now,
    updated_at: now,
    custom_hostname: customHostname,
    cf_zone_id: cfZoneId,
    cf_dns_record_id: cfDnsRecordId,
    cf_dns_target: cfDnsTarget,
    cf_dns_status: cfDnsStatus,
    cf_dns_checked_at: cfDnsCheckedAt,
  };

  const tunnelRecord = rowToTunnel(row, getTunnelBaseDomain(c.env));
  const actorLabel = isDevice ? node.name : claims.sub;
  dispatchNetworkAlert(
    c.env,
    safeExecutionCtx(c),
    { id: network.id, name: network.name, do_id: network.do_id },
    {
      type: "tunnel.created",
      title: `HTTPS tunnel created: ${slug}`,
      summary: `Created ${parsed.data.access_mode} tunnel ${tunnelRecord.url ?? slug} -> ${parsed.data.target_scheme}://${targetHost}:${parsed.data.target_port}.`,
      actor: actorLabel,
      metadata: {
        tunnel_id: id,
        url: tunnelRecord.url ?? null,
        access_mode: parsed.data.access_mode,
        node: node.name,
      },
    },
  );
  if (parsed.data.access_mode === "public") {
    dispatchNetworkAlert(
      c.env,
      safeExecutionCtx(c),
      { id: network.id, name: network.name, do_id: network.do_id },
      {
        type: "tunnel.public_enabled",
        title: `Public tunnel enabled: ${slug}`,
        summary: `Tunnel ${tunnelRecord.url ?? slug} is now publicly accessible to anyone with the link.`,
        actor: actorLabel,
        metadata: {
          tunnel_id: id,
          url: tunnelRecord.url ?? null,
          node: node.name,
        },
      },
    );
  }

  return c.json(
    {
      tunnel: {
        ...tunnelRecord,
        node_name: node.name,
        node_online: node.online,
      },
    },
    201,
  );
});

app.patch("/v1/networks/:networkId/tunnels/:tunnelId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims) return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const tunnelId = c.req.param("tunnelId");

  let network: NetworkRow | null = null;
  let isDevice = false;
  if (claims.scope === "user") {
    const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
    if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
    if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);
    network = membership.network;
  } else if (claims.scope === "device" && claims.network_id === networkId && claims.node_id) {
    network = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
      .bind(networkId)
      .first<NetworkRow>();
    if (!network) return c.json({ error: "Network not found." }, 404);
    isDevice = true;
  } else {
    return c.json({ error: "Unauthorized" }, 401);
  }

  const existing = await c.env.DB.prepare(
    "SELECT * FROM tunnels WHERE id = ? AND network_id = ?",
  )
    .bind(tunnelId, networkId)
    .first<TunnelDbRow>();
  if (!existing) return c.json({ error: "Tunnel not found." }, 404);
  if (isDevice && existing.node_id !== claims.node_id) {
    return c.json({ error: "Devices can only update their own tunnels." }, 403);
  }

  const parsed = patchTunnelSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  let nextHost = existing.target_host;
  if (parsed.data.target_host !== undefined) {
    try {
      nextHost = validateTunnelTargetHost(parsed.data.target_host, network.cidr_prefix);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "Invalid target host." }, 400);
    }
  }

  // 0.3: Enforce node approval, key expiry, and member policy on device-scoped tunnel PATCH.
  if (isDevice) {
    const stub = c.env.NETWORK_DO.getByName(network.do_id);
    const devNode = await stub.getNode(claims.node_id!);
    if (!devNode) return c.json({ error: "Node not found." }, 404);
    if (!devNode.approved) {
      return c.json({ error: "Node must be approved to update tunnels.", code: "node_not_approved" }, 403);
    }
    if (devNode.key_expired) {
      return c.json({ error: "Device key expired.", code: "key_expired" }, 403);
    }
    const ownerMembership = await requireNetworkMember(c.env.DB, networkId, devNode.user_id);
    if (!ownerMembership || ownerMembership.role === "member") {
      if (parsed.data.access_mode === "public") {
        return c.json({ error: "Only owner/admin devices may enable public tunnels." }, 403);
      }
      if (parsed.data.target_host !== undefined && nextHost !== "127.0.0.1" && nextHost !== "localhost") {
        return c.json({ error: "Only owner/admin devices may target non-loopback hosts." }, 403);
      }
    }
  }

  const nextLabel = parsed.data.label !== undefined ? parsed.data.label.trim().slice(0, 64) : existing.label;
  const nextPort = parsed.data.target_port ?? existing.target_port;
  const nextScheme = parsed.data.target_scheme ?? existing.target_scheme;
  const nextAccess = parsed.data.access_mode ?? existing.access_mode;
  const nextEnabled = parsed.data.enabled !== undefined ? (parsed.data.enabled ? 1 : 0) : existing.enabled;
  const now = Date.now();

  await c.env.DB.prepare(
    `UPDATE tunnels
     SET label = ?, target_host = ?, target_port = ?, target_scheme = ?, access_mode = ?, enabled = ?, updated_at = ?
     WHERE id = ? AND network_id = ?`,
  )
    .bind(nextLabel, nextHost, nextPort, nextScheme, nextAccess, nextEnabled, now, tunnelId, networkId)
    .run();

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, actor_node_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, ?, 'tunnel.updated', 'tunnel', ?, ?, ?)`,
  )
    .bind(
      randomId("aud"),
      networkId,
      isDevice ? null : claims.sub,
      isDevice ? claims.node_id! : null,
      tunnelId,
      JSON.stringify({ access_mode: nextAccess, enabled: nextEnabled === 1 }),
      now,
    )
    .run();

  const updated: TunnelDbRow = {
    ...existing,
    label: nextLabel,
    target_host: nextHost,
    target_port: nextPort,
    target_scheme: nextScheme,
    access_mode: nextAccess,
    enabled: nextEnabled,
    updated_at: now,
  };

  const tunnelRecord = rowToTunnel(updated, getTunnelBaseDomain(c.env));
  if (existing.access_mode !== "public" && nextAccess === "public") {
    dispatchNetworkAlert(
      c.env,
      safeExecutionCtx(c),
      { id: network.id, name: network.name, do_id: network.do_id },
      {
        type: "tunnel.public_enabled",
        title: `Public tunnel enabled: ${updated.slug}`,
        summary: `Tunnel ${tunnelRecord.url ?? updated.slug} was switched from private to public access.`,
        actor: isDevice ? claims.node_id! : claims.sub,
        metadata: {
          tunnel_id: updated.id,
          url: tunnelRecord.url ?? null,
        },
      },
    );
  }

  return c.json({ tunnel: tunnelRecord });
});

app.delete("/v1/networks/:networkId/tunnels/:tunnelId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims) return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const tunnelId = c.req.param("tunnelId");

  let isDevice = false;
  let networkForCleanup: { id: string; do_id: string } | null = null;
  if (claims.scope === "user") {
    const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
    if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
    if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);
    networkForCleanup = membership.network;
  } else if (claims.scope === "device" && claims.network_id === networkId && claims.node_id) {
    isDevice = true;
    const netRow = await c.env.DB.prepare("SELECT id, do_id FROM networks WHERE id = ?")
      .bind(networkId)
      .first<{ id: string; do_id: string }>();
    if (!netRow) return c.json({ error: "Network not found." }, 404);
    // 0.3: Verify device exists, is approved, and key is not expired.
    const devNode = await c.env.NETWORK_DO.getByName(netRow.do_id).getNode(claims.node_id);
    if (!devNode) return c.json({ error: "Node not found." }, 404);
    if (!devNode.approved) {
      return c.json({ error: "Node must be approved to delete tunnels.", code: "node_not_approved" }, 403);
    }
    if (devNode.key_expired) {
      return c.json({ error: "Device key expired.", code: "key_expired" }, 403);
    }
    networkForCleanup = netRow;
  } else {
    return c.json({ error: "Unauthorized" }, 401);
  }

  const existing = await c.env.DB.prepare(
    "SELECT id, node_id, slug, domain, custom_hostname, cf_zone_id, cf_dns_record_id FROM tunnels WHERE id = ? AND network_id = ?",
  )
    .bind(tunnelId, networkId)
    .first<{
      id: string;
      node_id: string;
      slug: string;
      domain: string;
      custom_hostname: string | null;
      cf_zone_id: string | null;
      cf_dns_record_id: string | null;
    }>();
  if (!existing) return c.json({ error: "Tunnel not found." }, 404);
  if (isDevice && existing.node_id !== claims.node_id) {
    return c.json({ error: "Devices can only delete their own tunnels." }, 403);
  }

  // Best-effort cleanup of any managed Cloudflare DNS record via CLOUD_PRO (no-op when self-hosted).
  if (networkForCleanup && existing.cf_zone_id && existing.cf_dns_record_id) {
    await cleanupTunnelDnsRecords(c.env, networkForCleanup, [existing]);
  }

  await c.env.DB.prepare("DELETE FROM tunnels WHERE id = ? AND network_id = ?")
    .bind(tunnelId, networkId)
    .run();

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, actor_node_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, ?, 'tunnel.deleted', 'tunnel', ?, ?, ?)`,
  )
    .bind(
      randomId("aud"),
      networkId,
      isDevice ? null : claims.sub,
      isDevice ? claims.node_id! : null,
      tunnelId,
      JSON.stringify({ slug: existing.slug, domain: existing.domain, custom_hostname: existing.custom_hostname }),
      Date.now(),
    )
    .run();

  return c.json({ ok: true, deleted: true });
});

app.get("/v1/networks/:networkId/events", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const membership = await requireNetworkMember(c.env.DB, c.req.param("networkId"), claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const events = await stub.getRecentEvents(c.req.query("node_id") ?? undefined, 50);
  return c.json({ events });
});

// ---- Device JWT Refresh ----

app.post("/v1/networks/:networkId/devices/refresh", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "device" || !claims.node_id || !claims.network_id) {
    return c.json({ error: "Unauthorized device token." }, 401);
  }
  const networkId = c.req.param("networkId");
  if (claims.network_id !== networkId) {
    return c.json({ error: "Device token does not match network." }, 403);
  }

  const network = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
    .bind(networkId)
    .first<NetworkRow>();
  if (!network) return c.json({ error: "Network not found." }, 404);
  if (await isUserSuspended(c.env.DB, network.owner_user_id)) {
    return c.json({ error: "Account suspended." }, 403);
  }

  const stub = c.env.NETWORK_DO.getByName(network.do_id);
  const node = await stub.getNode(claims.node_id);
  if (!node) return c.json({ error: "Node not found." }, 404);
  if (!node.approved) {
    return c.json({ error: "Node must be approved to refresh token.", code: "node_not_approved" }, 403);
  }
  if (node.key_expired) {
    return c.json(
      { error: "Device key expired. Renew or disable key expiry in the Wirebeam dashboard.", code: "key_expired" },
      403,
    );
  }

  const ttlSeconds = 60 * 60 * 24 * 30;
  const deviceToken = await mintDeviceJwt(claims.sub, networkId, node.id, c.env, ttlSeconds);
  await auditLog(c, {
    network_id: networkId,
    actor_node_id: node.id,
    action: "device.token_refreshed",
    target_type: "node",
    target_id: node.id,
  });
  return c.json({ device_token: deviceToken, expires_in: ttlSeconds });
});

// ---- Realtime TURN Credentials (Phase 2) ----

app.post("/v1/networks/:networkId/turn-credentials", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "device" || !claims.node_id || !claims.network_id) {
    return c.json({ error: "Unauthorized device token." }, 401);
  }
  const networkId = c.req.param("networkId");
  if (claims.network_id !== networkId) {
    return c.json({ error: "Device token does not match network." }, 403);
  }

  const network = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
    .bind(networkId)
    .first<NetworkRow>();
  if (!network) return c.json({ error: "Network not found." }, 404);

  const stub = c.env.NETWORK_DO.getByName(network.do_id);
  const node = await stub.getNode(claims.node_id);
  if (!node || !node.approved) {
    return c.json({ error: "Node must be approved to request TURN credentials.", code: "node_not_approved" }, 403);
  }
  if (node.key_expired) {
    return c.json(
      { error: "Device key expired. Renew or disable key expiry in the Wirebeam dashboard.", code: "key_expired" },
      403,
    );
  }

  const parsed = turnCredsSchema.safeParse(await c.req.json().catch(() => ({})));
  const minted = await mintTurnCredentials(c.env, {
    owner_user_id: network.owner_user_id,
    network_id: networkId,
    node_id: claims.node_id,
    reason: parsed.success ? parsed.data.reason : undefined,
    peer_id: parsed.success ? parsed.data.peer_id : undefined,
  });

  if (!minted.ok) {
    const status =
      minted.code === "quota_exceeded" || minted.code === "rate_limited"
        ? 429
        : minted.code === "account_suspended"
          ? 403
          : minted.code === "turn_not_configured"
            ? 503
            : 502;
    if (status === 429) {
      c.header("Retry-After", "60");
    }
    return c.json(minted, status);
  }
  await auditLog(c, {
    network_id: networkId,
    actor_node_id: claims.node_id,
    action: "turn.credentials_issued",
    target_type: "node",
    target_id: claims.node_id,
    metadata: { reason: parsed.success ? parsed.data.reason ?? null : null, ttl_seconds: minted.ttl_seconds },
  });
  return c.json(minted);
});

// ---- Rules ----

app.get("/v1/networks/:networkId/policy", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const membership = await requireNetworkMember(c.env.DB, c.req.param("networkId"), claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const defaultAction = await stub.getDefaultPolicy();
  return c.json({ default_action: defaultAction });
});

app.patch("/v1/networks/:networkId/policy", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const parsed = policySchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "default_action must be 'allow' or 'deny'." }, 400);
  }

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const defaultAction = await stub.setDefaultPolicy(parsed.data.default_action);

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, 'policy.updated', 'network', ?, ?, ?)`,
  )
    .bind(
      randomId("aud"),
      networkId,
      claims.sub,
      networkId,
      JSON.stringify({ default_action: defaultAction }),
      Date.now(),
    )
    .run();

  return c.json({ default_action: defaultAction });
});

app.get("/v1/networks/:networkId/rules", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const membership = await requireNetworkMember(c.env.DB, c.req.param("networkId"), claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const [rules, defaultAction] = await Promise.all([stub.listRules(), stub.getDefaultPolicy()]);
  return c.json({ rules, default_action: defaultAction });
});

app.post("/v1/networks/:networkId/rules", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const parsed = upsertRuleSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const rule = await stub.upsertRule(parsed.data);

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, 'rule.upserted', 'rule', ?, ?, ?)`,
  )
    .bind(randomId("aud"), networkId, claims.sub, rule.id, JSON.stringify({ action: rule.action }), Date.now())
    .run();

  return c.json({ rule }, 201);
});

app.post("/v1/networks/:networkId/rules/apply-batch", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const parsed = applyRulesBatchSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: "Invalid request body.", details: parsed.error.flatten() }, 400);
  }

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const applied = await stub.upsertRulesBatch(parsed.data.rules);
  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: "rules.batch_applied",
    target_type: "rule",
    target_id: networkId,
    metadata: { count: applied.length, rule_ids: applied.map((r) => r.id) },
  });
  return c.json({ applied, count: applied.length }, 201);
});

app.delete("/v1/networks/:networkId/rules/:ruleId", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);

  const networkId = c.req.param("networkId");
  const ruleId = c.req.param("ruleId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);
  if (membership.role === "member") return c.json({ error: "Owner or admin role required." }, 403);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  const deleted = await stub.deleteRule(ruleId);
  if (!deleted) return c.json({ error: "Rule not found." }, 404);
  await auditLog(c, {
    network_id: networkId,
    actor_user_id: claims.sub,
    action: "rule.deleted",
    target_type: "rule",
    target_id: ruleId,
  });
  return c.json({ deleted: true });
});

// ---- Control Plane WebSocket ----

app.get("/v1/networks/:networkId/ws", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "device" || !claims.node_id || !claims.network_id) {
    return c.json({ error: "Unauthorized device token." }, 401);
  }
  const networkId = c.req.param("networkId");
  if (claims.network_id !== networkId) {
    return c.json({ error: "Device token does not match network." }, 403);
  }

  const network = await c.env.DB.prepare("SELECT * FROM networks WHERE id = ?")
    .bind(networkId)
    .first<NetworkRow>();
  if (!network) return c.json({ error: "Network not found." }, 404);
  if (await isUserSuspended(c.env.DB, network.owner_user_id)) {
    return c.json({ error: "Account suspended." }, 403);
  }

  // 0.1: Build a fresh minimal Headers object — NEVER forward client x-wirebeam-* headers.
  const headers = buildWsForwardHeaders(c.req.raw.headers);
  headers.set("x-wirebeam-node-id", claims.node_id);
  headers.set("x-wirebeam-network-dns", network.dns_suffix);
  headers.set("x-wirebeam-network-id", network.id);
  headers.set("x-wirebeam-network-name", network.name);
  headers.set("x-wirebeam-network-cidr", network.cidr_prefix);
  headers.set("x-wirebeam-owner-id", network.owner_user_id);
  const clientIp = c.req.header("cf-connecting-ip");
  if (clientIp) {
    headers.set("x-wirebeam-client-ip", clientIp);
  }

  const stub = c.env.NETWORK_DO.getByName(network.do_id);
  return stub.fetch(new Request(c.req.url, { headers }));
});

app.post("/v1/networks/:networkId/stream-ticket", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  const ticket = await mintStreamTicket(claims.sub, networkId, c.env, 30);
  return c.json({ ticket, expires_in: 30 });
});

app.get("/v1/networks/:networkId/stream", async (c) => {
  const networkId = c.req.param("networkId");
  const hasBearer = /^Bearer\s+.+/i.test((c.req.header("authorization") ?? "").trim());
  const queryTicket = c.req.query("ticket");
  let claims = await authenticateRequest(c.req.raw, c.env);
  let usedCookieAuth = Boolean(claims && !hasBearer);
  if (claims && claims.scope !== "user") {
    claims = null;
    usedCookieAuth = false;
  }
  if (!claims && queryTicket) {
    usedCookieAuth = false;
    try {
      const verified = await verifyJwt<AuthClaims>(queryTicket, readJwtSecrets(c.env));
      if (
        verified &&
        typeof verified.sub === "string" &&
        verified.scope === "stream" &&
        verified.network_id === networkId &&
        typeof verified.tv === "number" &&
        Number.isInteger(verified.tv)
      ) {
        const userRow = await c.env.DB.prepare("SELECT token_version FROM users WHERE id = ?")
          .bind(verified.sub)
          .first<{ token_version: number }>();
        if (userRow && userRow.token_version === verified.tv) {
          claims = verified;
        }
      }
    } catch {
      claims = null;
    }
  }
  if (!claims || (claims.scope !== "user" && claims.scope !== "stream")) {
    return c.json({ error: "Unauthorized" }, 401);
  }
  // 0.11 / 6.12: Prevent CSWSH on cookie-authenticated /stream WebSocket upgrades.
  if (usedCookieAuth) {
    verifyCookieCsrf(c.req.raw, c.env, { requireOriginOrSameOriginFetchSite: true });
  }
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found or access denied." }, 404);

  // 0.1 / 6.0: Minimal WS headers + explicit viewer user ID tag for instant offboarding/logout.
  const headers = buildWsForwardHeaders(c.req.raw.headers);
  headers.set("x-wirebeam-viewer", "1");
  headers.set("x-wirebeam-viewer-user-id", claims.sub);

  const stub = c.env.NETWORK_DO.getByName(membership.network.do_id);
  return stub.fetch(new Request(c.req.url, { headers }));
});

// ---- Release Artifacts (R2) ----

app.get("/releases/:filename", async (c) => {
  const filename = c.req.param("filename");
  if (!/^[a-zA-Z0-9._-]+$/.test(filename)) {
    return c.json({ error: "Invalid filename." }, 400);
  }
  const bucket = (c.env as unknown as { RELEASES?: R2Bucket }).RELEASES;
  if (!bucket) {
    return c.json({ error: "Release storage is not configured." }, 503);
  }
  const obj = await bucket.get(filename);
  if (!obj) {
    return c.json({ error: `Release artifact '${filename}' not found.` }, 404);
  }
  const headers = new Headers();
  obj.writeHttpMetadata(headers);
  if (filename.endsWith(".tar.gz")) headers.set("Content-Type", "application/gzip");
  else if (filename.endsWith(".sha256")) headers.set("Content-Type", "text/plain; charset=utf-8");
  else if (filename.endsWith(".zip")) headers.set("Content-Type", "application/zip");
  else if (filename.endsWith(".dmg")) headers.set("Content-Type", "application/x-apple-diskimage");
  else if (filename.endsWith(".json")) headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set(
    "Cache-Control",
    filename.endsWith(".json") ? "no-cache, max-age=0" : "public, max-age=300",
  );
  return new Response(obj.body, { headers });
});

// ---- Network Alerts & Notifications ----

const alertEventSchema = z.enum([
  "device.pending",
  "device.registered",
  "member.joined",
  "key.created",
  "tunnel.created",
  "tunnel.public_enabled",
  "tunnel.dns_drift",
]);

const networkAlertsSchema = z.object({
  enabled: z.boolean().default(false),
  email_enabled: z.boolean().default(false),
  email_recipients: z.array(z.string().trim().email().max(254)).max(5).default([]),
  webhook_enabled: z.boolean().default(false),
  webhook_url: z.string().trim().max(512).default(""),
  webhook_format: z.enum(["generic", "slack", "discord"]).default("generic"),
  events: z.array(alertEventSchema).max(ALL_ALERT_EVENTS.length).default([]),
});

app.get("/v1/networks/:networkId/alerts", async (c) => {
  setNoStore(c);
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found." }, 404);

  const stub = c.env.NETWORK_DO.get(c.env.NETWORK_DO.idFromName(membership.network.do_id));
  const alerts = await stub.getAlertsConfig();
  const isAdmin = membership.role === "owner" || membership.role === "admin";
  return c.json({
    alerts: isAdmin
      ? { ...alerts, webhook_configured: Boolean(alerts.webhook_url) }
      : { ...alerts, webhook_url: "", webhook_configured: Boolean(alerts.webhook_url) },
    available_events: ALL_ALERT_EVENTS,
  });
});

app.put("/v1/networks/:networkId/alerts", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found." }, 404);
  if (membership.role !== "owner" && membership.role !== "admin") {
    return c.json({ error: "Only network owners or admins can update alert settings." }, 403);
  }

  const parsed = networkAlertsSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json({ error: parsed.error.issues[0]?.message || "Invalid alert settings." }, 400);
  }

  let webhookUrl = "";
  try {
    webhookUrl = validateAlertWebhookUrl(parsed.data.webhook_url, c.env);
  } catch (err) {
    return c.json({ error: err instanceof Error ? err.message : "Invalid webhook URL." }, 400);
  }

  if (parsed.data.webhook_enabled && !webhookUrl) {
    return c.json({ error: "Enter an https:// webhook URL when webhook alerts are enabled." }, 400);
  }

  const dedupedEmails = Array.from(new Set(parsed.data.email_recipients.map((e) => e.toLowerCase())));
  if (parsed.data.email_enabled && dedupedEmails.length === 0) {
    return c.json({ error: "Add at least one email recipient when email alerts are enabled." }, 400);
  }

  const dedupedEvents = Array.from(new Set(parsed.data.events)) as AlertEventType[];

  const stub = c.env.NETWORK_DO.get(c.env.NETWORK_DO.idFromName(membership.network.do_id));
  const alerts = await stub.saveAlertsConfig({
    enabled: parsed.data.enabled,
    email_enabled: parsed.data.email_enabled,
    email_recipients: dedupedEmails,
    webhook_enabled: parsed.data.webhook_enabled,
    webhook_url: webhookUrl,
    webhook_format: parsed.data.webhook_format,
    events: dedupedEvents,
  });

  await c.env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, 'alerts.updated', 'alerts', ?, ?, ?)`,
  )
    .bind(
      randomId("aud"),
      networkId,
      claims.sub,
      networkId,
      JSON.stringify({
        enabled: alerts.enabled,
        email_enabled: alerts.email_enabled,
        email_count: alerts.email_recipients.length,
        webhook_enabled: alerts.webhook_enabled,
        webhook_format: alerts.webhook_format,
        events: alerts.events,
      }),
      Date.now(),
    )
    .run();

  return c.json({ alerts: { ...alerts, webhook_configured: Boolean(alerts.webhook_url) } });
});

app.post("/v1/networks/:networkId/alerts/test", async (c) => {
  const claims = await authenticateRequest(c.req.raw, c.env);
  if (!claims || claims.scope !== "user") return c.json({ error: "Unauthorized" }, 401);
  if (await isUserSuspended(c.env.DB, claims.sub)) return c.json({ error: "Account suspended." }, 403);

  const networkId = c.req.param("networkId");
  const membership = await requireNetworkMember(c.env.DB, networkId, claims.sub);
  if (!membership) return c.json({ error: "Network not found." }, 404);
  if (membership.role !== "owner" && membership.role !== "admin") {
    return c.json({ error: "Only network owners or admins can send test alerts." }, 403);
  }

  // 0.9: Rate-limit test alert dispatches per user and network.
  const limiter = (c.env as unknown as { AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> } }).AUTH_LIMITER;
  if (limiter && typeof limiter.limit === "function") {
    const [uLim, nLim] = await Promise.all([
      limiter.limit({ key: `alert-test:${claims.sub}` }),
      limiter.limit({ key: `alert-test-net:${networkId}` }),
    ]);
    if (!uLim.success || !nLim.success) {
      return rateLimit429(c, "Too many test alert requests. Please wait a minute.");
    }
  }

  const stub = c.env.NETWORK_DO.get(c.env.NETWORK_DO.idFromName(membership.network.do_id));
  const saved = await stub.getAlertsConfig();

  const bodyRaw = await c.req.json().catch(() => ({}));
  let config: NetworkAlertsConfig = saved;
  if (bodyRaw && typeof bodyRaw === "object" && Object.keys(bodyRaw as Record<string, unknown>).length > 0) {
    const parsed = networkAlertsSchema.safeParse(bodyRaw);
    if (!parsed.success) {
      return c.json({ error: parsed.error.issues[0]?.message || "Invalid test alert payload." }, 400);
    }
    let webhookUrl = "";
    try {
      webhookUrl = validateAlertWebhookUrl(parsed.data.webhook_url, c.env);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "Invalid webhook URL." }, 400);
    }
    config = {
      enabled: true,
      email_enabled: parsed.data.email_enabled,
      email_recipients: Array.from(new Set(parsed.data.email_recipients.map((e) => e.toLowerCase()))),
      webhook_enabled: parsed.data.webhook_enabled,
      webhook_url: webhookUrl,
      webhook_format: parsed.data.webhook_format,
      events: Array.from(new Set(parsed.data.events)) as AlertEventType[],
      updated_at: Date.now(),
    };
  }

  if (!config.email_enabled && !config.webhook_enabled) {
    return c.json({ error: "Enable email or webhook alerts before sending a test alert." }, 400);
  }

  const result = await deliverNetworkAlert(
    c.env,
    { id: membership.network.id, name: membership.network.name },
    config,
    {
      type: "device.pending",
      title: "Test alert from Wirebeam",
      summary: `Alert delivery check for ${membership.network.name} succeeded.`,
      actor: claims.sub,
      metadata: { test: true, network_id: membership.network.id },
      ts: Date.now(),
    },
  );
  const ok =
    (result.email.attempted > 0 && result.email.sent > 0) ||
    (result.webhook.attempted && result.webhook.ok);
  return c.json({ ok, result });
});

/** Prunes expired/old D1 telemetry rows according to owner subscription tier ("free" | "paid" | "fleet" | "enterprise"). */
export async function pruneRetentionData(
  db: D1Database,
  nowMs: number = Date.now(),
): Promise<{
  magic_links: number;
  turn_byte_reports: number;
  audit_logs: number;
  ai_usage_rollup_hourly: number;
  anomaly_digests: number;
  stripe_webhook_events: number;
  network_invites: number;
  auth_keys: number;
  oidc_auth_codes: number;
  oidc_tokens: number;
}> {
  const dayMs = 86_400_000;
  const mlRes = await db
    .prepare("DELETE FROM magic_links WHERE expires_at < ? OR created_at < ?")
    .bind(nowMs, nowMs - dayMs)
    .run();

  const reportRes = await db
    .prepare(
      `DELETE FROM turn_byte_reports
       WHERE created_at < (
         CASE COALESCE((SELECT s.tier FROM subscriptions s WHERE s.user_id = turn_byte_reports.user_id), 'free')
           WHEN 'free' THEN ?
           ELSE ?
         END
       )`,
    )
    .bind(nowMs - 30 * dayMs, nowMs - 90 * dayMs)
    .run();

  const auditRes = await db
    .prepare(
      `DELETE FROM audit_logs
       WHERE created_at < (
         CASE COALESCE((
           SELECT s.tier
           FROM networks n
           LEFT JOIN subscriptions s ON s.user_id = n.owner_user_id
           WHERE n.id = audit_logs.network_id
         ), 'free')
           WHEN 'free' THEN ?
           ELSE ?
         END
       )`,
    )
    .bind(nowMs - 30 * dayMs, nowMs - 90 * dayMs)
    .run();

  // QC-07: Prune additional unbounded tables & expired tokens/invites.
  const aiRollupRes = await db
    .prepare("DELETE FROM ai_usage_rollup_hourly WHERE bucket_hour < ?")
    .bind(nowMs - 190 * dayMs)
    .run();
  const digestRes = await db
    .prepare("DELETE FROM anomaly_digests WHERE created_at < ?")
    .bind(nowMs - 90 * dayMs)
    .run();
  const webhookRes = await db
    .prepare("DELETE FROM stripe_webhook_events WHERE processed_at < ?")
    .bind(nowMs - 90 * dayMs)
    .run();
  const invRes = await db
    .prepare("DELETE FROM network_invites WHERE expires_at < ?")
    .bind(nowMs)
    .run();
  const keyRes = await db
    .prepare("DELETE FROM auth_keys WHERE expires_at IS NOT NULL AND expires_at < ?")
    .bind(nowMs)
    .run();

  let oidcCodesDeleted = 0;
  let oidcTokensDeleted = 0;
  try {
    const oc = await db
      .prepare("DELETE FROM oidc_auth_codes WHERE expires_at < ?")
      .bind(nowMs)
      .run();
    oidcCodesDeleted = oc.meta?.changes ?? 0;
    const ot = await db
      .prepare("DELETE FROM oidc_tokens WHERE refresh_expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)")
      .bind(nowMs, nowMs - 7 * dayMs)
      .run();
    oidcTokensDeleted = ot.meta?.changes ?? 0;
  } catch {
    // Tolerate schemas without OIDC tables.
  }

  return {
    magic_links: mlRes.meta?.changes ?? 0,
    turn_byte_reports: reportRes.meta?.changes ?? 0,
    audit_logs: auditRes.meta?.changes ?? 0,
    ai_usage_rollup_hourly: aiRollupRes.meta?.changes ?? 0,
    anomaly_digests: digestRes.meta?.changes ?? 0,
    stripe_webhook_events: webhookRes.meta?.changes ?? 0,
    network_invites: invRes.meta?.changes ?? 0,
    auth_keys: keyRes.meta?.changes ?? 0,
    oidc_auth_codes: oidcCodesDeleted,
    oidc_tokens: oidcTokensDeleted,
  };
}

const MAX_CONTROL_PLANE_JSON_BYTES = 64 * 1024; // 64 KiB

function shouldEnforceJsonBodyLimit(request: Request): boolean {
  const method = request.method.toUpperCase();
  if (method !== "POST" && method !== "PUT" && method !== "PATCH" && method !== "DELETE") {
    return false;
  }
  let pathname: string;
  try {
    pathname = new URL(request.url).pathname;
  } catch {
    return false;
  }
  // Skip forwarded Pro/AI/OAuth routes and form callbacks; tunnel proxy hosts are handled earlier.
  if (
    pathname.startsWith("/pro/") ||
    pathname.startsWith("/oauth/") ||
    pathname.startsWith("/v1/billing/") ||
    pathname.startsWith("/v1/mesh-ai/") ||
    /^\/v1\/networks\/[^/]+\/ai(?:\/|$)/.test(pathname) ||
    pathname === "/auth/callback" ||
    pathname === "/invites/accept"
  ) {
    return false;
  }
  const ct = (request.headers.get("content-type") ?? "").toLowerCase();
  return ct.includes("application/json") || pathname.startsWith("/v1/");
}

export async function handleRequest(
  request: Request,
  env: Env,
  ctx?: ExecutionContext,
): Promise<Response> {
  const tunnelMatch = matchTunnelHost(request.url, env);
  if (tunnelMatch) {
    return handleTunnelIngress(request, env, tunnelMatch.slug, tunnelMatch.baseDomain);
  }
  if (getCloudProBinding(env)) {
    const customResp = await handleCustomDomainTunnelIngress(request, env);
    if (customResp) return customResp;
  }
  // 5.21: Enforce 64 KiB cap on control-plane JSON API request bodies before parsing.
  let reqToServe = request;
  if (shouldEnforceJsonBodyLimit(request)) {
    const rawLen = request.headers.get("content-length");
    if (rawLen) {
      const parsedLen = Number(rawLen);
      if (Number.isFinite(parsedLen) && parsedLen > MAX_CONTROL_PLANE_JSON_BYTES) {
        return new Response(
          JSON.stringify({ error: "Request body exceeds 64 KiB limit." }),
          {
            status: 413,
            headers: { "Content-Type": "application/json; charset=utf-8" },
          },
        );
      }
    }
    if (request.body) {
      const reader = request.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          total += value.byteLength;
          if (total > MAX_CONTROL_PLANE_JSON_BYTES) {
            await reader.cancel().catch(() => {});
            return new Response(
              JSON.stringify({ error: "Request body exceeds 64 KiB limit." }),
              {
                status: 413,
                headers: { "Content-Type": "application/json; charset=utf-8" },
              },
            );
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const ch of chunks) {
        merged.set(ch, offset);
        offset += ch.byteLength;
      }
      reqToServe = new Request(request.url, {
        method: request.method,
        headers: request.headers,
        body: total > 0 ? merged : undefined,
      });
    }
  }
  return app.fetch(reqToServe, env, ctx);
}

export default class ControlPlaneWorker extends WorkerEntrypoint<Env> {
  async fetch(request: Request): Promise<Response> {
    return handleRequest(request, this.env, this.ctx);
  }

  async scheduled(_controller: ScheduledController): Promise<void> {
    await pruneRetentionData(this.env.DB);
  }

  /** Service-Binding-only RPC: authenticates a customer/device token without sharing JWT_SECRET. */
  async authenticateToken(input: {
    authorization?: string | null;
    cookie?: string | null;
    origin?: string | null;
    url?: string;
    method?: string;
  }): Promise<AuthClaims | { suspended: true } | null> {
    const headers = new Headers();
    if (input.authorization) headers.set("Authorization", input.authorization);
    if (input.cookie) headers.set("Cookie", input.cookie);
    if (input.origin) headers.set("Origin", input.origin);
    const req = new Request(input.url || `${publicBaseUrl(this.env, "https://app.wirebeam.io")}/v1/me`, {
      method: input.method || "GET",
      headers,
    });
    try {
      return await authenticateRequest(req, this.env);
    } catch (err) {
      if (err instanceof AccountSuspendedError) return { suspended: true };
      return null;
    }
  }

  /** Service-Binding-only RPC: mints a Wirebeam user session JWT without sharing JWT_SECRET. */
  async mintUserToken(userId: string, ttlSeconds?: number): Promise<string> {
    return mintUserJwt(userId, this.env, ttlSeconds);
  }

  /** Service-Binding-only RPC: verifies a NetworkDO-signed attestation JWT without sharing JWT_SECRET. */
  async verifySignedToken(token: string): Promise<Record<string, unknown> | null> {
    const claims = await verifyJwt<Record<string, unknown> & { exp?: number; iss?: string; aud?: string }>(
      token,
      readJwtSecrets(this.env),
    );
    return claims ?? null;
  }
}
