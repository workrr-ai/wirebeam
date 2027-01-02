import { constantTimeEqual, randomId, randomToken, sha256Hex, signJwt, verifyJwt } from "./crypto";
import { FREE_LIMITS, type AuthClaims, type SubscriptionRecord } from "./types";

export class AccountSuspendedError extends Error {
  constructor(message = "Account suspended.") {
    super(message);
    this.name = "AccountSuspendedError";
  }
}

export class CsrfOriginError extends Error {
  constructor(message = "Cross-origin request rejected.") {
    super(message);
    this.name = "CsrfOriginError";
  }
}

export function readJwtSecret(env: Env): string {
  const secret = (env as unknown as Record<string, unknown>).JWT_SECRET;
  if (typeof secret === "string" && secret.length >= 32) return secret;
  throw new Error("JWT_SECRET is not configured (minimum 32 characters).");
}

/** Returns current + optional previous JWT secrets for zero-downtime key rotation verification. */
export function readJwtSecrets(env: Env): string[] {
  const current = readJwtSecret(env);
  const secrets = [current];
  const prev = (env as unknown as Record<string, unknown>).JWT_SECRET_PREVIOUS;
  if (typeof prev === "string" && prev.length >= 32 && prev !== current) {
    secrets.push(prev);
  }
  return secrets;
}

export function extractCookieToken(request: Request, cookieName: string): string | null {
  const cookieHeader = request.headers.get("cookie");
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === cookieName) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim()) || null;
      } catch {
        return null;
      }
    }
  }
  return null;
}

export function extractBearerTokenWithSource(request: Request): { token: string; source: "bearer" | "cookie" } | null {
  const header = request.headers.get("authorization");
  if (header) {
    const match = /^Bearer\s+(.+)$/i.exec(header.trim());
    if (match?.[1]?.trim()) return { token: match[1].trim(), source: "bearer" };
  }
  const cookieToken = extractCookieToken(request, "wb_session");
  if (cookieToken) return { token: cookieToken, source: "cookie" };
  return null;
}

function isAllowedOrigin(origin: string, requestUrl: string, env: Env): boolean {
  let originNorm: string;
  try {
    originNorm = new URL(origin).origin.toLowerCase();
  } catch {
    return false;
  }
  try {
    if (new URL(requestUrl).origin.toLowerCase() === originNorm) return true;
  } catch {
    // Ignore malformed request URL.
  }
  const publicBase = (env as unknown as Record<string, unknown>).PUBLIC_BASE_URL;
  if (typeof publicBase === "string" && publicBase.length > 0) {
    try {
      if (new URL(publicBase).origin.toLowerCase() === originNorm) return true;
    } catch {
      // Ignore malformed PUBLIC_BASE_URL.
    }
  }
  return false;
}

export function verifyCookieCsrf(
  request: Request,
  env: Env,
  opts?: { requireOriginOrSameOriginFetchSite?: boolean },
): void {
  const secFetchSite = request.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (secFetchSite === "cross-site" || secFetchSite === "same-site") {
    throw new CsrfOriginError();
  }
  const origin = request.headers.get("origin");
  if (origin) {
    if (!isAllowedOrigin(origin, request.url, env)) {
      throw new CsrfOriginError();
    }
    return;
  }
  if (opts?.requireOriginOrSameOriginFetchSite && secFetchSite !== "same-origin") {
    throw new CsrfOriginError();
  }
}

export async function authenticateRequest(request: Request, env: Env): Promise<AuthClaims | null> {
  const extracted = extractBearerTokenWithSource(request);
  if (!extracted) return null;

  // SC-15 / 0.11 / 6.12: Protect cookie-authenticated state-changing requests against CSRF.
  if (extracted.source === "cookie") {
    const method = request.method.toUpperCase();
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
      verifyCookieCsrf(request, env, { requireOriginOrSameOriginFetchSite: true });
    }
  }

  let claims: AuthClaims | null;
  try {
    claims = await verifyJwt<AuthClaims>(extracted.token, readJwtSecrets(env));
  } catch {
    return null;
  }
  if (!claims || typeof claims.sub !== "string" || !claims.scope) return null;

  // 6.3 / 0.16 / 5.11: Fail closed — require numeric tv claim and combine token_version + suspension check in one JOIN.
  if (
    claims.scope === "user" ||
    claims.scope === "stream" ||
    claims.scope === "tunnel" ||
    claims.scope === "tunnel_handoff"
  ) {
    if (typeof claims.tv !== "number" || !Number.isInteger(claims.tv)) return null;
    let row: { token_version: number; sub_status: string | null } | null;
    try {
      row = await env.DB.prepare(
        `SELECT u.token_version, s.status AS sub_status
         FROM users u
         LEFT JOIN subscriptions s ON s.user_id = u.id
         WHERE u.id = ?`,
      )
        .bind(claims.sub)
        .first<{ token_version: number; sub_status: string | null }>();
    } catch {
      return null;
    }
    if (!row || row.token_version !== claims.tv) return null;
    if (row.sub_status === "suspended") {
      throw new AccountSuspendedError();
    }
  } else if (claims.scope === "device") {
    if (claims.network_id) {
      const row = await env.DB.prepare(
        `SELECT
           (SELECT status FROM subscriptions WHERE user_id = ?) AS user_status,
           (SELECT s.status FROM networks n JOIN subscriptions s ON s.user_id = n.owner_user_id WHERE n.id = ?) AS owner_status`,
      )
        .bind(claims.sub, claims.network_id)
        .first<{ user_status: string | null; owner_status: string | null }>();
      if (row?.user_status === "suspended" || row?.owner_status === "suspended") {
        throw new AccountSuspendedError();
      }
    } else if (await isUserSuspended(env.DB, claims.sub)) {
      throw new AccountSuspendedError();
    }
  }

  return claims;
}

export async function mintUserJwt(userId: string, env: Env, ttlSeconds = 60 * 60 * 24 * 7): Promise<string> {
  const row = await env.DB.prepare("SELECT token_version FROM users WHERE id = ?")
    .bind(userId)
    .first<{ token_version: number }>();
  if (!row || typeof row.token_version !== "number") {
    throw new Error("Cannot mint session token for missing user.");
  }
  return signJwt(
    { sub: userId, scope: "user" as const, tv: row.token_version },
    readJwtSecret(env),
    ttlSeconds,
  );
}

export async function mintDeviceJwt(
  userId: string,
  networkId: string,
  nodeId: string,
  env: Env,
  ttlSeconds = 60 * 60 * 24 * 30,
): Promise<string> {
  return signJwt(
    { sub: userId, scope: "device" as const, network_id: networkId, node_id: nodeId },
    readJwtSecret(env),
    ttlSeconds,
  );
}

export async function mintStreamTicket(
  userId: string,
  networkId: string,
  env: Env,
  ttlSeconds = 30,
): Promise<string> {
  const row = await env.DB.prepare("SELECT token_version FROM users WHERE id = ?")
    .bind(userId)
    .first<{ token_version: number }>();
  if (!row || typeof row.token_version !== "number") {
    throw new Error("Cannot mint stream ticket for missing user.");
  }
  return signJwt(
    { sub: userId, scope: "stream" as const, network_id: networkId, tv: row.token_version },
    readJwtSecret(env),
    ttlSeconds,
  );
}

export async function isUserSuspended(db: D1Database, userId: string): Promise<boolean> {
  const row = await db
    .prepare("SELECT status FROM subscriptions WHERE user_id = ?")
    .bind(userId)
    .first<{ status: string }>();
  return row?.status === "suspended";
}

export async function verifyTurnstileIfConfigured(
  env: Env,
  token: string | undefined,
  remoteIp?: string | null,
): Promise<boolean> {
  const secret = (env as unknown as Record<string, unknown>).TURNSTILE_SECRET_KEY;
  if (typeof secret !== "string" || secret.length === 0) return true;
  if (!token || token.length === 0 || token.length > 2048) return false;

  try {
    const form = new URLSearchParams({ secret, response: token });
    if (remoteIp) form.set("remoteip", remoteIp);
    const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form,
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) return false;
    const data = (await res.json()) as { success?: boolean };
    return data.success === true;
  } catch {
    return false;
  }
}

export async function createMagicLink(
  db: D1Database,
  email: string,
  ttlSeconds = 900,
): Promise<{ raw_token: string; code: string; expires_at: number }> {
  const normalizedEmail = email.trim().toLowerCase();
  const rawToken = randomToken("wb_ml", 24);
  const tokenHash = await sha256Hex(rawToken);
  const rand = new Uint32Array(1);
  crypto.getRandomValues(rand);
  const code = String(rand[0]! % 1_000_000).padStart(6, "0");
  const codeHash = await sha256Hex(`${normalizedEmail}:${code}`);
  const now = Date.now();
  const expiresAt = now + ttlSeconds * 1000;

  // Invalidate previous unused codes/links for this email so old codes cannot be reused.
  await db.batch([
    db
      .prepare("UPDATE magic_links SET used_at = ? WHERE email = ? AND used_at IS NULL")
      .bind(now, normalizedEmail),
    db
      .prepare(
        "INSERT INTO magic_links (token_hash, email, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
      )
      .bind(tokenHash, normalizedEmail, codeHash, expiresAt, now),
  ]);

  return { raw_token: rawToken, code, expires_at: expiresAt };
}

export async function consumeMagicLink(db: D1Database, rawToken: string): Promise<string | null> {
  const tokenHash = await sha256Hex(rawToken);
  const now = Date.now();
  const updated = await db
    .prepare(
      `UPDATE magic_links
       SET used_at = ?
       WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? AND failed_attempts < 5
       RETURNING email`,
    )
    .bind(now, tokenHash, now)
    .first<{ email: string }>();

  return updated?.email ?? null;
}

export async function consumeMagicLinkByCode(
  db: D1Database,
  email: string,
  code: string,
): Promise<string | null> {
  const normalizedEmail = email.trim().toLowerCase();
  const cleanedCode = code.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(cleanedCode)) return null;

  const now = Date.now();
  const latest = await db
    .prepare(
      `SELECT token_hash
       FROM magic_links
       WHERE email = ? AND used_at IS NULL AND expires_at > ?
       ORDER BY created_at DESC LIMIT 1`,
    )
    .bind(normalizedEmail, now)
    .first<{ token_hash: string }>();

  if (!latest) return null;

  // Atomically reserve/increment failed_attempts BEFORE verifying code_hash so concurrent guesses cannot bypass lockout.
  const attempt = await db
    .prepare(
      `UPDATE magic_links
       SET failed_attempts = failed_attempts + 1
       WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? AND failed_attempts < 5
       RETURNING token_hash, email, code_hash`,
    )
    .bind(latest.token_hash, now)
    .first<{ token_hash: string; email: string; code_hash: string | null }>();

  if (!attempt || !attempt.code_hash) return null;

  const codeHash = await sha256Hex(`${normalizedEmail}:${cleanedCode}`);
  if (!(await constantTimeEqual(attempt.code_hash, codeHash))) {
    return null;
  }

  const updated = await db
    .prepare(
      `UPDATE magic_links
       SET used_at = ?
       WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
       RETURNING email`,
    )
    .bind(now, attempt.token_hash, now)
    .first<{ email: string }>();

  return updated?.email ?? null;
}

export const USERNAME_REGEX = /^[a-z0-9][a-z0-9._-]{1,31}$/;

export function normalizeUsername(raw: string): string {
  return raw.trim().toLowerCase().replace(/^@/, "");
}

export function formatUserLabel(user: {
  email?: string | null;
  username?: string | null;
  id?: string;
  user_id?: string;
}): string {
  if (user.email) return user.email;
  if (user.username) return `@${user.username}`;
  return user.user_id || user.id || "unknown";
}

export async function ensureUserWithFreeSubscription(
  db: D1Database,
  email: string,
  displayName?: string,
): Promise<{
  user_id: string;
  email: string | null;
  username: string | null;
  display_name: string | null;
  subscription: SubscriptionRecord;
}> {
  const normalizedEmail = email.trim().toLowerCase();
  const now = Date.now();

  let existing = await db
    .prepare("SELECT id, email, username, display_name FROM users WHERE email = ?")
    .bind(normalizedEmail)
    .first<{ id: string; email: string | null; username: string | null; display_name: string | null }>();

  if (!existing) {
    const userId = randomId("usr");
    const name = displayName?.trim() || null;
    await db
      .prepare("INSERT OR IGNORE INTO users (id, email, username, display_name, created_at, updated_at) VALUES (?, ?, NULL, ?, ?, ?)")
      .bind(userId, normalizedEmail, name, now, now)
      .run();
    existing = await db
      .prepare("SELECT id, email, username, display_name FROM users WHERE email = ?")
      .bind(normalizedEmail)
      .first<{ id: string; email: string | null; username: string | null; display_name: string | null }>();
  }

  let sub = await db
    .prepare("SELECT * FROM subscriptions WHERE user_id = ?")
    .bind(existing!.id)
    .first<SubscriptionRecord>();

  if (!sub) {
    await db
      .prepare(
        `INSERT OR IGNORE INTO subscriptions (user_id, tier, status, device_limit, user_limit, turn_quota_bytes, updated_at)
         VALUES (?, 'free', 'active', ?, ?, ?, ?)`,
      )
      .bind(
        existing!.id,
        FREE_LIMITS.device_limit,
        FREE_LIMITS.user_limit,
        FREE_LIMITS.turn_quota_bytes,
        now,
      )
      .run();
    sub = await db
      .prepare("SELECT * FROM subscriptions WHERE user_id = ?")
      .bind(existing!.id)
      .first<SubscriptionRecord>();
  }

  return {
    user_id: existing!.id,
    email: existing!.email,
    username: existing!.username,
    display_name: existing!.display_name,
    subscription: sub!,
  };
}

export async function ensureUserByUsernameWithFreeSubscription(
  db: D1Database,
  username: string,
  displayName?: string | null,
): Promise<{
  user_id: string;
  email: string | null;
  username: string | null;
  display_name: string | null;
  subscription: SubscriptionRecord;
}> {
  const normalizedUsername = normalizeUsername(username);
  const now = Date.now();

  let existing = await db
    .prepare("SELECT id, email, username, display_name FROM users WHERE username = ?")
    .bind(normalizedUsername)
    .first<{ id: string; email: string | null; username: string | null; display_name: string | null }>();

  if (!existing) {
    const userId = randomId("usr");
    const name = displayName?.trim() || null;
    await db
      .prepare("INSERT OR IGNORE INTO users (id, email, username, display_name, created_at, updated_at) VALUES (?, NULL, ?, ?, ?, ?)")
      .bind(userId, normalizedUsername, name, now, now)
      .run();
    existing = await db
      .prepare("SELECT id, email, username, display_name FROM users WHERE username = ?")
      .bind(normalizedUsername)
      .first<{ id: string; email: string | null; username: string | null; display_name: string | null }>();
  }

  let sub = await db
    .prepare("SELECT * FROM subscriptions WHERE user_id = ?")
    .bind(existing!.id)
    .first<SubscriptionRecord>();

  if (!sub) {
    await db
      .prepare(
        `INSERT OR IGNORE INTO subscriptions (user_id, tier, status, device_limit, user_limit, turn_quota_bytes, updated_at)
         VALUES (?, 'free', 'active', ?, ?, ?, ?)`,
      )
      .bind(
        existing!.id,
        FREE_LIMITS.device_limit,
        FREE_LIMITS.user_limit,
        FREE_LIMITS.turn_quota_bytes,
        now,
      )
      .run();
    sub = await db
      .prepare("SELECT * FROM subscriptions WHERE user_id = ?")
      .bind(existing!.id)
      .first<SubscriptionRecord>();
  }

  return {
    user_id: existing!.id,
    email: existing!.email,
    username: existing!.username,
    display_name: existing!.display_name,
    subscription: sub!,
  };
}

export interface AuthKeyRow {
  id: string;
  network_id: string;
  key_hash: string;
  label: string;
  ephemeral: number;
  pre_approved: number;
  is_exit_node: number;
  tags_json: string;
  expires_at: number | null;
  max_uses: number | null;
  used_count: number;
  created_by: string | null;
  created_at: number;
}

export async function createAuthKey(
  db: D1Database,
  params: {
    network_id: string;
    created_by: string;
    label: string;
    ephemeral?: boolean;
    pre_approved?: boolean;
    is_exit_node?: boolean;
    tags?: string[];
    expires_in_seconds?: number;
    max_uses?: number;
  },
): Promise<{ id: string; raw_key: string; expires_at: number | null; max_uses: number | null; is_exit_node: boolean }> {
  const id = randomId("key");
  const rawKey = randomToken("wb_ak");
  const keyHash = await sha256Hex(rawKey);
  const now = Date.now();
  const expiresAt = params.expires_in_seconds ? now + params.expires_in_seconds * 1000 : null;
  const maxUses = params.max_uses ?? null;
  const isExitNode = Boolean(params.is_exit_node);

  await db
    .prepare(
      `INSERT INTO auth_keys (id, network_id, key_hash, label, ephemeral, pre_approved, is_exit_node, tags_json, expires_at, max_uses, used_count, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
    )
    .bind(
      id,
      params.network_id,
      keyHash,
      params.label,
      params.ephemeral ? 1 : 0,
      params.pre_approved === false ? 0 : 1,
      isExitNode ? 1 : 0,
      JSON.stringify(params.tags ?? []),
      expiresAt,
      maxUses,
      params.created_by,
      now,
    )
    .run();

  return { id, raw_key: rawKey, expires_at: expiresAt, max_uses: maxUses, is_exit_node: isExitNode };
}

export async function lookupAuthKey(
  db: D1Database,
  networkId: string,
  rawKey: string,
): Promise<AuthKeyRow | null> {
  const keyHash = await sha256Hex(rawKey);
  const now = Date.now();
  return db
    .prepare(
      "SELECT * FROM auth_keys WHERE key_hash = ? AND network_id = ? AND (expires_at IS NULL OR expires_at > ?) AND (max_uses IS NULL OR used_count < max_uses)",
    )
    .bind(keyHash, networkId, now)
    .first<AuthKeyRow>();
}

export async function consumeAuthKeyById(db: D1Database, keyId: string): Promise<boolean> {
  const now = Date.now();
  const updated = await db
    .prepare(
      "UPDATE auth_keys SET used_count = used_count + 1 WHERE id = ? AND (expires_at IS NULL OR expires_at > ?) AND (max_uses IS NULL OR used_count < max_uses)",
    )
    .bind(keyId, now)
    .run();
  return Boolean(updated.meta.changes);
}

export async function refundAuthKeyById(db: D1Database, keyId: string): Promise<void> {
  await db
    .prepare("UPDATE auth_keys SET used_count = MAX(0, used_count - 1) WHERE id = ?")
    .bind(keyId)
    .run();
}

export async function verifyAndConsumeAuthKey(
  db: D1Database,
  networkId: string,
  rawKey: string,
): Promise<AuthKeyRow | null> {
  const row = await lookupAuthKey(db, networkId, rawKey);
  if (!row) return null;
  if (!(await consumeAuthKeyById(db, row.id))) return null;
  return row;
}
