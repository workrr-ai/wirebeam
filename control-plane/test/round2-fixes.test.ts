import { env, runInDurableObject } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import fix0025Sql from "../migrations/0025_cidr_counter_fix.sql?raw";
import { validateAlertWebhookUrl } from "../src/alerts";
import { extractCookieToken } from "../src/auth";
import { base64UrlEncode, JWT_AUDIENCE, JWT_ISSUER, verifyJwt } from "../src/crypto";
import { handleRequest as app } from "../src/index";
import { mintTurnCredentials } from "../src/turn";

afterEach(() => vi.restoreAllMocks());

function makeKey(seed: number): string {
  return btoa(`wirebeam-r2-fix-key-${seed.toString().padStart(12, "0")}`);
}

async function apiJson<T>(
  path: string,
  init: RequestInit = {},
  testEnv: Env = env,
  origin = "https://wirebeam.io",
): Promise<{ status: number; body: T; headers: Headers }> {
  const res = await app(new Request(`${origin}${path}`, init), testEnv);
  return { status: res.status, body: (await res.json()) as T, headers: res.headers };
}

async function loginUser(email: string, testEnv: Env = env): Promise<{ token: string; userId: string }> {
  const res = await apiJson<{ token: string; user: { id: string } }>(
    "/v1/auth/dev-login",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    },
    testEnv,
  );
  expect(res.status).toBe(200);
  return { token: res.body.token, userId: res.body.user.id };
}

async function createNetwork(token: string, name: string, extra: Record<string, unknown> = {}, testEnv: Env = env) {
  const res = await apiJson<{ network: { id: string; do_id: string; cidr_prefix: string } }>(
    "/v1/networks",
    {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({ name, ...extra }),
    },
    testEnv,
  );
  expect(res.status).toBe(201);
  return res.body.network;
}

async function signRawJwt(header: object, payload: object, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const h = base64UrlEncode(enc.encode(JSON.stringify(header)));
  const p = base64UrlEncode(enc.encode(JSON.stringify(payload)));
  const input = `${h}.${p}`;
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(input)));
  return `${input}.${base64UrlEncode(sig)}`;
}

describe("Round 2 Control-Plane remediation suite", () => {
  it("protects auth_key used_count on rejected enrollments, rejects orphaned keys, exposes parsed tags, and hardens DELETE /v1/me", async () => {
    const owner = await loginUser("r2-owner@wirebeam.io");
    const admin = await loginUser("r2-admin@wirebeam.io");
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.token}` };
    const adminAuth = { "Content-Type": "application/json", Authorization: `Bearer ${admin.token}` };

    const net = await createNetwork(owner.token, "r2-authkey-net");
    await env.DB.prepare(
      "INSERT INTO network_members (network_id, user_id, role, joined_at) VALUES (?, ?, 'admin', ?)",
    )
      .bind(net.id, admin.userId, Date.now())
      .run();

    // Register an existing node so we can trigger duplicate-key 409.
    const dupKey = makeKey(1);
    const existing = await apiJson<{ node: { id: string } }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "existing-box", wg_public_key: dupKey }),
    });
    expect(existing.status).toBe(201);

    // Admin creates a single-use key with tags.
    const keyRes = await apiJson<{ auth_key: { id: string; raw_key: string } }>(
      `/v1/networks/${net.id}/auth-keys`,
      {
        method: "POST",
        headers: adminAuth,
        body: JSON.stringify({ label: "once-key", max_uses: 1, tags: ["prod", "edge"] }),
      },
    );
    expect(keyRes.status).toBe(201);
    const rawKey = keyRes.body.auth_key.raw_key;
    const keyId = keyRes.body.auth_key.id;

    // GET /auth-keys returns parsed tags alongside tags_json + Cache-Control: no-store.
    const listKeys = await apiJson<{ auth_keys: Array<{ id: string; tags_json: string; tags: string[]; used_count: number }> }>(
      `/v1/networks/${net.id}/auth-keys`,
      { headers: ownerAuth },
    );
    expect(listKeys.status).toBe(200);
    expect(listKeys.headers.get("cache-control")).toBe("no-store");
    const listed = listKeys.body.auth_keys.find((k) => k.id === keyId);
    expect(listed?.tags).toEqual(["prod", "edge"]);
    expect(JSON.parse(listed!.tags_json)).toEqual(["prod", "edge"]);

    // Duplicate wg_public_key returns 409 and MUST NOT burn used_count.
    const dupRes = await apiJson(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "dup-try", wg_public_key: dupKey, auth_key: rawKey }),
    });
    expect(dupRes.status).toBe(409);
    const afterDup = await env.DB.prepare("SELECT used_count FROM auth_keys WHERE id = ?")
      .bind(keyId)
      .first<{ used_count: number }>();
    expect(afterDup?.used_count).toBe(0);

    // Hosted device_limit rejection MUST NOT burn used_count.
    await env.DB.prepare("UPDATE subscriptions SET device_limit = 1 WHERE user_id = ?")
      .bind(owner.userId)
      .run();
    const hostedEnv = { ...env, WIREBEAM_EDITION: "hosted" } as Env;
    const capRes = await apiJson(
      `/v1/networks/${net.id}/nodes`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "over-cap", wg_public_key: makeKey(2), auth_key: rawKey }),
      },
      hostedEnv,
    );
    expect(capRes.status).toBe(403);
    const afterCap = await env.DB.prepare("SELECT used_count FROM auth_keys WHERE id = ?")
      .bind(keyId)
      .first<{ used_count: number }>();
    expect(afterCap?.used_count).toBe(0);

    // Orphaned auth_key (created_by IS NULL) returns 403 without consuming used_count.
    const orphanRes = await apiJson<{ auth_key: { id: string; raw_key: string } }>(
      `/v1/networks/${net.id}/auth-keys`,
      {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({ label: "orphan-key", max_uses: 1 }),
      },
    );
    await env.DB.prepare("UPDATE auth_keys SET created_by = NULL WHERE id = ?")
      .bind(orphanRes.body.auth_key.id)
      .run();
    const useOrphan = await apiJson(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "orphan-box",
        wg_public_key: makeKey(3),
        auth_key: orphanRes.body.auth_key.raw_key,
      }),
    });
    expect(useOrphan.status).toBe(403);
    const afterOrphan = await env.DB.prepare("SELECT used_count FROM auth_keys WHERE id = ?")
      .bind(orphanRes.body.auth_key.id)
      .first<{ used_count: number }>();
    expect(afterOrphan?.used_count).toBe(0);

    // GDPR DELETE /v1/me deletes auth_keys created by erased user and omits actor_ip/user_agent/raw target_id on user.deleted.
    const delRes = await apiJson<{ ok: boolean; deleted: boolean }>("/v1/me", {
      method: "DELETE",
      headers: {
        ...adminAuth,
        "CF-Connecting-IP": "203.0.113.42",
        "User-Agent": "PrivacyTestAgent/1.0",
      },
    });
    expect(delRes.status).toBe(200);
    expect(delRes.headers.get("cache-control")).toBe("no-store");
    const adminKeyAfter = await env.DB.prepare("SELECT id FROM auth_keys WHERE id = ?")
      .bind(keyId)
      .first();
    expect(adminKeyAfter).toBeNull();
    const deletedAudit = await env.DB.prepare(
      "SELECT actor_user_id, actor_ip, user_agent, target_id FROM audit_logs WHERE action = 'user.deleted' ORDER BY created_at DESC LIMIT 1",
    ).first<{
      actor_user_id: string | null;
      actor_ip: string | null;
      user_agent: string | null;
      target_id: string | null;
    }>();
    expect(deletedAudit?.actor_user_id).toBeNull();
    expect(deletedAudit?.actor_ip).toBeNull();
    expect(deletedAudit?.user_agent).toBeNull();
    expect(deletedAudit?.target_id).toMatch(/^sha256:[0-9a-f]{16}$/);
    expect(deletedAudit?.target_id).not.toContain(admin.userId);
  });

  it("cleans up custom-domain tunnel DNS records on bulk device delete", async () => {
    const owner = await loginUser("r2-bulk@wirebeam.io");
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.token}` };
    const net = await createNetwork(owner.token, "r2-bulk-net");

    const n1 = await apiJson<{ node: { id: string } }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "bulk-1", wg_public_key: makeKey(11) }),
    });
    const n2 = await apiJson<{ node: { id: string } }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "bulk-2", wg_public_key: makeKey(12) }),
    });
    const now = Date.now();
    for (const [idx, nodeId] of [n1.body.node.id, n2.body.node.id].entries()) {
      await env.DB.prepare(
        `INSERT INTO tunnels (
           id, network_id, node_id, slug, domain, label, target_host, target_port,
           target_scheme, access_mode, enabled, created_by, created_at, updated_at,
           custom_hostname, cf_zone_id, cf_dns_record_id
         ) VALUES (?, ?, ?, ?, 'wirebeam.app', 'web', '127.0.0.1', 8080, 'http', 'private', 1, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          `tun_bulk_${idx}`,
          net.id,
          nodeId,
          `bulk-slug-${idx}`,
          owner.userId,
          now,
          now,
          `app${idx}.example.com`,
          `zone_${idx}`,
          `rec_${idx}`,
        )
        .run();
    }

    const cleaned: Array<{ cf_zone_id: string; cf_dns_record_id: string }> = [];
    const proEnv = {
      ...env,
      CLOUD_PRO: {
        fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
          const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
          if (url.includes("/pro/internal/cleanup-tunnel-dns")) {
            const payload = JSON.parse(String(init?.body ?? "{}")) as {
              cf_zone_id: string;
              cf_dns_record_id: string;
            };
            cleaned.push(payload);
            return Response.json({ ok: true });
          }
          return Response.json({ error: "unexpected" }, { status: 404 });
        },
      },
    } as unknown as Env;

    const bulk = await apiJson<{ deleted_ids: string[] }>(
      `/v1/networks/${net.id}/nodes/bulk`,
      {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({ node_ids: [n1.body.node.id, n2.body.node.id], action: "delete" }),
      },
      proEnv,
    );
    expect(bulk.status).toBe(200);
    expect(bulk.body.deleted_ids.sort()).toEqual([n1.body.node.id, n2.body.node.id].sort());
    expect(cleaned.map((c) => c.cf_dns_record_id).sort()).toEqual(["rec_0", "rec_1"]);
    const left = await env.DB.prepare("SELECT COUNT(*) AS cnt FROM tunnels WHERE network_id = ?")
      .bind(net.id)
      .first<{ cnt: number }>();
    expect(left?.cnt).toBe(0);
  });

  it("fixes 0023 cidr_counter backfill for 10.13.0.0/16 supernets and skips overlaps during allocation", async () => {
    const owner = await loginUser("r2-cidr@wirebeam.io");
    const now = Date.now();
    await env.DB.prepare(
      "INSERT INTO networks (id, owner_user_id, name, dns_suffix, cidr_prefix, do_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
      .bind("net_legacy_10_13", owner.userId, "Legacy 10.13", "leg10.wirebeam.io", "10.13.0.0/16", "net_legacy_10_13", now)
      .run();
    await env.DB.prepare(
      "INSERT INTO networks (id, owner_user_id, name, dns_suffix, cidr_prefix, do_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
      .bind("net_bogus_100", owner.userId, "Non-CGNAT 100", "bogus.wirebeam.io", "100.200.0.0/24", "net_bogus_100", now)
      .run();
    await env.DB.prepare(
      "INSERT INTO networks (id, owner_user_id, name, dns_suffix, cidr_prefix, do_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
      .bind("net_cgnat_65_2", owner.userId, "CGNAT 65.2", "cg652.wirebeam.io", "100.65.2.0/24", "net_cgnat_65_2", now)
      .run();

    // Simulate post-0023 bug where cidr_counter reset to 0.
    await env.DB.prepare("UPDATE cidr_counter SET next_index = 0 WHERE id = 1").run();
    const stmts = fix0025Sql
      .replace(/--[^\n]*/g, "")
      .split(";")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    for (const stmt of stmts) {
      await env.DB.prepare(stmt).run();
    }
    const counter = await env.DB.prepare("SELECT next_index FROM cidr_counter WHERE id = 1")
      .first<{ next_index: number }>();
    // 100.65.2.0/24 -> 255 + (65 - 64) * 256 + 2 + 1 = 514 (and 100.200.0.0/24 must be ignored).
    expect(counter?.next_index).toBe(514);

    // Even if counter is artificially reset to 0, allocateUniqueMeshCidr skips the 10.13.0.0/16 supernet.
    await env.DB.prepare("UPDATE cidr_counter SET next_index = 0 WHERE id = 1").run();
    const allocated = await createNetwork(owner.token, "r2-no-overlap");
    expect(allocated.cidr_prefix.startsWith("10.13.")).toBe(false);
    expect(allocated.cidr_prefix.startsWith("100.64.")).toBe(true);
  });

  it("handles malformed cookies, blocks multi-encoded /pro/internal/*, tightens webhook SSRF, sets no-store headers, and removes OAuth stub", async () => {
    // Malformed percent-encoding in cookie -> null / 401 (never 500)
    expect(
      extractCookieToken(new Request("https://wirebeam.io/v1/me", { headers: { Cookie: "wb_session=%E0%A4%A" } }), "wb_session"),
    ).toBeNull();
    const badCookieMe = await apiJson("/v1/me", { headers: { Cookie: "wb_session=%E0%A4%A" } });
    expect(badCookieMe.status).toBe(401);

    // forwardToCloudPro multi-pass URL decode & normalization guard
    let forwarded = 0;
    const proEnv = {
      ...env,
      CLOUD_PRO: {
        fetch: async () => {
          forwarded += 1;
          return Response.json({ ok: true });
        },
      },
    } as unknown as Env;
    for (const badPath of [
      "/pro/%2569nternal/cleanup-tunnel-dns",
      "/pro/%252569nternal/secret",
      "/pro/foo/../internal/x",
      "/pro/foo%2f..%2finternal/x",
      "/pro/internal;v=1/secret",
      "/pro/bad%E0%A4%A/x",
    ]) {
      const r = await app(new Request(`https://wirebeam.io${badPath}`, { method: "POST" }), proEnv);
      expect(r.status, `expected 404 for ${badPath}`).toBe(404);
    }
    expect(forwarded).toBe(0);
    const okPro = await app(new Request("https://wirebeam.io/pro/billing/status"), proEnv);
    expect(okPro.status).toBe(200);
    expect(forwarded).toBe(1);

    // Webhook SSRF validator rejects single-label and malformed DNS names
    expect(() => validateAlertWebhookUrl("https://metadata/latest")).toThrow(/fully qualified/i);
    expect(() => validateAlertWebhookUrl("https://redis/hook")).toThrow(/fully qualified/i);
    expect(() => validateAlertWebhookUrl("https://-bad.example/hook")).toThrow(/invalid/i);
    expect(() => validateAlertWebhookUrl("https://foo..bar/hook")).toThrow(/invalid/i);
    expect(validateAlertWebhookUrl("https://hooks.slack.com/services/T0/B0/XXX")).toBe(
      "https://hooks.slack.com/services/T0/B0/XXX",
    );

    // Cache-Control: no-store on GET /v1/me (Bearer cookie sync) and sensitive GET routes
    const user = await loginUser("r2-nostore@wirebeam.io");
    const auth = { Authorization: `Bearer ${user.token}` };
    const net = await createNetwork(user.token, "r2-nostore-net");
    for (const path of [
      "/v1/me",
      "/v1/networks",
      `/v1/networks/${net.id}/alerts`,
      `/v1/networks/${net.id}/auth-keys`,
      `/v1/networks/${net.id}/audit-logs`,
      `/v1/networks/${net.id}/members`,
      `/v1/networks/${net.id}/nodes`,
      `/v1/networks/${net.id}/tunnels`,
      `/v1/networks/${net.id}/egress-routes`,
      `/v1/networks/${net.id}/events`,
      `/v1/networks/${net.id}/policy`,
      `/v1/networks/${net.id}/rules`,
    ]) {
      const res = await app(new Request(`https://wirebeam.io${path}`, { headers: auth }), env);
      expect(res.status, `expected 200 for ${path}`).toBe(200);
      expect(res.headers.get("cache-control"), `missing no-store on ${path}`).toBe("no-store");
    }

    // Dead OAuth start stub removed
    const oauthStub = await app(new Request("https://wirebeam.io/v1/auth/oauth/google/start"), env);
    expect(oauthStub.status).toBe(404);
  });

  it("verifies legacy JWT iss/aud compatibility and rejects invalid claims, alg, expiry, and malformed kid", async () => {
    const secret = env.JWT_SECRET;
    const now = Math.floor(Date.now() / 1000);

    // Valid legacy JWT omitting iss/aud is accepted
    const legacy = await signRawJwt(
      { alg: "HS256", typ: "JWT" },
      { sub: "usr_legacy", scope: "device", exp: now + 300 },
      secret,
    );
    const ok = await verifyJwt<{ sub: string; exp?: number }>(legacy, secret, now);
    expect(ok?.sub).toBe("usr_legacy");

    // Wrong or null iss/aud rejected
    for (const badClaims of [
      { iss: "https://evil.example", aud: JWT_AUDIENCE },
      { iss: null, aud: JWT_AUDIENCE },
      { iss: JWT_ISSUER, aud: "wrong-aud" },
      { iss: JWT_ISSUER, aud: null },
    ]) {
      const tok = await signRawJwt(
        { alg: "HS256", typ: "JWT" },
        { sub: "usr_bad", exp: now + 300, ...badClaims },
        secret,
      );
      expect(await verifyJwt(tok, secret, now)).toBeNull();
    }

    // Non-HS256 alg and expired legacy token rejected
    const badAlg = await signRawJwt({ alg: "HS384", typ: "JWT" }, { sub: "usr_alg", exp: now + 300 }, secret);
    expect(await verifyJwt(badAlg, secret, now)).toBeNull();
    const expired = await signRawJwt({ alg: "HS256", typ: "JWT" }, { sub: "usr_exp", exp: now - 1 }, secret);
    expect(await verifyJwt(expired, secret, now)).toBeNull();

    // Empty or non-string header.kid rejected
    const emptyKid = await signRawJwt({ alg: "HS256", typ: "JWT", kid: "" }, { sub: "usr_k", exp: now + 300 }, secret);
    expect(await verifyJwt(emptyKid, secret, now)).toBeNull();
    const numKid = await signRawJwt({ alg: "HS256", typ: "JWT", kid: 123 }, { sub: "usr_k", exp: now + 300 }, secret);
    expect(await verifyJwt(numKid, secret, now)).toBeNull();
  });

  it("enforces D1-backed magic-link cooldown without AUTH_LIMITER and hardens /auth/callback CSRF", async () => {
    const selfhostEnv = { ...env } as Record<string, unknown>;
    delete selfhostEnv.AUTH_LIMITER;
    const email = "r2-cooldown@wirebeam.io";
    for (let i = 0; i < 3; i++) {
      const r = await apiJson("/v1/auth/magic-link", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email }),
      }, selfhostEnv as unknown as Env);
      expect(r.status).toBe(200);
    }
    const fourth = await apiJson("/v1/auth/magic-link", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    }, selfhostEnv as unknown as Env);
    expect(fourth.status).toBe(429);
    expect(fourth.headers.get("retry-after")).toBe("60");

    // POST /auth/callback missing both Origin and Sec-Fetch-Site is rejected with 403
    const noOriginCb = await app(
      new Request("https://wirebeam.io/auth/callback", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token: "wb_ml_dummy_token_123456" }),
      }),
      env,
    );
    expect(noOriginCb.status).toBe(403);
  });

  it("separates TURN_LIMITER from AUTH_LIMITER, guards first turn_usage insert, and logs refund failures", async () => {
    const owner = await loginUser("r2-turn@wirebeam.io");
    const net = await createNetwork(owner.token, "r2-turn-net");
    vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      Response.json({
        iceServers: { urls: ["turn:turn.cloudflare.com:3478"], username: "u", credential: "p" },
      }),
    );

    // AUTH_LIMITER alone rejects turn-user:*, but fallback checks per-device turn:* only so it succeeds.
    const authOnlyEnv = {
      ...env,
      TURN_KEY_ID: "tk",
      TURN_API_TOKEN: "ts",
      AUTH_LIMITER: {
        limit: async ({ key }: { key: string }) => ({ success: !key.startsWith("turn-user:") }),
      },
    } as unknown as Env;
    const okFallback = await mintTurnCredentials(authOnlyEnv, {
      owner_user_id: owner.userId,
      network_id: net.id,
      node_id: "node_r2_1",
    });
    expect(okFallback.ok).toBe(true);

    // Dedicated TURN_LIMITER throttles when exceeded.
    const turnLimitedEnv = {
      ...authOnlyEnv,
      TURN_LIMITER: { limit: async () => ({ success: false }) },
    } as unknown as Env;
    const throttled = await mintTurnCredentials(turnLimitedEnv, {
      owner_user_id: owner.userId,
      network_id: net.id,
      node_id: "node_r2_1",
    });
    expect(throttled.ok).toBe(false);
    if (!throttled.ok) expect(throttled.code).toBe("rate_limited");

    // First-insert quota guard: user with quota < 50 MiB and NO turn_usage row is rejected immediately.
    const lowUser = await loginUser("r2-turn-low@wirebeam.io");
    await env.DB.prepare("UPDATE subscriptions SET turn_quota_bytes = 1024 WHERE user_id = ?")
      .bind(lowUser.userId)
      .run();
    const lowRes = await mintTurnCredentials(
      { ...env, WIREBEAM_EDITION: "hosted", TURN_KEY_ID: "tk", TURN_API_TOKEN: "ts" } as unknown as Env,
      { owner_user_id: lowUser.userId, network_id: net.id, node_id: "node_low" },
    );
    expect(lowRes.ok).toBe(false);
    if (!lowRes.ok) expect(lowRes.code).toBe("quota_exceeded");

    // Refund failure logs structured JSON error instead of swallowing silently.
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("upstream boom", { status: 502 }));
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const flakyDb = new Proxy(env.DB, {
      get(target, prop, receiver) {
        if (prop === "batch") {
          return async () => {
            throw new Error("simulated d1 refund failure");
          };
        }
        const v = Reflect.get(target, prop, receiver);
        return typeof v === "function" ? v.bind(target) : v;
      },
    });
    const failRes = await mintTurnCredentials(
      { ...env, DB: flakyDb, WIREBEAM_EDITION: "hosted", TURN_KEY_ID: "tk", TURN_API_TOKEN: "ts" } as unknown as Env,
      { owner_user_id: owner.userId, network_id: net.id, node_id: "node_fail" },
    );
    expect(failRes.ok).toBe(false);
    expect(errSpy.mock.calls.some((args) => String(args[0]).includes("turn.refund_failed"))).toBe(true);
  });

  it("hardens tunnel handoff redirect headers and requires Origin/Sec-Fetch-Site on private tunnel cookie mutations", async () => {
    const owner = await loginUser("r2-tun@wirebeam.io");
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.token}` };
    const net = await createNetwork(owner.token, "r2-tun-net");
    const node = await apiJson<{ node: { id: string } }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "tun-box", wg_public_key: makeKey(21) }),
    });
    await apiJson(`/v1/networks/${net.id}/nodes/${node.body.node.id}`, {
      method: "PATCH",
      headers: ownerAuth,
      body: JSON.stringify({ approved: true }),
    });
    const created = await apiJson<{ tunnel: { id: string; slug: string; domain: string } }>(
      `/v1/networks/${net.id}/tunnels`,
      {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({ node_id: node.body.node.id, target_port: 3000, slug: "r2-priv-tun", access_mode: "private" }),
      },
    );
    expect(created.status).toBe(201);
    const tun = created.body.tunnel;

    // Unauthenticated HTML GET /v1/tunnels/auth includes Cache-Control: no-store
    const redir = await app(
      new Request(`https://app.wirebeam.io/v1/tunnels/auth?tunnel_id=${tun.id}&return_to=/`, {
        headers: { Accept: "text/html" },
      }),
      env,
    );
    expect(redir.status).toBe(302);
    expect(redir.headers.get("cache-control")).toBe("no-store");
    expect(redir.headers.get("referrer-policy")).toBe("no-referrer");

    // Get tunnel session cookie via handoff
    const handoff = await app(
      new Request(`https://app.wirebeam.io/v1/tunnels/auth?tunnel_id=${tun.id}&return_to=/`, {
        headers: { Authorization: `Bearer ${owner.token}` },
      }),
      env,
    );
    const cbRes = await app(new Request(handoff.headers.get("location")!), env);
    const cookiePair = (cbRes.headers.get("set-cookie") ?? "").split(";")[0]!;

    // Cookie-authenticated POST with NEITHER Origin NOR Sec-Fetch-Site must be rejected with 403
    const tunHost = `${tun.slug}.${tun.domain}`;
    const csrfBlocked = await app(
      new Request(`https://${tunHost}/action`, {
        method: "POST",
        headers: { Cookie: cookiePair },
      }),
      env,
    );
    expect(csrfBlocked.status).toBe(403);

    // Same POST with matching Origin passes CSRF check (reaches 502 because node is offline)
    const csrfAllowed = await app(
      new Request(`https://${tunHost}/action`, {
        method: "POST",
        headers: { Cookie: cookiePair, Origin: `https://${tunHost}` },
      }),
      env,
    );
    expect(csrfAllowed.status).toBe(502);
  });

  it("chunks >1 GiB pending relay bytes, reschedules retry alarm on flush failure, and supports listNodeIdsForUser", async () => {
    const owner = await loginUser("r2-do@wirebeam.io");
    const net = await createNetwork(owner.token, "r2-do-net");
    const stub = env.NETWORK_DO.getByName(net.do_id);
    await apiJson(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${owner.token}` },
      body: JSON.stringify({ name: "do-box", wg_public_key: makeKey(31) }),
    });
    const ids = await stub.listNodeIdsForUser(owner.userId);
    expect(ids).toHaveLength(1);

    const pendingOver1G = 1_100_000_000;
    const beforeUsage = await env.DB.prepare(
      "SELECT COALESCE(SUM(tx_bytes), 0) AS tx FROM turn_byte_reports WHERE network_id = ?",
    )
      .bind(net.id)
      .first<{ tx: number }>();

    await runInDurableObject(stub, async (instance, state) => {
      const doAny = instance as unknown as {
        setMeta: (k: string, v: string) => void;
        getMeta: (k: string) => string | null;
        flushPendingRelayBytes: () => Promise<void>;
        env: { DB: D1Database };
      };
      doAny.setMeta("owner_user_id", owner.userId);
      doAny.setMeta("network_id", net.id);
      doAny.setMeta("pending_relay_tx", String(pendingOver1G));
      doAny.setMeta("pending_relay_rx", "0");
      doAny.setMeta("pending_relay_at", String(Date.now() - 10 * 60_000));
      doAny.setMeta("pending_relay_node_id", "node_chunk_1");

      // Chunking >1 GiB writes all bytes across 2 recordTurnBytes calls (no 1 GiB truncation).
      await doAny.flushPendingRelayBytes();
      expect(doAny.getMeta("pending_relay_tx")).toBeNull();

      // Simulate D1 failure during flush -> restores bytes, preserves node tag, and reschedules alarm.
      const origDb = doAny.env.DB;
      doAny.setMeta("pending_relay_tx", "5000");
      doAny.setMeta("pending_relay_rx", "2000");
      doAny.setMeta("pending_relay_at", String(Date.now() - 10 * 60_000));
      doAny.setMeta("pending_relay_node_id", "node_retry_1");
      doAny.env.DB = new Proxy(origDb, {
        get(target, prop, receiver) {
          if (prop === "batch") {
            return async () => {
              throw new Error("simulated D1 outage");
            };
          }
          const v = Reflect.get(target, prop, receiver);
          return typeof v === "function" ? v.bind(target) : v;
        },
      });
      await doAny.flushPendingRelayBytes();
      doAny.env.DB = origDb;
      expect(doAny.getMeta("pending_relay_tx")).toBe("5000");
      expect(doAny.getMeta("pending_relay_rx")).toBe("2000");
      expect(doAny.getMeta("pending_relay_node_id")).toBe("node_retry_1");
      const alarm = await state.storage.getAlarm();
      expect(typeof alarm).toBe("number");
      expect(alarm!).toBeGreaterThan(Date.now());
    });

    const afterUsage = await env.DB.prepare(
      "SELECT COALESCE(SUM(tx_bytes), 0) AS tx FROM turn_byte_reports WHERE network_id = ?",
    )
      .bind(net.id)
      .first<{ tx: number }>();
    expect((afterUsage?.tx ?? 0) - (beforeUsage?.tx ?? 0)).toBe(pendingOver1G);
  });
});
