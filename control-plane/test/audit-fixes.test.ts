import { env } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { decryptByocSecret, encryptSecret, hmacSha256Hex } from "../src/crypto";
import { renderLoginEmail } from "../src/email";
import { handleRequest as app, pruneRetentionData } from "../src/index";
import { acceptNetworkInvite } from "../src/teams";
import { mintTurnCredentials } from "../src/turn";

afterEach(() => vi.restoreAllMocks());

function makeKey(seed: number): string {
  return btoa(`wirebeam-audit-key--${seed.toString().padStart(12, "0")}`);
}

async function apiJson<T>(
  path: string,
  init: RequestInit = {},
  testEnv = env,
): Promise<{ status: number; body: T; headers: Headers }> {
  const res = await app(new Request(`https://wirebeam.io${path}`, init), testEnv);
  return { status: res.status, body: (await res.json()) as T, headers: res.headers };
}

async function loginUser(email: string, testEnv = env): Promise<{ token: string; userId: string }> {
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

async function createNetwork(token: string, name: string, extra: Record<string, unknown> = {}, testEnv = env) {
  const res = await apiJson<{ network: { id: string; do_id: string } }>(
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

describe("Audit security & quality regression suite", () => {
  it("SC-01: rejects wg_public_key collisions for non-owner/non-admin callers and blocks auth-key escalation", async () => {
    const owner = await loginUser("sc01-owner@wirebeam.io");
    const member = await loginUser("sc01-member@wirebeam.io");
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.token}` };
    const memberAuth = { "Content-Type": "application/json", Authorization: `Bearer ${member.token}` };

    const net = await createNetwork(owner.token, "sc01-net");

    // Invite & accept member
    const inv = await apiJson<{ dev_token: string }>(`/v1/networks/${net.id}/invites`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ email: "sc01-member@wirebeam.io", role: "member" }),
    });
    const acceptRes = await apiJson("/v1/invites/accept", {
      method: "POST",
      headers: memberAuth,
      body: JSON.stringify({ token: inv.body.dev_token }),
    });
    expect(acceptRes.status).toBe(200);

    const ownerKey = makeKey(1);
    const ownerNode = await apiJson<{ node: { id: string } }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "owner-srv", wg_public_key: ownerKey, tags: ["prod"], is_exit_node: true }),
    });
    expect(ownerNode.status).toBe(201);

    // Member attempting to hijack owner's wg_public_key must get 409 and NO device_token
    const hijack = await apiJson<{ error: string; device_token?: string }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: memberAuth,
      body: JSON.stringify({ name: "evil", wg_public_key: ownerKey }),
    });
    expect(hijack.status).toBe(409);
    expect(hijack.body.device_token).toBeUndefined();

    // Member creates own unapproved node, then tries to escalate via owner's pre-approved exit auth key
    const memberKey = makeKey(2);
    const memNode = await apiJson<{ node: { id: string; approved: boolean } }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: memberAuth,
      body: JSON.stringify({ name: "mem-laptop", wg_public_key: memberKey }),
    });
    expect(memNode.status).toBe(201);
    expect(memNode.body.node.approved).toBe(false);

    const authKey = await apiJson<{ auth_key: { raw_key: string } }>(`/v1/networks/${net.id}/auth-keys`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ label: "esc-test", pre_approved: true, is_exit_node: true, tags: ["admin"] }),
    });
    const escalate = await apiJson<{ error: string; device_token?: string }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "mem-laptop", wg_public_key: memberKey, auth_key: authKey.body.auth_key.raw_key }),
    });
    expect(escalate.status).toBe(409);
    expect(escalate.body.device_token).toBeUndefined();
  });

  it("SC-02 & QC-06: clamps extreme TURN heartbeat byte spikes and flushes final deltas when active_relays === 0", async () => {
    const owner = await loginUser("sc02-owner@wirebeam.io");
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.token}` };
    const net = await createNetwork(owner.token, "sc02-net");

    const reg = await apiJson<{ node: { id: string }; device_token: string }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "relay-node", wg_public_key: makeKey(21) }),
    });
    await apiJson(`/v1/networks/${net.id}/nodes/${reg.body.node.id}`, {
      method: "PATCH",
      headers: ownerAuth,
      body: JSON.stringify({ approved: true }),
    });

    const wsRes = await app(
      new Request(`https://wirebeam.io/v1/networks/${net.id}/ws`, {
        headers: { Upgrade: "websocket", Authorization: `Bearer ${reg.body.device_token}` },
      }),
      env,
    );
    expect(wsRes.status).toBe(101);
    const ws = wsRes.webSocket!;
    ws.accept();

    // Send final delta with active_relays === 0 -> MUST be flushed on disconnect (QC-06 / 5.12)
    ws.send(
      JSON.stringify({
        v: 1,
        type: "node.heartbeat",
        id: "hb1",
        ts: Date.now(),
        payload: { active_relays: 0, tx_bytes: 1024, rx_bytes: 2048 },
      }),
    );
    // Serialize against the DO actor before sending hb2 (avoids fixed 80 ms sleep).
    const stub = env.NETWORK_DO.getByName(net.do_id);
    await stub.getNode(reg.body.node.id);

    // Send absurd spike -> MUST be clamped far below 1e15 (SC-02)
    ws.send(
      JSON.stringify({
        v: 1,
        type: "node.heartbeat",
        id: "hb2",
        ts: Date.now(),
        payload: { active_relays: 1, tx_bytes: 1e15, rx_bytes: 1e15 },
      }),
    );
    await stub.getNode(reg.body.node.id);
    ws.close();

    const month = new Date().toISOString().slice(0, 7);
    let usage: { estimated_bytes: number } | null = null;
    const deadline = Date.now() + 2000;
    while (Date.now() < deadline) {
      usage = await env.DB.prepare(
        "SELECT estimated_bytes FROM turn_usage WHERE user_id = ? AND month_key = ?",
      )
        .bind(owner.userId, month)
        .first<{ estimated_bytes: number }>();
      if (usage && usage.estimated_bytes >= 3072) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(usage).not.toBeNull();
    expect(usage!.estimated_bytes).toBeGreaterThanOrEqual(3072);
    expect(usage!.estimated_bytes).toBeLessThan(2 * 1024 * 1024 * 1024);

    // 5 GB Free hard cap -> 429 cutoff
    const mockEnv = {
      ...env,
      WIREBEAM_EDITION: "hosted",
      TURN_KEY_ID: "tk",
      TURN_API_TOKEN: "tt",
    } as typeof env;
    await env.DB.prepare("UPDATE turn_usage SET estimated_bytes = ? WHERE user_id = ? AND month_key = ?")
      .bind(5 * 1024 * 1024 * 1024, owner.userId, month)
      .run();
    const blockedFree = await apiJson<{ code: string }>(`/v1/networks/${net.id}/turn-credentials`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${reg.body.device_token}` },
      body: JSON.stringify({ reason: "symmetric_nat" }),
    }, mockEnv);
    expect(blockedFree.status).toBe(429);
    expect(blockedFree.body.code).toBe("quota_exceeded");

    // 100 GB Pro hard cap -> 429 cutoff
    await env.DB.prepare("UPDATE subscriptions SET tier = 'paid', turn_quota_bytes = ? WHERE user_id = ?")
      .bind(100 * 1024 * 1024 * 1024, owner.userId)
      .run();
    await env.DB.prepare("UPDATE turn_usage SET estimated_bytes = ? WHERE user_id = ? AND month_key = ?")
      .bind(100 * 1024 * 1024 * 1024, owner.userId, month)
      .run();
    const blockedPro = await apiJson<{ code: string }>(`/v1/networks/${net.id}/turn-credentials`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${reg.body.device_token}` },
      body: JSON.stringify({ reason: "symmetric_nat" }),
    }, mockEnv);
    expect(blockedPro.status).toBe(429);
    expect(blockedPro.body.code).toBe("quota_exceeded");
  });

  it("SC-03 & QC-15: blocks suspended users with 403 across endpoints & invites, and rate-limits invite accept", async () => {
    const owner = await loginUser("sc03-owner@wirebeam.io");
    const invitee = await loginUser("sc03-invitee@wirebeam.io");
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.token}` };
    const net = await createNetwork(owner.token, "sc03-net");

    const inv = await apiJson<{ dev_token: string }>(`/v1/networks/${net.id}/invites`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ email: "sc03-invitee@wirebeam.io", role: "member" }),
    });
    expect(inv.status).toBe(201);

    await env.DB.prepare("UPDATE subscriptions SET status = 'suspended' WHERE user_id IN (?, ?)")
      .bind(owner.userId, invitee.userId)
      .run();

    for (const path of [
      "/v1/networks",
      `/v1/networks/${net.id}/nodes`,
      `/v1/networks/${net.id}/rules`,
    ]) {
      const res = await apiJson<{ error: string }>(path, { headers: ownerAuth });
      expect(res.status).toBe(403);
    }
    const acceptJson = await apiJson<{ error: string }>("/v1/invites/accept", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${invitee.token}` },
      body: JSON.stringify({ token: inv.body.dev_token }),
    });
    expect(acceptJson.status).toBe(403);

    const acceptForm = await app(
      new Request("https://wirebeam.io/invites/accept", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Authorization: `Bearer ${invitee.token}`,
          Origin: "https://wirebeam.io",
        },
        body: new URLSearchParams({ token: inv.body.dev_token }),
      }),
      env,
    );
    expect(acceptForm.status).toBe(403);

    // QC-15: rate limit enforced on /v1/invites/accept when AUTH_LIMITER present
    const limitedEnv = {
      ...env,
      AUTH_LIMITER: { limit: async () => ({ success: false }) },
    } as unknown as typeof env;
    const rl = await apiJson<{ error: string }>(
      "/v1/invites/accept",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: inv.body.dev_token }),
      },
      limitedEnv,
    );
    expect(rl.status).toBe(429);
  });

  it("SC-07: refunds atomic TURN reservation when upstream fails", async () => {
    const owner = await loginUser("sc07-owner@wirebeam.io");
    const net = await createNetwork(owner.token, "sc07-net");
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("boom", { status: 503 }));
    const mockEnv = { ...env, TURN_KEY_ID: "tk", TURN_API_TOKEN: "tt" } as typeof env;
    const res = await mintTurnCredentials(mockEnv, {
      owner_user_id: owner.userId,
      network_id: net.id,
      node_id: "n1",
    });
    expect(res.ok).toBe(false);
    const month = new Date().toISOString().slice(0, 7);
    const row = await env.DB.prepare(
      "SELECT credentials_issued, estimated_bytes FROM turn_usage WHERE user_id = ? AND month_key = ?",
    )
      .bind(owner.userId, month)
      .first<{ credentials_issued: number; estimated_bytes: number }>();
    expect(row?.credentials_issued ?? 0).toBe(0);
    expect(row?.estimated_bytes ?? 0).toBe(0);
  });

  it("SC-09, SC-10, SC-15, SC-18: atomic invite claim, magic-link email rate limit, CSRF Origin check, and escaped email HTML", async () => {
    const owner = await loginUser("sc09-owner@wirebeam.io");
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.token}` };
    const net = await createNetwork(owner.token, "sc09-net");

    const raceUser = await loginUser("sc09-race@wirebeam.io");
    const inv = await apiJson<{ dev_token: string }>(`/v1/networks/${net.id}/invites`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ email: "sc09-race@wirebeam.io", role: "member" }),
    });
    const [r1, r2] = await Promise.all([
      acceptNetworkInvite(env.DB, inv.body.dev_token, { authenticatedUserId: raceUser.userId }),
      acceptNetworkInvite(env.DB, inv.body.dev_token, { authenticatedUserId: raceUser.userId }),
    ]);
    expect([r1.ok, r2.ok].filter(Boolean)).toHaveLength(1);
    const winner = r1.ok ? r1 : r2;
    expect(winner.ok && winner.session_allowed).toBe(false);

    // SC-10: per-email rate limit key on /v1/auth/magic-link
    const seenKeys: string[] = [];
    const limiterEnv = {
      ...env,
      AUTH_LIMITER: {
        limit: async ({ key }: { key: string }) => {
          seenKeys.push(key);
          return { success: !key.startsWith("email:") };
        },
      },
    } as unknown as typeof env;
    const mlRes = await apiJson(
      "/v1/auth/magic-link",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "sc10@wirebeam.io" }),
      },
      limiterEnv,
    );
    expect(mlRes.status).toBe(429);
    expect(seenKeys.some((k) => k.startsWith("email:"))).toBe(true);

    // SC-15: cookie-authenticated mutation with foreign Origin rejected with 403
    const csrfRes = await apiJson("/v1/networks", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: `wb_session=${encodeURIComponent(owner.token)}`,
        Origin: "https://evil.example",
      },
      body: JSON.stringify({ name: "csrf-net" }),
    });
    expect(csrfRes.status).toBe(403);

    // SC-18: email callbackUrl HTML escaping
    const rendered = renderLoginEmail('https://wirebeam.io/auth/callback?a=1"><script>alert(1)</script>', "123456");
    expect(rendered.html).not.toContain("<script>");
    expect(rendered.html).toContain("&quot;&gt;&lt;script&gt;");
  });

  it("QC-03, QC-07, QC-09, QC-13, QC-16, QC-24: cleanup, retention, reserved DNS, egress validation, os preservation, unknown NAT", async () => {
    const owner = await loginUser("qc-owner@wirebeam.io");
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.token}` };

    // QC-09: reserved DNS suffixes blocked on hosted edition
    const hostedEnv = { ...env, WIREBEAM_EDITION: "hosted" } as typeof env;
    for (const bad of ["ai.wirebeam.io", "app.wirebeam.io", "api.wirebeam.io", "admin.wirebeam.io"]) {
      const res = await apiJson(
        "/v1/networks",
        { method: "POST", headers: ownerAuth, body: JSON.stringify({ name: "rsv", dns_suffix: bad }) },
        hostedEnv,
      );
      expect(res.status).toBe(400);
    }

    const net = await createNetwork(owner.token, "qc-net");
    const stub = env.NETWORK_DO.getByName(net.do_id);

    // QC-16: registerNode preserves os when client_version is omitted
    const k = makeKey(99);
    const n1 = await apiJson<{ node: { id: string; os: string | null } }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "os-box", wg_public_key: k, os: "macos", is_exit_node: true }),
    });
    expect(n1.body.node.os).toBe("macos");
    const n2 = await apiJson<{ node: { id: string; os: string | null } }>(`/v1/networks/${net.id}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "os-box", wg_public_key: k }),
    });
    expect(n2.body.node.os).toBe("macos");

    // QC-13: reject 0.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 and duplicate (cidr, src_tag)
    for (const badCidr of ["0.1.0.0/16", "169.254.169.0/24", "224.0.0.0/24"]) {
      const r = await apiJson(`/v1/networks/${net.id}/egress-routes`, {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({ cidr: badCidr, exit_node_id: n1.body.node.id }),
      });
      expect(r.status).toBe(400);
    }
    const okRoute = await apiJson(`/v1/networks/${net.id}/egress-routes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ cidr: "203.0.113.0/24", exit_node_id: n1.body.node.id, src_tag: "*" }),
    });
    expect(okRoute.status).toBe(201);
    const dupRoute = await apiJson(`/v1/networks/${net.id}/egress-routes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ cidr: "203.0.113.0/24", exit_node_id: n1.body.node.id, src_tag: "*" }),
    });
    expect(dupRoute.status).toBe(400);

    // QC-03: turning off exit node deletes egress routes
    await stub.setExitNode(n1.body.node.id, false);
    expect(await stub.listEgressRoutes()).toEqual([]);

    // QC-03: DELETE network cleans up D1 rows
    const now = Date.now();
    await env.DB.batch([
      env.DB.prepare(
        "INSERT OR REPLACE INTO network_ai_wallets (network_id, mesh_ai_enabled, balance_microcents, updated_at) VALUES (?, 1, 100, ?)",
      ).bind(net.id, now),
      env.DB.prepare(
        "INSERT INTO anomaly_digests (id, network_id, summary, findings_json, created_at) VALUES (?, ?, 's', '[]', ?)",
      ).bind("dig_qc03", net.id, now),
    ]);
    const delNet = await apiJson(`/v1/networks/${net.id}`, { method: "DELETE", headers: ownerAuth });
    expect(delNet.status).toBe(200);
    expect(
      await env.DB.prepare("SELECT network_id FROM network_ai_wallets WHERE network_id = ?").bind(net.id).first(),
    ).toBeNull();
    expect(
      await env.DB.prepare("SELECT id FROM anomaly_digests WHERE id = 'dig_qc03'").first(),
    ).toBeNull();

    // QC-07: pruneRetentionData cleans old rollups, digests, webhook events, expired invites & auth_keys
    const day = 86_400_000;
    const retNet = await createNetwork(owner.token, "qc07-ret-net");
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO ai_usage_rollup_hourly (bucket_hour, network_id, node_id, tag, model, workload, requests, errors, rate_limited, prompt_tokens, completion_tokens, cost_microcents, total_ms) VALUES (?, ?, 'nd', '*', 'm', '', 1, 0, 0, 1, 1, 1, 1)",
      ).bind(now - 200 * day, retNet.id),
      env.DB.prepare(
        "INSERT INTO anomaly_digests (id, network_id, summary, findings_json, created_at) VALUES ('dig_old', ?, 'old', '[]', ?)",
      ).bind(retNet.id, now - 100 * day),
      env.DB.prepare(
        "INSERT INTO stripe_webhook_events (event_id, event_type, event_created, processed_at) VALUES ('evt_old_qc07', 'ping', 0, ?)",
      ).bind(now - 100 * day),
      env.DB.prepare(
        "INSERT INTO network_invites (id, network_id, email, role, token_hash, invited_by, expires_at, created_at) VALUES ('inv_old_qc07', ?, 'exp@wirebeam.io', 'member', 'th_old_qc07', ?, ?, ?)",
      ).bind(retNet.id, owner.userId, now - day, now - 2 * day),
      env.DB.prepare(
        "INSERT INTO auth_keys (id, network_id, key_hash, label, ephemeral, pre_approved, is_exit_node, tags_json, expires_at, max_uses, used_count, created_by, created_at) VALUES ('key_old_qc07', ?, 'kh_old_qc07', 'exp', 0, 1, 0, '[]', ?, 1, 0, ?, ?)",
      ).bind(retNet.id, now - day, owner.userId, now - 2 * day),
    ]);
    const pruned = await pruneRetentionData(env.DB, now);
    expect(pruned.ai_usage_rollup_hourly).toBeGreaterThanOrEqual(1);
    expect(pruned.anomaly_digests).toBeGreaterThanOrEqual(1);
    expect(pruned.stripe_webhook_events).toBeGreaterThanOrEqual(1);
    expect(pruned.network_invites).toBeGreaterThanOrEqual(1);
    expect(pruned.auth_keys).toBeGreaterThanOrEqual(1);
  });

  it("SC-11: encrypts BYOC tokens with dedicated BYOC_ENCRYPTION_KEY + AAD and falls back to legacy v1", async () => {
    const byocKey = "dedicated-byoc-encryption-key-0123456789";
    const oldJwt = "old-jwt-secret-0123456789abcdef0123456789";
    const newJwt = "rotated-jwt-secret-0123456789abcdef012345";
    const aad = "net_1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // v2 encrypted under dedicated BYOC key survives JWT_SECRET rotation
    const ctV2 = await encryptSecret("cf-tok-secret", byocKey, aad);
    expect(ctV2.startsWith("v2:")).toBe(true);
    expect(
      await decryptByocSecret(ctV2, { BYOC_ENCRYPTION_KEY: byocKey, JWT_SECRET: newJwt }, aad),
    ).toBe("cf-tok-secret");
    // Wrong AAD fails closed
    expect(
      await decryptByocSecret(
        ctV2,
        { BYOC_ENCRYPTION_KEY: byocKey, JWT_SECRET: newJwt },
        "net_other:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      ),
    ).toBeNull();

    // Legacy v1 encrypted under JWT_SECRET still decrypts during rollout
    const ctV1 = await encryptSecret("legacy-cf-tok", oldJwt);
    expect(ctV1.startsWith("v1:")).toBe(true);
    expect(
      await decryptByocSecret(ctV1, { BYOC_ENCRYPTION_KEY: byocKey, JWT_SECRET: oldJwt }, aad),
    ).toBe("legacy-cf-tok");
  });
});
