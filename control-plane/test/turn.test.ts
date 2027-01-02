import { env } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { handleRequest as app } from "../src/index";
import { mintTurnCredentials } from "../src/turn";

afterEach(() => vi.restoreAllMocks());

async function apiJson<T>(path: string, init: RequestInit = {}, testEnv = env): Promise<{ status: number; body: T }> {
  const res = await app(new Request(`https://wirebeam.io${path}`, init), testEnv);
  return { status: res.status, body: (await res.json()) as T };
}

describe("Phase 2 — Realtime TURN minting & metering", () => {
  it("mints short-lived ICE credentials for approved nodes and rejects unapproved nodes", async () => {
    const mockEnv = {
      ...env,
      TURN_KEY_ID: "turn_key_test_123",
      TURN_API_TOKEN: "turn_secret_never_leak",
    } as typeof env;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("rtc.live.cloudflare.com")) {
        return Response.json({
          iceServers: {
            urls: [
              "stun:stun.cloudflare.com:3478",
              "turn:turn.cloudflare.com:3478?transport=udp",
              "turns:turn.cloudflare.com:5349?transport=tcp",
            ],
            username: "cf_turn_user_1",
            credential: "cf_turn_cred_1",
          },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const login = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "turn@wirebeam.io" }),
    }, mockEnv);
    const netRes = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${login.body.token}` },
      body: JSON.stringify({ name: "turn-mesh" }),
    }, mockEnv);
    const networkId = netRes.body.network.id;

    const nodeRes = await apiJson<{ node: { id: string }; device_token: string }>(
      `/v1/networks/${networkId}/nodes`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${login.body.token}` },
        body: JSON.stringify({
          name: "nat-box",
          wg_public_key: btoa("turn-test-wg-public-key-00000001"),
        }),
      },
      mockEnv,
    );

    // Unapproved rejected
    const denied = await apiJson<{ code: string }>(
      `/v1/networks/${networkId}/turn-credentials`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${nodeRes.body.device_token}` },
        body: JSON.stringify({ reason: "symmetric_nat" }),
      },
      mockEnv,
    );
    expect(denied.status).toBe(403);
    expect(denied.body.code).toBe("node_not_approved");

    // Approve node
    await apiJson(`/v1/networks/${networkId}/nodes/${nodeRes.body.node.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${login.body.token}` },
      body: JSON.stringify({ approved: true }),
    }, mockEnv);

    // Approved succeeds without leaking TURN_API_TOKEN
    const granted = await apiJson<{
      ok: boolean;
      urls: string[];
      username: string;
      credential: string;
      ttl_seconds: number;
      quota_remaining_bytes: number;
    }>(
      `/v1/networks/${networkId}/turn-credentials`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${nodeRes.body.device_token}` },
        body: JSON.stringify({ reason: "handshake_timeout" }),
      },
      mockEnv,
    );
    expect(granted.status).toBe(200);
    expect(granted.body.ok).toBe(true);
    expect(granted.body.username).toBe("cf_turn_user_1");
    expect(granted.body.ttl_seconds).toBe(900);
    expect(JSON.stringify(granted.body)).not.toContain("turn_secret_never_leak");

    // Exhaust quota and verify structured quota_exceeded response
    const month = new Date().toISOString().slice(0, 7);
    const globalRow = await env.DB.prepare(
      "SELECT credentials_issued, estimated_bytes FROM turn_usage WHERE user_id = '__global__' AND month_key = ?",
    )
      .bind(month)
      .first<{ credentials_issued: number; estimated_bytes: number }>();
    expect(globalRow?.credentials_issued).toBeGreaterThanOrEqual(1);
    expect(globalRow?.estimated_bytes).toBeGreaterThanOrEqual(50 * 1024 * 1024);

    await env.DB.prepare(
      "UPDATE turn_usage SET estimated_bytes = 999999999999 WHERE user_id = ? AND month_key = ?",
    )
      .bind(login.body.user.id, month)
      .run();

    const exhausted = await mintTurnCredentials(mockEnv, {
      owner_user_id: login.body.user.id,
      network_id: networkId,
      node_id: nodeRes.body.node.id,
      reason: "symmetric_nat",
    });
    expect(exhausted.ok).toBe(false);
    if (!exhausted.ok) {
      expect(exhausted.code).toBe("quota_exceeded");
      expect(exhausted.upgrade_url).toBe("https://wirebeam.io/?view=billing");
    }

    // Test global relay safety circuit-breaker (MAX_GLOBAL_TURN_BYTES)
    await env.DB.batch([
      env.DB.prepare(
        "UPDATE turn_usage SET estimated_bytes = 1000 WHERE user_id = ? AND month_key = ?",
      ).bind(login.body.user.id, month),
      env.DB.prepare(
        "UPDATE turn_usage SET estimated_bytes = 1000 WHERE user_id = '__global__' AND month_key = ?",
      ).bind(month),
    ]);

    const cappedEnv = {
      ...mockEnv,
      MAX_GLOBAL_TURN_BYTES: "500",
    } as typeof env;

    const globalBlocked = await mintTurnCredentials(cappedEnv, {
      owner_user_id: login.body.user.id,
      network_id: networkId,
      node_id: nodeRes.body.node.id,
      reason: "symmetric_nat",
    });
    expect(globalBlocked.ok).toBe(false);
    if (!globalBlocked.ok) {
      expect(globalBlocked.code).toBe("quota_exceeded");
      expect(globalBlocked.message).toContain("Global relay safety cap");
    }
    // User reservation must have been refunded after global cap rejection
    const userAfterGlobalBlock = await env.DB.prepare(
      "SELECT estimated_bytes FROM turn_usage WHERE user_id = ? AND month_key = ?",
    )
      .bind(login.body.user.id, month)
      .first<{ estimated_bytes: number }>();
    expect(userAfterGlobalBlock?.estimated_bytes).toBe(1000);
  });
});
