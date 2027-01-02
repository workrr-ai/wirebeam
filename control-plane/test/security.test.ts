import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { handleRequest as app } from "../src/index";
import type { PeerMapPayload, WsEnvelope } from "../src/types";

function makeValidKey(seed: number): string {
  return btoa(`wirebeam-sec-test-k-${seed.toString().padStart(12, "0")}`);
}

async function apiJson<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T; headers: Headers }> {
  const res = await app(new Request(`https://wirebeam.io${path}`, init), env);
  return { status: res.status, body: (await res.json()) as T, headers: res.headers };
}

function waitForEnvelope<T>(
  ws: WebSocket,
  predicate: (env: WsEnvelope<T>) => boolean,
  timeoutMs = 5000,
  label = "envelope",
): Promise<WsEnvelope<T>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Timed out waiting for WS ${label}`)), timeoutMs);
    const onMsg = (evt: MessageEvent) => {
      try {
        const parsed = JSON.parse(String(evt.data)) as WsEnvelope<T>;
        if (predicate(parsed)) {
          clearTimeout(timer);
          ws.removeEventListener("message", onMsg);
          resolve(parsed);
        }
      } catch {
        // Ignore parse errors
      }
    };
    ws.addEventListener("message", onMsg);
  });
}

describe("Security hardening regression suite", () => {
  it("sets HSTS and CSP security headers on responses", async () => {
    const res = await apiJson<{ ok: boolean }>("/health");
    expect(res.status).toBe(200);
    expect(res.headers.get("strict-transport-security")).toContain("max-age=31536000");
    expect(res.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
  });

  it("returns 404 for removed legacy /agents/* and /v1/ai/setup-copilot routes", async () => {
    const agentRes = await app(
      new Request("https://wirebeam.io/agents/troubleshooter-agent/default"),
      env,
    );
    expect(agentRes.status).toBe(404);

    const copilotRes = await app(
      new Request("https://wirebeam.io/v1/ai/setup-copilot", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ environment: "ubuntu" }),
      }),
      env,
    );
    expect(copilotRes.status).toBe(404);
  });

  it("validates WireGuard public keys, CIDR prefixes, and hosted DNS suffixes strictly", async () => {
    const login = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "sec-val@wirebeam.io" }),
    });
    const auth = { "Content-Type": "application/json", Authorization: `Bearer ${login.body.token}` };

    const badCidr = await apiJson<{ error: string }>("/v1/networks", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "bad-cidr", cidr_prefix: "10.0.0.0/0" }),
    });
    expect(badCidr.status).toBe(400);

    const badPublicCidr = await apiJson<{ error: string }>("/v1/networks", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "pub-cidr", cidr_prefix: "8.8.0.0/16" }),
    });
    expect(badPublicCidr.status).toBe(400);

    const hostedEnv = { ...env, WIREBEAM_EDITION: "hosted" } as typeof env;
    const badSuffix = await app(
      new Request("https://wirebeam.io/v1/networks", {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ name: "evil-dns", dns_suffix: "google.com" }),
      }),
      hostedEnv,
    );
    expect(badSuffix.status).toBe(400);

    const okNet = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "sec-net", cidr_prefix: "10.13.0.0/16" }),
    });
    expect(okNet.status).toBe(201);

    const badKey = await apiJson<{ error: string }>(`/v1/networks/${okNet.body.network.id}/nodes`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "bad-key", wg_public_key: "not-a-valid-32-byte-wg-key-at-all!!!" }),
    });
    expect(badKey.status).toBe(400);
  });

  it("prevents member tag self-assignment and WebSocket node.register tag/key mutation while syncing self_tags", async () => {
    const owner = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "sec-owner@wirebeam.io" }),
    });
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` };

    const net = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "tag-lockdown" }),
    });
    const networkId = net.body.network.id;

    // Invite a low-privilege member
    const inv = await apiJson<{ dev_token: string }>(`/v1/networks/${networkId}/invites`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ email: "sec-member@wirebeam.io", role: "member" }),
    });
    const accepted = await apiJson<{ token: string }>("/v1/invites/accept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: inv.body.dev_token }),
    });
    const memberAuth = { "Content-Type": "application/json", Authorization: `Bearer ${accepted.body.token}` };

    // Member attempts to register with privileged tags and exit-node flag
    const origKey = makeValidKey(1);
    const reg = await apiJson<{ node: { id: string; tags: string[]; is_exit_node: boolean; wg_public_key: string }; device_token: string }>(
      `/v1/networks/${networkId}/nodes`,
      {
        method: "POST",
        headers: memberAuth,
        body: JSON.stringify({
          name: "member-box",
          wg_public_key: origKey,
          tags: ["admin", "prod"],
          is_exit_node: true,
        }),
      },
    );
    expect(reg.status).toBe(201);
    expect(reg.body.node.tags).toEqual([]);
    expect(reg.body.node.is_exit_node).toBe(false);

    // Admin assigns the legitimate tag "contractor" via PATCH
    const patched = await apiJson<{ node: { tags: string[] } }>(
      `/v1/networks/${networkId}/nodes/${reg.body.node.id}`,
      {
        method: "PATCH",
        headers: ownerAuth,
        body: JSON.stringify({ approved: true, tags: ["contractor"] }),
      },
    );
    expect(patched.status).toBe(200);
    expect(patched.body.node.tags).toEqual(["contractor"]);

    // Connect device WS and try to overwrite tags & wg_public_key via node.register
    const wsRes = await app(
      new Request(`https://wirebeam.io/v1/networks/${networkId}/ws`, {
        headers: {
          Upgrade: "websocket",
          Authorization: `Bearer ${reg.body.device_token}`,
        },
      }),
      env,
    );
    expect(wsRes.status).toBe(101);
    const ws = wsRes.webSocket!;
    ws.accept();

    const peerMapPromise = waitForEnvelope<PeerMapPayload>(ws, (e) => e.type === "mesh.peer_map");
    ws.send(
      JSON.stringify({
        v: 1,
        type: "node.register",
        id: "m1",
        ts: Date.now(),
        payload: {
          wg_public_key: makeValidKey(999),
          tags: ["admin"],
          os: "linux",
          client_version: "0.2.5",
        },
      }),
    );
    const pm = await peerMapPromise;
    expect(pm.payload.self_tags).toEqual(["contractor"]);

    const list = await apiJson<{ nodes: Array<{ id: string; tags: string[]; wg_public_key: string }> }>(
      `/v1/networks/${networkId}/nodes`,
      { headers: ownerAuth },
    );
    const node = list.body.nodes.find((n) => n.id === reg.body.node.id)!;
    expect(node.tags).toEqual(["contractor"]);
    expect(node.wg_public_key).toBe(origKey);
    ws.close();

    // Legacy AI rules endpoint returns 404 when CLOUD_PRO is unbound (self-hosted)
    const deniedAi = await app(
      new Request(`https://wirebeam.io/v1/networks/${networkId}/ai/rules`, {
        method: "POST",
        headers: memberAuth,
        body: JSON.stringify({ prompt: "allow all" }),
      }),
      { ...env, CLOUD_PRO: undefined } as unknown as Env,
    );
    expect(deniedAi.status).toBe(404);
  });

  it("locks out magic-link OTP after 5 failed attempts and consumes codes atomically", async () => {
    const email = "otp-lock@wirebeam.io";
    const sendRes = await apiJson<{ dev_code: string }>("/v1/auth/magic-link", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
    expect(sendRes.status).toBe(200);
    const realCode = sendRes.body.dev_code;
    const wrongCode = realCode === "000000" ? "111111" : "000000";

    for (let i = 0; i < 5; i++) {
      const bad = await apiJson<{ error: string }>("/v1/auth/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, code: wrongCode }),
      });
      expect(bad.status).toBe(401);
    }

    // Even the real code must now be rejected after 5 failed attempts.
    const locked = await apiJson<{ error: string }>("/v1/auth/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, code: realCode }),
    });
    expect(locked.status).toBe(401);
  });

  it("blocks suspended accounts and supports stream tickets and auth-key revocation", async () => {
    const login = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "suspend-me@wirebeam.io" }),
    });
    const auth = { "Content-Type": "application/json", Authorization: `Bearer ${login.body.token}` };

    const net = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "suspend-net" }),
    });
    const networkId = net.body.network.id;

    // Stream ticket works and long-lived ?token= is rejected
    const ticketRes = await apiJson<{ ticket: string }>(`/v1/networks/${networkId}/stream-ticket`, {
      method: "POST",
      headers: auth,
    });
    expect(ticketRes.status).toBe(200);
    expect(ticketRes.body.ticket.length).toBeGreaterThan(20);

    const legacyStream = await app(
      new Request(`https://wirebeam.io/v1/networks/${networkId}/stream?token=${encodeURIComponent(login.body.token)}`, {
        headers: { Upgrade: "websocket" },
      }),
      env,
    );
    expect(legacyStream.status).toBe(401);

    // Auth-key revocation
    const keyRes = await apiJson<{ auth_key: { id: string } }>(`/v1/networks/${networkId}/auth-keys`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ label: "temp-key" }),
    });
    expect(keyRes.status).toBe(201);
    const revRes = await apiJson<{ deleted: boolean }>(
      `/v1/networks/${networkId}/auth-keys/${keyRes.body.auth_key.id}`,
      { method: "DELETE", headers: auth },
    );
    expect(revRes.status).toBe(200);
    expect(revRes.body.deleted).toBe(true);

    // Suspend user directly in D1 -> API access must be blocked with 403
    await env.DB.prepare("UPDATE subscriptions SET status = 'suspended' WHERE user_id = ?")
      .bind(login.body.user.id)
      .run();

    const blockedMe = await apiJson<{ error: string }>("/v1/me", { headers: auth });
    expect(blockedMe.status).toBe(403);
  });

  it("requires POST confirmation on /auth/callback and redirects via hash fragment", async () => {
    const email = "callback-post@wirebeam.io";
    const sendRes = await apiJson<{ dev_token: string }>("/v1/auth/magic-link", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
    const rawToken = sendRes.body.dev_token;

    // GET must NOT consume the token (renders confirmation HTML form instead)
    const getRes = await app(
      new Request(`https://wirebeam.io/auth/callback?token=${encodeURIComponent(rawToken)}`),
      env,
    );
    expect(getRes.status).toBe(200);
    const html = await getRes.text();
    expect(html).toContain('method="POST"');

    // POST consumes the token and redirects with #token=... (not ?token=...)
    const form = new URLSearchParams({ token: rawToken });
    const postRes = await app(
      new Request("https://wirebeam.io/auth/callback", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form,
      }),
      env,
    );
    expect(postRes.status).toBe(303);
    const loc = postRes.headers.get("location") ?? "";
    expect(loc.startsWith("/#token=")).toBe(true);

    // Replaying the same token must fail
    const replay = await app(
      new Request("https://wirebeam.io/auth/callback", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form,
      }),
      env,
    );
    expect(replay.status).toBe(401);
  });

  it("enforces node key expiry (180d default, isolation on expiry, renewal, and disable expiry)", async () => {
    const login = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "key-expiry@wirebeam.io" }),
    });
    const auth = { "Content-Type": "application/json", Authorization: `Bearer ${login.body.token}` };

    const net = await apiJson<{ network: { id: string; do_id: string } }>("/v1/networks", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "expiry-net", cidr_prefix: "10.13.0.0/16" }),
    });
    expect(net.status).toBe(201);
    const netId = net.body.network.id;

    const regA = await apiJson<{
      node: { id: string; key_expires_at: number | null; key_expired: boolean };
      device_token: string;
    }>(`/v1/networks/${netId}/nodes`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "node-a", wg_public_key: makeValidKey(501) }),
    });
    const regB = await apiJson<{
      node: { id: string; key_expires_at: number | null; key_expired: boolean };
      device_token: string;
    }>(`/v1/networks/${netId}/nodes`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "node-b", wg_public_key: makeValidKey(502) }),
    });
    expect(regA.status).toBe(201);
    expect(regB.status).toBe(201);
    expect(regA.body.node.key_expired).toBe(false);
    expect(typeof regA.body.node.key_expires_at).toBe("number");
    const daysOut = (regA.body.node.key_expires_at! - Date.now()) / 86_400_000;
    expect(daysOut).toBeGreaterThan(179);
    expect(daysOut).toBeLessThanOrEqual(181);

    // Explicitly approve both nodes so expiry (not approval) is what isolates them
    await apiJson(`/v1/networks/${netId}/nodes/${regA.body.node.id}`, {
      method: "PATCH",
      headers: auth,
      body: JSON.stringify({ approved: true }),
    });
    await apiJson(`/v1/networks/${netId}/nodes/${regB.body.node.id}`, {
      method: "PATCH",
      headers: auth,
      body: JSON.stringify({ approved: true }),
    });

    // Expire node-a directly via DO RPC
    const stub = env.NETWORK_DO.getByName(net.body.network.do_id);
    const expiredNode = await stub.setNodeKeyExpiry(regA.body.node.id, Date.now() - 1000);
    expect(expiredNode?.key_expired).toBe(true);

    // Connect both WebSockets and confirm isolation
    const wsResA = await app(
      new Request(`https://wirebeam.io/v1/networks/${netId}/ws`, {
        headers: { Upgrade: "websocket", Authorization: `Bearer ${regA.body.device_token}` },
      }),
      env,
    );
    const wsResB = await app(
      new Request(`https://wirebeam.io/v1/networks/${netId}/ws`, {
        headers: { Upgrade: "websocket", Authorization: `Bearer ${regB.body.device_token}` },
      }),
      env,
    );
    const wsA = wsResA.webSocket!;
    const wsB = wsResB.webSocket!;
    wsA.accept();
    wsB.accept();

    const mapAProm = waitForEnvelope<PeerMapPayload>(wsA, (e) => e.type === "mesh.peer_map", 1500, "mapA");
    const mapBProm = waitForEnvelope<PeerMapPayload>(wsB, (e) => e.type === "mesh.peer_map", 1500, "mapB");
    wsA.send(JSON.stringify({ v: 1, type: "node.register", id: "1", ts: Date.now(), payload: {} }));
    wsB.send(JSON.stringify({ v: 1, type: "node.register", id: "2", ts: Date.now(), payload: {} }));
    const [mapA, mapB] = await Promise.all([mapAProm, mapBProm]);

    expect(mapA.payload.key_expired).toBe(true);
    expect(mapA.payload.peers).toEqual([]);
    expect(mapB.payload.peers.some((p) => p.id === regA.body.node.id)).toBe(false);

    // Expired node cannot request TURN or relay packets
    const turnErrProm = waitForEnvelope<{ message: string }>(
      wsA,
      (e) => e.type === "error" && e.payload.message.includes("expired"),
      1500,
      "turnErr",
    );
    wsA.send(
      JSON.stringify({ v: 1, type: "turn.request_creds", id: "3", ts: Date.now(), payload: { reason: "test" } }),
    );
    const turnErr = await turnErrProm;
    expect(turnErr.payload.message).toContain("Device key expired");

    const relayErrProm = waitForEnvelope<{ message: string }>(
      wsA,
      (e) => e.type === "error" && e.payload.message.includes("disabled"),
      1500,
      "relayErr",
    );
    wsA.send(
      JSON.stringify({
        v: 1,
        type: "relay.packet",
        id: "4",
        ts: Date.now(),
        payload: { to: regB.body.node.id, data: btoa("hello") },
      }),
    );
    await relayErrProm;

    // Admin renews node-a via PATCH renew_key_days -> peers reappear
    const renewedProm = waitForEnvelope<PeerMapPayload>(
      wsA,
      (e) => e.type === "mesh.peer_map" && e.payload.key_expired === false,
      1500,
      "renewed",
    );
    const renewRes = await apiJson<{ node: { key_expired: boolean; key_expires_at: number | null } }>(
      `/v1/networks/${netId}/nodes/${regA.body.node.id}`,
      {
        method: "PATCH",
        headers: auth,
        body: JSON.stringify({ renew_key_days: 90 }),
      },
    );
    expect(renewRes.status).toBe(200);
    expect(renewRes.body.node.key_expired).toBe(false);
    const renewedMap = await renewedProm;
    expect(renewedMap.payload.peers.some((p) => p.id === regB.body.node.id)).toBe(true);

    // Admin disables key expiry -> key_expires_at becomes null
    const disableRes = await apiJson<{ node: { key_expired: boolean; key_expires_at: number | null } }>(
      `/v1/networks/${netId}/nodes/${regA.body.node.id}`,
      {
        method: "PATCH",
        headers: auth,
        body: JSON.stringify({ disable_key_expiry: true }),
      },
    );
    expect(disableRes.status).toBe(200);
    expect(disableRes.body.node.key_expires_at).toBeNull();
    expect(disableRes.body.node.key_expired).toBe(false);

    wsA.close();
    wsB.close();
  });

  it("blocks TURN credential minting over HTTP when a node key is expired", async () => {
    const owner = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "turn-exp@wirebeam.io" }),
    });
    const auth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` };
    const net = await apiJson<{ network: { id: string; do_id: string } }>("/v1/networks", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "turn-exp-net" }),
    });
    const reg = await apiJson<{ node: { id: string }; device_token: string }>(
      `/v1/networks/${net.body.network.id}/nodes`,
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ name: "exp-node", wg_public_key: makeValidKey(701) }),
      },
    );
    await apiJson(`/v1/networks/${net.body.network.id}/nodes/${reg.body.node.id}`, {
      method: "PATCH",
      headers: auth,
      body: JSON.stringify({ approved: true }),
    });
    const stub = env.NETWORK_DO.getByName(net.body.network.do_id);
    await stub.setNodeKeyExpiry(reg.body.node.id, Date.now() - 60_000);
    const turnRes = await apiJson<{ code: string }>(
      `/v1/networks/${net.body.network.id}/turn-credentials`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${reg.body.device_token}` },
        body: JSON.stringify({ reason: "symmetric_nat" }),
      },
    );
    expect(turnRes.status).toBe(403);
    expect(turnRes.body.code).toBe("key_expired");
  });

  it("revokes user JWTs immediately on POST /v1/auth/logout via token_version", async () => {
    const login = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "logout-rev@wirebeam.io" }),
    });
    const auth = { Authorization: `Bearer ${login.body.token}` };
    const okMe = await apiJson<{ user: { id: string } }>("/v1/me", { headers: auth });
    expect(okMe.status).toBe(200);

    const logoutRes = await apiJson<{ ok: boolean }>("/v1/auth/logout", {
      method: "POST",
      headers: auth,
    });
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get("set-cookie")).toContain("Max-Age=0");

    const staleMe = await apiJson<{ error: string }>("/v1/me", { headers: auth });
    expect(staleMe.status).toBe(401);
  });

  it("enforces max_uses on auth keys atomically", async () => {
    const owner = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "maxuses@wirebeam.io" }),
    });
    const auth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` };
    const net = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "maxuses-net" }),
    });
    const keyRes = await apiJson<{ auth_key: { raw_key: string } }>(
      `/v1/networks/${net.body.network.id}/auth-keys`,
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ label: "single-use", max_uses: 1 }),
      },
    );
    expect(keyRes.status).toBe(201);
    const first = await apiJson<{ node: { id: string } }>(`/v1/networks/${net.body.network.id}/nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "once-1", wg_public_key: makeValidKey(710), auth_key: keyRes.body.auth_key.raw_key }),
    });
    expect(first.status).toBe(201);

    const second = await apiJson<{ error: string }>(`/v1/networks/${net.body.network.id}/nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "once-2", wg_public_key: makeValidKey(711), auth_key: keyRes.body.auth_key.raw_key }),
    });
    expect(second.status).toBe(401);
  });

  it("refreshes device JWTs for approved active nodes and blocks expired keys", async () => {
    const owner = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "dev-refresh@wirebeam.io" }),
    });
    const auth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` };
    const net = await apiJson<{ network: { id: string; do_id: string } }>("/v1/networks", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "refresh-net" }),
    });
    const reg = await apiJson<{ node: { id: string }; device_token: string }>(
      `/v1/networks/${net.body.network.id}/nodes`,
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ name: "refresh-box", wg_public_key: makeValidKey(720) }),
      },
    );
    await apiJson(`/v1/networks/${net.body.network.id}/nodes/${reg.body.node.id}`, {
      method: "PATCH",
      headers: auth,
      body: JSON.stringify({ approved: true }),
    });

    const okRefresh = await apiJson<{ device_token: string; expires_in: number }>(
      `/v1/networks/${net.body.network.id}/devices/refresh`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${reg.body.device_token}` },
      },
    );
    expect(okRefresh.status).toBe(200);
    expect(okRefresh.body.device_token.length).toBeGreaterThan(20);
    expect(okRefresh.body.expires_in).toBe(60 * 60 * 24 * 30);

    const stub = env.NETWORK_DO.getByName(net.body.network.do_id);
    await stub.setNodeKeyExpiry(reg.body.node.id, Date.now() - 60_000);

    const blockedRefresh = await apiJson<{ code: string }>(
      `/v1/networks/${net.body.network.id}/devices/refresh`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${okRefresh.body.device_token}` },
      },
    );
    expect(blockedRefresh.status).toBe(403);
    expect(blockedRefresh.body.code).toBe("key_expired");
  });

  it("blocks suspended users on login verify, preserves owner on invite accept, and supports Round 4 admin APIs", async () => {
    const ownerEmail = "r4-owner@wirebeam.io";
    const owner = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.41" },
      body: JSON.stringify({ email: ownerEmail }),
    });
    expect(owner.status).toBe(200);
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` };

    const member = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.42" },
      body: JSON.stringify({ email: "r4-member@wirebeam.io" }),
    });
    expect(member.status).toBe(200);
    const memberAuth = { "Content-Type": "application/json", Authorization: `Bearer ${member.body.token}` };

    const net = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "r4-net" }),
    });
    expect(net.status).toBe(201);
    const netId = net.body.network.id;

    // Owner cannot be demoted by accepting a member invite sent to ownerEmail
    const ownerInv = await apiJson<{ invite_id: string; dev_token: string }>(
      `/v1/networks/${netId}/invites`,
      {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({ email: ownerEmail, role: "member" }),
      },
    );
    expect(ownerInv.status).toBe(201);
    const acceptOwner = await apiJson<{ ok: boolean }>("/v1/invites/accept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: ownerInv.body.dev_token }),
    });
    expect(acceptOwner.status).toBe(200);
    const ownerRow = await env.DB.prepare(
      "SELECT role FROM network_members WHERE network_id = ? AND user_id = ?",
    )
      .bind(netId, owner.body.user.id)
      .first<{ role: string }>();
    expect(ownerRow?.role).toBe("owner");

    // Invite revoke (DELETE /v1/networks/:id/invites/:inviteId)
    const tempInv = await apiJson<{ invite_id: string; dev_token: string }>(
      `/v1/networks/${netId}/invites`,
      {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({ email: "revoke-me@wirebeam.io", role: "member" }),
      },
    );
    expect(tempInv.status).toBe(201);
    const revokeRes = await apiJson<{ deleted: boolean }>(
      `/v1/networks/${netId}/invites/${tempInv.body.invite_id}`,
      { method: "DELETE", headers: ownerAuth },
    );
    expect(revokeRes.status).toBe(200);
    expect(revokeRes.body.deleted).toBe(true);

    // Join member, promote to admin via PATCH /members/:userId, block owner role change
    const memInv = await apiJson<{ invite_id: string; dev_token: string }>(
      `/v1/networks/${netId}/invites`,
      {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({ email: "r4-member@wirebeam.io", role: "member" }),
      },
    );
    await apiJson("/v1/invites/accept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: memInv.body.dev_token }),
    });
    const promoteRes = await apiJson<{ role: string }>(
      `/v1/networks/${netId}/members/${member.body.user.id}`,
      {
        method: "PATCH",
        headers: ownerAuth,
        body: JSON.stringify({ role: "admin" }),
      },
    );
    expect(promoteRes.status).toBe(200);
    expect(promoteRes.body.role).toBe("admin");

    const demoteOwner = await apiJson<{ error: string }>(
      `/v1/networks/${netId}/members/${owner.body.user.id}`,
      {
        method: "PATCH",
        headers: memberAuth,
        body: JSON.stringify({ role: "member" }),
      },
    );
    expect(demoteOwner.status).toBe(400);

    // Policy GET/PATCH and visibility in GET /rules
    const initPolicy = await apiJson<{ default_action: string }>(`/v1/networks/${netId}/policy`, {
      headers: ownerAuth,
    });
    expect(initPolicy.body.default_action).toBe("allow");

    const denyPolicy = await apiJson<{ default_action: string }>(`/v1/networks/${netId}/policy`, {
      method: "PATCH",
      headers: ownerAuth,
      body: JSON.stringify({ default_action: "deny" }),
    });
    expect(denyPolicy.status).toBe(200);
    expect(denyPolicy.body.default_action).toBe("deny");

    const rulesRes = await apiJson<{ rules: unknown[]; default_action: string }>(
      `/v1/networks/${netId}/rules`,
      { headers: ownerAuth },
    );
    expect(rulesRes.status).toBe(200);
    expect(rulesRes.body.default_action).toBe("deny");

    // Audit logs endpoint with limit & action filter
    const auditAll = await apiJson<{ audit_logs: Array<{ action: string }>; next_before: number | null }>(
      `/v1/networks/${netId}/audit-logs?limit=2`,
      { headers: ownerAuth },
    );
    expect(auditAll.status).toBe(200);
    expect(auditAll.body.audit_logs.length).toBe(2);
    expect(typeof auditAll.body.next_before).toBe("number");

    const auditPolicy = await apiJson<{ audit_logs: Array<{ action: string }> }>(
      `/v1/networks/${netId}/audit-logs?action=policy.updated`,
      { headers: ownerAuth },
    );
    expect(auditPolicy.status).toBe(200);
    expect(auditPolicy.body.audit_logs.length).toBe(1);
    expect(auditPolicy.body.audit_logs[0]!.action).toBe("policy.updated");

    // Admin cannot delete network; owner can
    const adminDelete = await apiJson<{ error: string }>(`/v1/networks/${netId}`, {
      method: "DELETE",
      headers: memberAuth,
    });
    expect(adminDelete.status).toBe(403);

    const ownerDelete = await apiJson<{ deleted: boolean }>(`/v1/networks/${netId}`, {
      method: "DELETE",
      headers: ownerAuth,
    });
    expect(ownerDelete.status).toBe(200);
    expect(ownerDelete.body.deleted).toBe(true);

    // Suspended user must get 403 on POST /v1/auth/verify and POST /v1/auth/dev-login
    const suspendedEmail = "r4-suspended@wirebeam.io";
    const sus = await apiJson<{ user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.43" },
      body: JSON.stringify({ email: suspendedEmail }),
    });
    expect(sus.status).toBe(200);
    await env.DB.prepare("UPDATE subscriptions SET status = 'suspended' WHERE user_id = ?")
      .bind(sus.body.user.id)
      .run();

    const ml = await apiJson<{ dev_token: string }>("/v1/auth/magic-link", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.43" },
      body: JSON.stringify({ email: suspendedEmail }),
    });
    expect(ml.status).toBe(200);
    const verifyBlocked = await apiJson<{ error: string }>("/v1/auth/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.43" },
      body: JSON.stringify({ token: ml.body.dev_token }),
    });
    expect(verifyBlocked.status).toBe(403);

    const devLoginBlocked = await apiJson<{ error: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.43" },
      body: JSON.stringify({ email: suspendedEmail }),
    });
    expect(devLoginBlocked.status).toBe(403);
  });
});
