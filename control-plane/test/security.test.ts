import { env } from "cloudflare:test";
import { afterEach, describe, expect, it, vi } from "vitest";
import { deliverNetworkAlert, dispatchNetworkAlert, validateAlertWebhookUrl } from "../src/alerts";
import { verifyTurnstileIfConfigured } from "../src/auth";
import { handleRequest as app } from "../src/index";
import { createNetworkInvite } from "../src/teams";
import { mintTurnCredentials } from "../src/turn";
import { safeReturnTo } from "../src/tunnels";
import type { PeerMapPayload, WsEnvelope } from "../src/types";

afterEach(() => vi.restoreAllMocks());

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

    // Invite a low-privilege member (email invite requires authenticated matching user)
    const memberLogin = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "sec-member@wirebeam.io" }),
    });
    const memberAuth = { "Content-Type": "application/json", Authorization: `Bearer ${memberLogin.body.token}` };
    const inv = await apiJson<{ dev_token: string }>(`/v1/networks/${networkId}/invites`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ email: "sec-member@wirebeam.io", role: "member" }),
    });
    const accepted = await apiJson<{ ok: boolean; token?: string }>("/v1/invites/accept", {
      method: "POST",
      headers: memberAuth,
      body: JSON.stringify({ token: inv.body.dev_token }),
    });
    expect(accepted.status).toBe(200);
    expect(accepted.body.token).toBeUndefined();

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

    // POST consumes the token, sets HttpOnly wb_session cookie, and redirects to / WITHOUT #token=
    const form = new URLSearchParams({ token: rawToken });
    const postRes = await app(
      new Request("https://wirebeam.io/auth/callback", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "https://wirebeam.io",
        },
        body: form,
      }),
      env,
    );
    expect(postRes.status).toBe(303);
    expect(postRes.headers.get("location")).toBe("/");
    const setCookie = postRes.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain("wb_session=");
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("Secure");
    expect(setCookie).toContain("SameSite=Lax");

    // Replaying the same token must fail
    const replay = await app(
      new Request("https://wirebeam.io/auth/callback", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Origin: "https://wirebeam.io",
        },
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

    // Expired node receives structured turn.creds_response (not error) so clients never deadlock (5.2)
    const turnErrProm = waitForEnvelope<{ ok: boolean; code?: string; error?: string; message?: string }>(
      wsA,
      (e) => e.type === "turn.creds_response" && e.payload.ok === false,
      1500,
      "turnErr",
    );
    wsA.send(
      JSON.stringify({ v: 1, type: "turn.request_creds", id: "3", ts: Date.now(), payload: { reason: "test" } }),
    );
    const turnErr = await turnErrProm;
    expect(turnErr.payload.code).toBe("key_expired");
    expect(turnErr.payload.error).toContain("Device key expired");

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
      headers: ownerAuth,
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
    const memAccept = await apiJson("/v1/invites/accept", {
      method: "POST",
      headers: memberAuth,
      body: JSON.stringify({ token: memInv.body.dev_token }),
    });
    expect(memAccept.status).toBe(200);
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

  it("enforces cross-tenant isolation across all network-scoped routes and device JWT endpoints (4.3)", async () => {
    const owner = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.101" },
      body: JSON.stringify({ email: "iso-owner@wirebeam.io" }),
    });
    const outsider = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.102" },
      body: JSON.stringify({ email: "iso-outsider@wirebeam.io" }),
    });
    expect(owner.status).toBe(200);
    expect(outsider.status).toBe(200);
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` };
    const outsiderAuth = { "Content-Type": "application/json", Authorization: `Bearer ${outsider.body.token}` };

    const netA = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "iso-a" }),
    });
    const netB = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: outsiderAuth,
      body: JSON.stringify({ name: "iso-b" }),
    });
    const netAId = netA.body.network.id;
    const netBId = netB.body.network.id;

    // Seed resources inside netA
    const rule = await apiJson<{ rule: { id: string } }>(`/v1/networks/${netAId}/rules`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({
        description: "iso-rule",
        src_tag: "*",
        dst_tag: "*",
        protocol: "tcp",
        port_range: "443",
        action: "allow",
      }),
    });
    const key = await apiJson<{ auth_key: { id: string } }>(`/v1/networks/${netAId}/auth-keys`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ label: "iso-key" }),
    });
    const inv = await apiJson<{ invite_id: string }>(`/v1/networks/${netAId}/invites`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ email: "iso-pending@wirebeam.io", role: "member" }),
    });
    const devB = await apiJson<{ node: { id: string }; device_token: string }>(
      `/v1/networks/${netBId}/nodes`,
      {
        method: "POST",
        headers: outsiderAuth,
        body: JSON.stringify({ name: "dev-b", wg_public_key: makeValidKey(801) }),
      },
    );
    expect(devB.status).toBe(201);

    const outsiderCases: Array<{ method: string; path: string; body?: unknown }> = [
      { method: "GET", path: `/v1/networks/${netAId}/alerts` },
      { method: "PUT", path: `/v1/networks/${netAId}/alerts`, body: { enabled: true } },
      { method: "POST", path: `/v1/networks/${netAId}/alerts/test`, body: {} },
      { method: "GET", path: `/v1/networks/${netAId}/policy` },
      { method: "PATCH", path: `/v1/networks/${netAId}/policy`, body: { default_action: "deny" } },
      { method: "GET", path: `/v1/networks/${netAId}/rules` },
      {
        method: "POST",
        path: `/v1/networks/${netAId}/rules`,
        body: { description: "x", src_tag: "*", dst_tag: "*", protocol: "any", action: "allow" },
      },
      {
        method: "POST",
        path: `/v1/networks/${netAId}/rules/apply-batch`,
        body: { rules: [{ description: "x", src_tag: "*", dst_tag: "*", protocol: "any", action: "allow" }] },
      },
      { method: "DELETE", path: `/v1/networks/${netAId}/rules/${rule.body.rule.id}` },
      { method: "PATCH", path: `/v1/networks/${netAId}/members/${owner.body.user.id}`, body: { role: "member" } },
      { method: "DELETE", path: `/v1/networks/${netAId}/members/${owner.body.user.id}` },
      { method: "DELETE", path: `/v1/networks/${netAId}/invites/${inv.body.invite_id}` },
      { method: "DELETE", path: `/v1/networks/${netAId}/auth-keys/${key.body.auth_key.id}` },
      { method: "GET", path: `/v1/networks/${netAId}/egress-routes` },
      {
        method: "POST",
        path: `/v1/networks/${netAId}/egress-routes`,
        body: { cidr: "203.0.113.0/24", exit_node_id: "node_missing" },
      },
      { method: "DELETE", path: `/v1/networks/${netAId}/egress-routes/egr_missing` },
      { method: "GET", path: `/v1/networks/${netAId}/events` },
      { method: "GET", path: `/v1/networks/${netAId}/audit-logs` },
      { method: "GET", path: `/v1/networks/${netAId}/audit-logs/export?format=ndjson` },
    ];

    for (const tc of outsiderCases) {
      const res = await apiJson(tc.path, {
        method: tc.method,
        headers: outsiderAuth,
        ...(tc.body !== undefined ? { body: JSON.stringify(tc.body) } : {}),
      });
      expect([403, 404], `${tc.method} ${tc.path} returned ${res.status}`).toContain(res.status);
    }

    // Wrong-network device JWT rejected across /ws, /devices/refresh, /turn-credentials, and /tunnels
    const wrongDevAuth = { "Content-Type": "application/json", Authorization: `Bearer ${devB.body.device_token}` };
    const wsMismatch = await app(
      new Request(`https://wirebeam.io/v1/networks/${netAId}/ws`, {
        headers: { Upgrade: "websocket", Authorization: `Bearer ${devB.body.device_token}` },
      }),
      env,
    );
    expect(wsMismatch.status).toBe(403);
    for (const tc of [
      { method: "POST", path: `/v1/networks/${netAId}/devices/refresh` },
      { method: "POST", path: `/v1/networks/${netAId}/turn-credentials`, body: { reason: "symmetric_nat" } },
      { method: "GET", path: `/v1/networks/${netAId}/tunnels` },
      { method: "POST", path: `/v1/networks/${netAId}/tunnels`, body: { target_port: 3000 } },
    ]) {
      const res = await apiJson(tc.path, {
        method: tc.method,
        headers: wrongDevAuth,
        ...(tc.body !== undefined ? { body: JSON.stringify(tc.body) } : {}),
      });
      expect([401, 403], `wrong device ${tc.method} ${tc.path} returned ${res.status}`).toContain(res.status);
    }
  });

  it("removes members completely: revokes membership, auth keys, DO nodes, and closes viewer WS (4.3)", async () => {
    const owner = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.103" },
      body: JSON.stringify({ email: "rm-owner@wirebeam.io" }),
    });
    const admin = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.104" },
      body: JSON.stringify({ email: "rm-admin@wirebeam.io" }),
    });
    const member = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.105" },
      body: JSON.stringify({ email: "rm-member@wirebeam.io" }),
    });
    expect(owner.status).toBe(200);
    expect(admin.status).toBe(200);
    expect(member.status).toBe(200);
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` };
    const adminAuth = { "Content-Type": "application/json", Authorization: `Bearer ${admin.body.token}` };
    const memberAuth = { "Content-Type": "application/json", Authorization: `Bearer ${member.body.token}` };

    const net = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "rm-net" }),
    });
    const netId = net.body.network.id;

    // Add admin and member
    await env.DB.batch([
      env.DB.prepare("INSERT INTO network_members (network_id, user_id, role, joined_at) VALUES (?, ?, 'admin', ?)")
        .bind(netId, admin.body.user.id, Date.now()),
      env.DB.prepare("INSERT INTO network_members (network_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)")
        .bind(netId, member.body.user.id, Date.now()),
    ]);

    // Admin mints an auth key & registers a node
    const adminKey = await apiJson<{ auth_key: { id: string } }>(`/v1/networks/${netId}/auth-keys`, {
      method: "POST",
      headers: adminAuth,
      body: JSON.stringify({ label: "admin-key" }),
    });
    expect(adminKey.status).toBe(201);
    const adminNode = await apiJson<{ node: { id: string } }>(`/v1/networks/${netId}/nodes`, {
      method: "POST",
      headers: adminAuth,
      body: JSON.stringify({ name: "admin-box", wg_public_key: makeValidKey(810) }),
    });
    expect(adminNode.status).toBe(201);

    // Connect admin dashboard viewer WebSocket
    const ticketRes = await apiJson<{ ticket: string }>(`/v1/networks/${netId}/stream-ticket`, {
      method: "POST",
      headers: adminAuth,
    });
    const viewerRes = await app(
      new Request(
        `https://wirebeam.io/v1/networks/${netId}/stream?ticket=${encodeURIComponent(ticketRes.body.ticket)}`,
        { headers: { Upgrade: "websocket" } },
      ),
      env,
    );
    expect(viewerRes.status).toBe(101);
    const viewerWs = viewerRes.webSocket!;
    viewerWs.accept();
    const closeProm = new Promise<number>((resolve) => {
      viewerWs.addEventListener("close", (e) => resolve(e.code));
    });

    // Member cannot remove admin (403); owner cannot be removed (400)
    const memDenied = await apiJson(`/v1/networks/${netId}/members/${admin.body.user.id}`, {
      method: "DELETE",
      headers: memberAuth,
    });
    expect(memDenied.status).toBe(403);
    const ownerProtected = await apiJson(`/v1/networks/${netId}/members/${owner.body.user.id}`, {
      method: "DELETE",
      headers: adminAuth,
    });
    expect(ownerProtected.status).toBe(400);

    // Owner removes admin -> revokes membership, auth key, DO node, and closes viewer WS
    const removed = await apiJson<{ removed: boolean; revoked_nodes: number }>(
      `/v1/networks/${netId}/members/${admin.body.user.id}`,
      { method: "DELETE", headers: ownerAuth },
    );
    expect(removed.status).toBe(200);
    expect(removed.body.removed).toBe(true);
    expect(removed.body.revoked_nodes).toBe(1);

    const closeCode = await closeProm;
    expect(closeCode).toBe(1008);

    const memRow = await env.DB.prepare(
      "SELECT 1 FROM network_members WHERE network_id = ? AND user_id = ?",
    )
      .bind(netId, admin.body.user.id)
      .first();
    expect(memRow).toBeNull();
    const keyRow = await env.DB.prepare("SELECT 1 FROM auth_keys WHERE id = ?")
      .bind(adminKey.body.auth_key.id)
      .first();
    expect(keyRow).toBeNull();
    const nodesAfter = await apiJson<{ nodes: Array<{ id: string }> }>(`/v1/networks/${netId}/nodes`, {
      headers: ownerAuth,
    });
    expect(nodesAfter.body.nodes.some((n) => n.id === adminNode.body.node.id)).toBe(false);
  });

  it("covers /events, /rules/apply-batch, DELETE /rules/:ruleId, and /releases/:filename (4.4)", async () => {
    const owner = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.106" },
      body: JSON.stringify({ email: "routes-owner@wirebeam.io" }),
    });
    const member = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.107" },
      body: JSON.stringify({ email: "routes-member@wirebeam.io" }),
    });
    expect(owner.status).toBe(200);
    expect(member.status).toBe(200);
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` };
    const memberAuth = { "Content-Type": "application/json", Authorization: `Bearer ${member.body.token}` };

    const net = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "routes-net" }),
    });
    const netId = net.body.network.id;
    await env.DB.prepare("INSERT INTO network_members (network_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)")
      .bind(netId, member.body.user.id, Date.now())
      .run();

    // Register node & connect WS to generate a join event
    const reg = await apiJson<{ node: { id: string }; device_token: string }>(`/v1/networks/${netId}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "evt-box", wg_public_key: makeValidKey(820) }),
    });
    const wsRes = await app(
      new Request(`https://wirebeam.io/v1/networks/${netId}/ws`, {
        headers: { Upgrade: "websocket", Authorization: `Bearer ${reg.body.device_token}` },
      }),
      env,
    );
    const ws = wsRes.webSocket!;
    ws.accept();
    const pmProm = waitForEnvelope<PeerMapPayload>(ws, (e) => e.type === "mesh.peer_map");
    ws.send(JSON.stringify({ v: 1, type: "node.register", id: "e1", ts: Date.now(), payload: { os: "linux" } }));
    await pmProm;
    ws.close();

    // GET /events happy path + node_id filter
    const evts = await apiJson<{ events: Array<{ event_type: string; node_id: string }> }>(
      `/v1/networks/${netId}/events?node_id=${reg.body.node.id}`,
      { headers: ownerAuth },
    );
    expect(evts.status).toBe(200);
    expect(evts.body.events.some((e) => e.event_type === "join")).toBe(true);

    // POST /rules/apply-batch validation, RBAC, happy path + audit log
    const badBatch = await apiJson(`/v1/networks/${netId}/rules/apply-batch`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ rules: [] }),
    });
    expect(badBatch.status).toBe(400);
    const memBatch = await apiJson(`/v1/networks/${netId}/rules/apply-batch`, {
      method: "POST",
      headers: memberAuth,
      body: JSON.stringify({
        rules: [{ description: "m", src_tag: "*", dst_tag: "*", protocol: "any", action: "allow" }],
      }),
    });
    expect(memBatch.status).toBe(403);
    const batch = await apiJson<{ applied: Array<{ id: string }>; count: number }>(
      `/v1/networks/${netId}/rules/apply-batch`,
      {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({
          rules: [
            { description: "r1", src_tag: "dev", dst_tag: "db", protocol: "tcp", port_range: "5432", action: "allow", priority: 10 },
            { description: "r2", src_tag: "*", dst_tag: "db", protocol: "any", action: "deny", priority: 20 },
          ],
        }),
      },
    );
    expect(batch.status).toBe(201);
    expect(batch.body.count).toBe(2);
    const batchAudit = await env.DB.prepare(
      "SELECT action FROM audit_logs WHERE network_id = ? AND action = 'rules.batch_applied'",
    )
      .bind(netId)
      .first<{ action: string }>();
    expect(batchAudit?.action).toBe("rules.batch_applied");

    // DELETE /rules/:ruleId RBAC, 404, happy path + audit log
    const memDel = await apiJson(`/v1/networks/${netId}/rules/${batch.body.applied[0]!.id}`, {
      method: "DELETE",
      headers: memberAuth,
    });
    expect(memDel.status).toBe(403);
    const missingDel = await apiJson(`/v1/networks/${netId}/rules/rule_missing`, {
      method: "DELETE",
      headers: ownerAuth,
    });
    expect(missingDel.status).toBe(404);
    const okDel = await apiJson<{ deleted: boolean }>(
      `/v1/networks/${netId}/rules/${batch.body.applied[0]!.id}`,
      { method: "DELETE", headers: ownerAuth },
    );
    expect(okDel.status).toBe(200);
    expect(okDel.body.deleted).toBe(true);
    const delAudit = await env.DB.prepare(
      "SELECT action FROM audit_logs WHERE network_id = ? AND action = 'rule.deleted'",
    )
      .bind(netId)
      .first<{ action: string }>();
    expect(delAudit?.action).toBe("rule.deleted");

    // GET /releases/:filename path-traversal, unbound R2 (503), 404, and headers
    const traversal = await app(new Request("https://wirebeam.io/releases/..%2Fsecret.txt"), env);
    expect(traversal.status).toBe(400);
    const badName = await app(new Request("https://wirebeam.io/releases/bad;name.tar.gz"), env);
    expect(badName.status).toBe(400);
    const noBucket = await app(new Request("https://wirebeam.io/releases/wirebeam.tar.gz"), {
      ...env,
      RELEASES: undefined,
    } as unknown as Env);
    expect(noBucket.status).toBe(503);

    const mockBucket = {
      get: async (key: string) => {
        if (key === "wirebeam.tar.gz") {
          return {
            body: "archive-bytes",
            writeHttpMetadata: () => {},
          };
        }
        if (key === "latest.json") {
          return {
            body: '{"version":"1.0.0"}',
            writeHttpMetadata: () => {},
          };
        }
        return null;
      },
    } as unknown as R2Bucket;
    const bucketEnv = { ...env, RELEASES: mockBucket } as unknown as Env;
    const missObj = await app(new Request("https://wirebeam.io/releases/missing.tar.gz"), bucketEnv);
    expect(missObj.status).toBe(404);
    const tarObj = await app(new Request("https://wirebeam.io/releases/wirebeam.tar.gz"), bucketEnv);
    expect(tarObj.status).toBe(200);
    expect(tarObj.headers.get("content-type")).toBe("application/gzip");
    expect(tarObj.headers.get("cache-control")).toBe("public, max-age=300");
    const jsonObj = await app(new Request("https://wirebeam.io/releases/latest.json"), bucketEnv);
    expect(jsonObj.status).toBe(200);
    expect(jsonObj.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(jsonObj.headers.get("cache-control")).toBe("no-cache, max-age=0");
  });

  it("blocks invite takeover (0.0), WS viewer header smuggling (0.1), auth_key impersonation (0.2), /pro/internal/* (0.4), and enforces JSON/WS limits (5.21)", async () => {
    const owner = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.108" },
      body: JSON.stringify({ email: "neg-owner@wirebeam.io" }),
    });
    const wrongUser = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.109" },
      body: JSON.stringify({ email: "neg-wrong@wirebeam.io" }),
    });
    expect(owner.status).toBe(200);
    expect(wrongUser.status).toBe(200);
    const ownerAuth = { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` };
    const net = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "neg-net" }),
    });
    const netId = net.body.network.id;

    // 0.0: Email invite hides invite_url/dev_token when ALLOW_DEV_AUTH !== "true"
    const prodEnv = { ...env, ALLOW_DEV_AUTH: "false" } as typeof env;
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("ok", { status: 200 }));
    const prodInv = await app(
      new Request(`https://wirebeam.io/v1/networks/${netId}/invites`, {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({ email: "victim@wirebeam.io", role: "admin" }),
      }),
      prodEnv,
    );
    expect(prodInv.status).toBe(201);
    const prodInvBody = (await prodInv.json()) as { invite_url?: string; dev_token?: string };
    expect(prodInvBody.invite_url).toBeUndefined();
    expect(prodInvBody.dev_token).toBeUndefined();

    // 0.0: Unauthenticated email invite accept -> 401; wrong-email user -> 403
    const devInv = await apiJson<{ dev_token: string }>(`/v1/networks/${netId}/invites`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ email: "target-emp@wirebeam.io", role: "member" }),
    });
    const unauthAccept = await apiJson("/v1/invites/accept", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.110" },
      body: JSON.stringify({ token: devInv.body.dev_token }),
    });
    expect(unauthAccept.status).toBe(401);
    const wrongAccept = await apiJson("/v1/invites/accept", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "cf-connecting-ip": "198.51.100.111",
        Authorization: `Bearer ${wrongUser.body.token}`,
      },
      body: JSON.stringify({ token: devInv.body.dev_token }),
    });
    expect(wrongAccept.status).toBe(403);

    // 0.0: Username invite targeting an existing username -> 409
    await env.DB.prepare(
      "INSERT INTO users (id, email, username, display_name, created_at, updated_at) VALUES ('u_taken', NULL, 'takenuser', 'Taken', ?, ?)",
    )
      .bind(Date.now(), Date.now())
      .run();
    const dupUsernameInv = await apiJson<{ code: string }>(`/v1/networks/${netId}/invites`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ username: "takenuser", role: "member" }),
    });
    expect(dupUsernameInv.status).toBe(409);
    expect(dupUsernameInv.body.code).toBe("username_unavailable");

    // 0.1: X-Wirebeam-Viewer: 1 header smuggling on /ws does NOT grant viewer socket
    const key = makeValidKey(830);
    const reg = await apiJson<{ node: { id: string }; device_token: string }>(`/v1/networks/${netId}/nodes`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ name: "smuggle-box", wg_public_key: key }),
    });
    const smuggleWsRes = await app(
      new Request(`https://wirebeam.io/v1/networks/${netId}/ws`, {
        headers: {
          Upgrade: "websocket",
          Authorization: `Bearer ${reg.body.device_token}`,
          "X-Wirebeam-Viewer": "1",
        },
      }),
      env,
    );
    expect(smuggleWsRes.status).toBe(101);
    const smuggleWs = smuggleWsRes.webSocket!;
    smuggleWs.accept();
    let sawDashboardNodes = false;
    smuggleWs.addEventListener("message", (evt) => {
      if (String(evt.data).includes("dashboard.nodes")) sawDashboardNodes = true;
    });
    // 5.21: oversized WS frame (>512 KiB) receives error envelope without crashing DO
    const oversizedErr = waitForEnvelope<{ message: string }>(
      smuggleWs,
      (e) => e.type === "error" && e.payload.message.includes("512 KiB"),
      1500,
      "wsSizeErr",
    );
    smuggleWs.send("x".repeat(520 * 1024));
    await oversizedErr;
    expect(sawDashboardNodes).toBe(false);
    smuggleWs.close();

    // 0.2: auth_key cannot re-register or mint a device_token for an existing node
    const ak = await apiJson<{ auth_key: { raw_key: string } }>(`/v1/networks/${netId}/auth-keys`, {
      method: "POST",
      headers: ownerAuth,
      body: JSON.stringify({ label: "imp-key" }),
    });
    const imp = await apiJson<{ device_token?: string }>(`/v1/networks/${netId}/nodes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "imp", wg_public_key: key, auth_key: ak.body.auth_key.raw_key }),
    });
    expect(imp.status).toBe(409);
    expect(imp.body.device_token).toBeUndefined();

    // 0.4: /pro/internal/* returns 404 even when CLOUD_PRO is bound (incl. encoded slash)
    const proBoundEnv = {
      ...env,
      CLOUD_PRO: { fetch: async () => new Response("SHOULD_NOT_BE_REACHED", { status: 200 }) },
    } as unknown as Env;
    for (const p of ["/pro/internal/cleanup-tunnel-dns", "/pro/%69nternal/secret", "/pro//internal/test"]) {
      const r = await app(new Request(`https://wirebeam.io${p}`, { method: "POST" }), proBoundEnv);
      expect(r.status, `expected 404 for ${p}`).toBe(404);
    }

    // 5.21: 64 KiB JSON body cap on /v1/* control-plane API routes
    const bigJson = await app(
      new Request("https://wirebeam.io/v1/networks", {
        method: "POST",
        headers: ownerAuth,
        body: JSON.stringify({ name: "a".repeat(70 * 1024) }),
      }),
      env,
    );
    expect(bigJson.status).toBe(413);

    // /ready returns 200 with db: ok
    const ready = await apiJson<{ ok: boolean; db: string }>("/ready");
    expect(ready.status).toBe(200);
    expect(ready.body.ok).toBe(true);
    expect(ready.body.db).toBe("ok");

    // 5.10: multi-field PATCH /nodes/:nodeId updates atomically and writes batched audit logs
    const multiPatch = await apiJson<{
      node: { name: string; approved: boolean; is_exit_node: boolean; tags: string[]; key_expires_at: number | null };
    }>(`/v1/networks/${netId}/nodes/${reg.body.node.id}`, {
      method: "PATCH",
      headers: ownerAuth,
      body: JSON.stringify({
        name: "combo-box",
        approved: true,
        is_exit_node: true,
        tags: ["prod", "edge"],
        disable_key_expiry: true,
      }),
    });
    expect(multiPatch.status).toBe(200);
    expect(multiPatch.body.node.name).toBe("combo-box");
    expect(multiPatch.body.node.approved).toBe(true);
    expect(multiPatch.body.node.is_exit_node).toBe(true);
    expect(multiPatch.body.node.tags).toEqual(["prod", "edge"]);
    expect(multiPatch.body.node.key_expires_at).toBeNull();
  });

  it("covers Turnstile failure modes, webhook redirect/SSRF/HMAC, seat limits, and TURN refund on malformed JSON (0.6, 0.8, 4.5, 5.13, 6.5)", async () => {
    // 0.6: safeReturnTo rejects backslashes and protocol-relative strings
    expect(safeReturnTo("/\\evil.com")).toBe("/");
    expect(safeReturnTo("//evil.com")).toBe("/");

    // 0.8 / 6.5: Webhook SSRF blocks wirebeam.dev & PUBLIC_BASE_URL & TUNNEL_BASE_DOMAINS
    expect(() => validateAlertWebhookUrl("https://foo.wirebeam.dev/hook", env)).toThrow(/wirebeam/i);
    expect(() =>
      validateAlertWebhookUrl("https://hook.custom-cp.example/x", {
        ...env,
        PUBLIC_BASE_URL: "https://hook.custom-cp.example",
      } as typeof env),
    ).toThrow(/wirebeam/i);

    // 4.5: verifyTurnstileIfConfigured fail-closed modes
    const tsEnv = { ...env, TURNSTILE_SECRET_KEY: "ts-secret" } as typeof env;
    expect(await verifyTurnstileIfConfigured(tsEnv, undefined)).toBe(false);
    expect(await verifyTurnstileIfConfigured(tsEnv, "a".repeat(2049))).toBe(false);
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("err", { status: 500 }));
    expect(await verifyTurnstileIfConfigured(tsEnv, "tok")).toBe(false);
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(Response.json({ success: false }));
    expect(await verifyTurnstileIfConfigured(tsEnv, "tok")).toBe(false);
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new Error("timeout"));
    expect(await verifyTurnstileIfConfigured(tsEnv, "tok")).toBe(false);
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(Response.json({ success: true }));
    expect(await verifyTurnstileIfConfigured(tsEnv, "tok", "203.0.113.1")).toBe(true);

    // 0.8 / 5.20 / 4.5: Webhook redirect rejected + HMAC signature header sent + parallel email/webhook delivery
    let capturedSig = "";
    let capturedRedirect = "";
    vi.spyOn(globalThis, "fetch").mockImplementationOnce(async (_url, init) => {
      capturedRedirect = String(init?.redirect ?? "");
      capturedSig = new Headers(init?.headers).get("x-wirebeam-signature") ?? "";
      return new Response(null, { status: 302, headers: { Location: "https://127.0.0.1/secret" } });
    });
    const alertEnv = { ...env, ALERT_WEBHOOK_SECRET: "wh-sig-secret-123456" } as typeof env;
    const redirRes = await deliverNetworkAlert(
      alertEnv,
      { id: "net_1", name: "Acme" },
      {
        enabled: true,
        email_enabled: true,
        email_recipients: ["a@example.com", "b@example.com"],
        webhook_enabled: true,
        webhook_url: "https://hooks.example.com/alert",
        webhook_format: "generic",
        events: ["device.pending"],
        updated_at: Date.now(),
      },
      { type: "device.pending", title: "Hi", summary: "Summary", ts: Date.now() },
    );
    expect(capturedRedirect).toBe("manual");
    expect(capturedSig).toMatch(/^t=\d+,v1=[0-9a-f]{64}$/);
    expect(redirRes.webhook.attempted).toBe(true);
    expect(redirRes.webhook.ok).toBe(false);
    expect(redirRes.webhook.status).toBe(302);
    expect(redirRes.email.attempted).toBe(2);
    expect(redirRes.email.sent).toBe(2);

    // dispatchNetworkAlert safely handles missing executionCtx without throwing
    dispatchNetworkAlert(env, undefined, { id: "net_missing", name: "Missing", do_id: "do_missing" }, {
      type: "device.pending",
      title: "t",
      summary: "s",
    });

    // 4.5: createNetworkInvite seat limit enforcement
    const owner = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.112" },
      body: JSON.stringify({ email: "seat-owner@wirebeam.io" }),
    });
    expect(owner.status).toBe(200);
    const net = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${owner.body.token}` },
      body: JSON.stringify({ name: "seat-net" }),
    });
    await env.DB.prepare("UPDATE subscriptions SET user_limit = 1 WHERE user_id = ?")
      .bind(owner.body.user.id)
      .run();
    const limitRes = await createNetworkInvite(env, {
      network_id: net.body.network.id,
      network_name: "seat-net",
      owner_user_id: owner.body.user.id,
      invited_by: owner.body.user.id,
      email: "over-limit@wirebeam.io",
      role: "member",
      base_url: "https://wirebeam.io",
      enforce_user_limit: true,
    });
    expect(limitRes.ok).toBe(false);
    if (!limitRes.ok) {
      expect(limitRes.code).toBe("user_limit_exceeded");
    }

    // 4.5 & 5.13: TURN turn_not_configured, account_suspended, malformed JSON refund, incomplete iceServers refund
    const unconf = await mintTurnCredentials(
      { ...env, TURN_KEY_ID: "", TURN_API_TOKEN: "" } as typeof env,
      { owner_user_id: owner.body.user.id, network_id: net.body.network.id, node_id: "n1" },
    );
    expect(unconf.ok).toBe(false);
    if (!unconf.ok) expect(unconf.code).toBe("turn_not_configured");

    const turnEnv = { ...env, TURN_KEY_ID: "tk", TURN_API_TOKEN: "tt" } as typeof env;
    const month = new Date().toISOString().slice(0, 7);
    const beforeGlobal =
      (
        await env.DB.prepare("SELECT estimated_bytes FROM turn_usage WHERE user_id = '__global__' AND month_key = ?")
          .bind(month)
          .first<{ estimated_bytes: number }>()
      )?.estimated_bytes ?? 0;

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("{truncated-json", { status: 200, headers: { "Content-Type": "application/json" } }),
    );
    const badJsonTurn = await mintTurnCredentials(turnEnv, {
      owner_user_id: owner.body.user.id,
      network_id: net.body.network.id,
      node_id: "n1",
    });
    expect(badJsonTurn.ok).toBe(false);
    if (!badJsonTurn.ok) expect(badJsonTurn.code).toBe("turn_upstream_error");

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      Response.json({ iceServers: { urls: [] } }),
    );
    const incompleteTurn = await mintTurnCredentials(turnEnv, {
      owner_user_id: owner.body.user.id,
      network_id: net.body.network.id,
      node_id: "n1",
    });
    expect(incompleteTurn.ok).toBe(false);
    if (!incompleteTurn.ok) expect(incompleteTurn.code).toBe("turn_upstream_error");

    const userAfterRefunds = await env.DB.prepare(
      "SELECT credentials_issued, estimated_bytes FROM turn_usage WHERE user_id = ? AND month_key = ?",
    )
      .bind(owner.body.user.id, month)
      .first<{ credentials_issued: number; estimated_bytes: number }>();
    const afterGlobal =
      (
        await env.DB.prepare("SELECT estimated_bytes FROM turn_usage WHERE user_id = '__global__' AND month_key = ?")
          .bind(month)
          .first<{ estimated_bytes: number }>()
      )?.estimated_bytes ?? 0;
    expect(userAfterRefunds?.credentials_issued ?? 0).toBe(0);
    expect(userAfterRefunds?.estimated_bytes ?? 0).toBe(0);
    expect(afterGlobal).toBe(beforeGlobal);

    await env.DB.prepare("UPDATE subscriptions SET status = 'suspended' WHERE user_id = ?")
      .bind(owner.body.user.id)
      .run();
    const suspendedTurn = await mintTurnCredentials(turnEnv, {
      owner_user_id: owner.body.user.id,
      network_id: net.body.network.id,
      node_id: "n1",
    });
    expect(suspendedTurn.ok).toBe(false);
    if (!suspendedTurn.ok) expect(suspendedTurn.code).toBe("account_suspended");
  });
});
