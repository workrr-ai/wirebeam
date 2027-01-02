import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { handleRequest as workerFetch } from "../src/index";
import { currentMonthKey, getMonthlyTurnUsage } from "../src/turn";
import type { TunnelRecord, WsEnvelope } from "../src/types";

const mockCtx = {
  waitUntil: () => {},
  passThroughOnException: () => {},
} as unknown as ExecutionContext;

function makeKey(seed: number): string {
  return btoa(`wirebeam-tunnel-test-key-${seed.toString().padStart(7, "0")}`);
}

async function fetchWorker(url: string, init: RequestInit = {}): Promise<Response> {
  return workerFetch(new Request(url, init), env, mockCtx);
}

async function apiJson<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T }> {
  const res = await fetchWorker(`https://app.wirebeam.io${path}`, init);
  return { status: res.status, body: (await res.json()) as T };
}

async function loginUser(email: string): Promise<{ token: string; user_id: string }> {
  const res = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  expect(res.status).toBe(200);
  return { token: res.body.token, user_id: res.body.user.id };
}

async function createNetwork(ownerToken: string, name = "Tunnel Test Net"): Promise<{ id: string; dns_suffix: string; netSuffix: string }> {
  const res = await apiJson<{ network: { id: string; dns_suffix: string } }>("/v1/networks", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${ownerToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ name }),
  });
  expect(res.status).toBe(201);
  return {
    id: res.body.network.id,
    dns_suffix: res.body.network.dns_suffix,
    netSuffix: res.body.network.dns_suffix.split(".")[0]!,
  };
}

async function registerNode(
  networkId: string,
  ownerToken: string,
  name: string,
  seed: number,
  approve = true,
): Promise<{ node_id: string; device_token: string }> {
  const res = await apiJson<{ node: { id: string }; device_token: string }>(
    `/v1/networks/${networkId}/nodes`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ownerToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ name, wg_public_key: makeKey(seed), os: "linux" }),
    },
  );
  expect(res.status).toBe(201);
  if (approve) {
    const appRes = await apiJson(`/v1/networks/${networkId}/nodes/${res.body.node.id}`, {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${ownerToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ approved: true }),
    });
    expect(appRes.status).toBe(200);
  }
  return { node_id: res.body.node.id, device_token: res.body.device_token };
}

async function openDeviceSocket(networkId: string, deviceToken: string): Promise<WebSocket> {
  const res = await fetchWorker(`https://app.wirebeam.io/v1/networks/${networkId}/ws`, {
    headers: {
      Upgrade: "websocket",
      Authorization: `Bearer ${deviceToken}`,
    },
  });
  expect(res.status).toBe(101);
  const ws = res.webSocket!;
  ws.accept();
  return ws;
}

function attachMockHttpResponder(
  ws: WebSocket,
  handler: (req: {
    req_id: string;
    method: string;
    path: string;
    headers: Array<[string, string]>;
    body_b64: string;
  }) => {
    status: number;
    headers: Array<[string, string]>;
    chunks: string[];
  },
): void {
  ws.addEventListener("message", (event) => {
    const envMsg = JSON.parse(String(event.data)) as WsEnvelope<Record<string, unknown>>;
    if (envMsg.type !== "tunnel.http_request") return;
    const p = envMsg.payload;
    const out = handler({
      req_id: String(p.req_id),
      method: String(p.method),
      path: String(p.path),
      headers: (p.headers as Array<[string, string]>) ?? [],
      body_b64: String(p.body_b64 ?? ""),
    });
    ws.send(
      JSON.stringify({
        v: 1,
        type: "tunnel.http_response_start",
        id: String(p.req_id),
        ts: Date.now(),
        payload: {
          req_id: p.req_id,
          status: out.status,
          headers: out.headers,
        },
      }),
    );
    out.chunks.forEach((chunkB64, idx) => {
      ws.send(
        JSON.stringify({
          v: 1,
          type: "tunnel.http_response_chunk",
          id: String(p.req_id),
          ts: Date.now(),
          payload: {
            req_id: p.req_id,
            seq: idx,
            data_b64: chunkB64,
            done: idx === out.chunks.length - 1,
          },
        }),
      );
    });
  });
}

describe("Wirebeam HTTPS Tunnels", () => {
  it("enforces CRUD, RBAC, multi-domain slugs, duplicate (slug,domain), and SSRF target checks", async () => {
    const owner = await loginUser("tun-owner@example.com");
    const outsider = await loginUser("tun-outsider@example.com");
    const { id: netId, netSuffix } = await createNetwork(owner.token, "CRUD Net");
    const nodeA = await registerNode(netId, owner.token, "nas-a", 101);
    const nodeB = await registerNode(netId, owner.token, "nas-b", 102);

    // List returns both configured tunnel domains and network suffix
    const initialList = await apiJson<{ tunnels: TunnelRecord[]; tunnel_base_domains: string[]; tunnel_network_suffix: string }>(
      `/v1/networks/${netId}/tunnels`,
      { headers: { Authorization: `Bearer ${owner.token}` } },
    );
    expect(initialList.status).toBe(200);
    expect(initialList.body.tunnel_base_domains).toEqual(["wirebeam.app", "wirebeam.dev"]);
    expect(initialList.body.tunnel_network_suffix).toBe(netSuffix);

    // Reject unconfigured domain
    const badDomain = await apiJson(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ node_id: nodeA.node_id, target_port: 3000, domain: "evil.com" }),
    });
    expect(badDomain.status).toBe(400);

    // Reject invalid slug characters / leading hyphen
    const badSlug = await apiJson(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ node_id: nodeA.node_id, target_port: 3000, slug: "bad_slug!" }),
    });
    expect(badSlug.status).toBe(400);
    const leadingDash = await apiJson(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ node_id: nodeA.node_id, target_port: 3000, slug: "-leading" }),
    });
    expect(leadingDash.status).toBe(400);

    // Common names like "app" and "admin" succeed when scoped to the network
    const appSlug = await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ node_id: nodeA.node_id, target_port: 3000, slug: "app" }),
    });
    expect(appSlug.status).toBe(201);
    expect(appSlug.body.tunnel.slug).toBe(`app-${netSuffix}`);
    expect(appSlug.body.tunnel.url).toBe(`https://app-${netSuffix}.wirebeam.app`);

    const adminSlug = await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ node_id: nodeA.node_id, target_port: 3001, slug: "admin" }),
    });
    expect(adminSlug.status).toBe(201);
    expect(adminSlug.body.tunnel.slug).toBe(`admin-${netSuffix}`);

    // Reject SSRF metadata host
    const meta = await apiJson(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: nodeA.node_id,
        target_port: 80,
        target_host: "169.254.169.254",
      }),
    });
    expect(meta.status).toBe(400);

    // Reject public IP target host
    const pub = await apiJson(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ node_id: nodeA.node_id, target_port: 80, target_host: "8.8.8.8" }),
    });
    expect(pub.status).toBe(400);

    // Owner creates tunnel (defaults to private + wirebeam.app)
    const created = await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: nodeA.node_id,
        target_port: 8123,
        slug: "home-lab-1",
        label: "Home Assistant",
      }),
    });
    expect(created.status).toBe(201);
    expect(created.body.tunnel.access_mode).toBe("private");
    expect(created.body.tunnel.domain).toBe("wirebeam.app");
    expect(created.body.tunnel.slug).toBe(`home-lab-1-${netSuffix}`);
    expect(created.body.tunnel.url).toBe(`https://home-lab-1-${netSuffix}.wirebeam.app`);

    // Same slug on wirebeam.dev is allowed!
    const createdDev = await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: nodeB.node_id,
        target_port: 8080,
        slug: "home-lab-1",
        domain: "wirebeam.dev",
        access_mode: "public",
      }),
    });
    expect(createdDev.status).toBe(201);
    expect(createdDev.body.tunnel.domain).toBe("wirebeam.dev");
    expect(createdDev.body.tunnel.url).toBe(`https://home-lab-1-${netSuffix}.wirebeam.dev`);

    // Duplicate (slug, domain) within same network -> 409
    const dup = await apiJson(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: nodeB.node_id,
        target_port: 3000,
        slug: "home-lab-1",
        domain: "wirebeam.app",
      }),
    });
    expect(dup.status).toBe(409);

    // Independent second network can claim the SAME short slug "demo" (or "app") without collision
    const otherNet = await createNetwork(outsider.token, "Other Net");
    const otherNode = await registerNode(otherNet.id, outsider.token, "other-box", 109);
    const otherApp = await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${otherNet.id}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${outsider.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: otherNode.node_id,
        target_port: 3000,
        slug: "app",
      }),
    });
    expect(otherApp.status).toBe(201);
    expect(otherApp.body.tunnel.slug).toBe(`app-${otherNet.netSuffix}`);
    expect(otherApp.body.tunnel.slug).not.toBe(appSlug.body.tunnel.slug);

    // Independent routing: wirebeam.dev tunnel serves node B even when node A is offline
    const wsB = await openDeviceSocket(netId, nodeB.device_token);
    attachMockHttpResponder(wsB, () => ({
      status: 200,
      headers: [["content-type", "text/plain"]],
      chunks: [btoa("from-dev-domain")],
    }));
    const devRes = await fetchWorker(`https://home-lab-1-${netSuffix}.wirebeam.dev/ping`);
    expect(devRes.status).toBe(200);
    expect(await devRes.text()).toBe("from-dev-domain");
    // Meanwhile wirebeam.app is private -> 401
    const appRes = await fetchWorker(`https://home-lab-1-${netSuffix}.wirebeam.app/ping`, {
      headers: { Accept: "application/json" },
    });
    expect(appRes.status).toBe(401);
    wsB.close(1000, "done");

    // Device A cannot create a tunnel targeting Device B
    const crossNode = await apiJson(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${nodeA.device_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ node_id: nodeB.node_id, target_port: 3000 }),
    });
    expect(crossNode.status).toBe(403);

    // Device B can create a tunnel for itself
    const selfCreate = await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${nodeB.device_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ target_port: 4000, slug: "node-b-dev" }),
    });
    expect(selfCreate.status).toBe(201);
    expect(selfCreate.body.tunnel.node_id).toBe(nodeB.node_id);

    // Outsider cannot list tunnels
    const outList = await apiJson(`/v1/networks/${netId}/tunnels`, {
      headers: { Authorization: `Bearer ${outsider.token}` },
    });
    expect(outList.status).toBe(404);

    // Device A cannot delete Device B's tunnel
    const crossDel = await apiJson(`/v1/networks/${netId}/tunnels/${selfCreate.body.tunnel.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${nodeA.device_token}` },
    });
    expect(crossDel.status).toBe(403);

    // Owner updates access_mode to public and deletes
    const patched = await apiJson<{ tunnel: TunnelRecord }>(
      `/v1/networks/${netId}/tunnels/${created.body.tunnel.id}`,
      {
        method: "PATCH",
        headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ access_mode: "public" }),
      },
    );
    expect(patched.status).toBe(200);
    expect(patched.body.tunnel.access_mode).toBe("public");

    const del = await apiJson(`/v1/networks/${netId}/tunnels/${created.body.tunnel.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${owner.token}` },
    });
    expect(del.status).toBe(200);
  });

  it("handles private auth handoff, strips tunnel cookie, proxies multi-chunk responses, and meters usage", async () => {
    const owner = await loginUser("tun-proxy-owner@example.com");
    const outsider = await loginUser("tun-proxy-outsider@example.com");
    const { id: netId, netSuffix } = await createNetwork(owner.token, "Proxy Net");
    const node = await registerNode(netId, owner.token, "web-box", 201);

    const created = await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: node.node_id,
        target_port: 3000,
        slug: "private-app-1",
      }),
    });
    expect(created.status).toBe(201);
    const tunnelId = created.body.tunnel.id;
    const tunnelHost = `private-app-1-${netSuffix}.wirebeam.app`;

    // 1. Unauthenticated API request -> 401
    const unauthApi = await fetchWorker(`https://${tunnelHost}/api/ping`, {
      headers: { Accept: "application/json" },
    });
    expect(unauthApi.status).toBe(401);

    // 2. Unauthenticated browser request -> 302 to /v1/tunnels/auth
    const unauthBrowser = await fetchWorker(`https://${tunnelHost}/dashboard?tab=1`, {
      headers: { Accept: "text/html" },
      redirect: "manual",
    });
    expect(unauthBrowser.status).toBe(302);
    const authRedirect = unauthBrowser.headers.get("location")!;
    expect(authRedirect).toContain("/v1/tunnels/auth");
    expect(authRedirect).toContain(`tunnel_id=${tunnelId}`);

    // 3. Outsider calling /v1/tunnels/auth -> 403
    const outsiderHandoff = await fetchWorker(authRedirect, {
      headers: { Authorization: `Bearer ${outsider.token}` },
      redirect: "manual",
    });
    expect(outsiderHandoff.status).toBe(403);

    // 4. Owner calling /v1/tunnels/auth -> 302 to /__wirebeam_auth/callback
    const ownerHandoff = await fetchWorker(authRedirect, {
      headers: { Authorization: `Bearer ${owner.token}` },
      redirect: "manual",
    });
    expect(ownerHandoff.status).toBe(302);
    const callbackUrl = ownerHandoff.headers.get("location")!;
    expect(callbackUrl).toContain(`https://${tunnelHost}/__wirebeam_auth/callback`);

    // 5. Callback sets __Host-wb_tunnel cookie and redirects back to /dashboard?tab=1
    const cbRes = await fetchWorker(callbackUrl, { redirect: "manual" });
    expect(cbRes.status).toBe(302);
    expect(cbRes.headers.get("location")).toBe("/dashboard?tab=1");
    const setCookie = cbRes.headers.get("set-cookie") ?? "";
    expect(setCookie).toContain("__Host-wb_tunnel=");
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("Secure");
    const tunnelCookiePair = setCookie.split(";")[0]!;

    // 6. Offline device returns 502
    const offlineRes = await fetchWorker(`https://${tunnelHost}/hello`, {
      headers: { Cookie: tunnelCookiePair },
    });
    expect(offlineRes.status).toBe(502);

    // 7. Connect device WebSocket and proxy a multi-chunk response
    const ws = await openDeviceSocket(netId, node.device_token);
    let capturedHeaders: Array<[string, string]> = [];
    attachMockHttpResponder(ws, (req) => {
      capturedHeaders = req.headers;
      return {
        status: 200,
        headers: [
          ["content-type", "text/plain"],
          ["connection", "keep-alive"],
          ["x-custom", "ok"],
        ],
        chunks: [btoa("hello "), btoa("chunked world")],
      };
    });

    const okRes = await fetchWorker(`https://${tunnelHost}/hello?x=1`, {
      headers: { Cookie: `${tunnelCookiePair}; app_pref=dark` },
    });
    const okText = await okRes.text();
    expect(okRes.status, `unexpected response body: ${okText}`).toBe(200);
    expect(okText).toBe("hello chunked world");
    expect(okRes.headers.get("x-custom")).toBe("ok");
    expect(okRes.headers.get("connection")).toBeNull();

    // Ensure __Host-wb_tunnel cookie was stripped while app_pref stayed intact
    const fwdCookie = capturedHeaders.find(([k]) => k.toLowerCase() === "cookie")?.[1] ?? "";
    expect(fwdCookie).not.toContain("__Host-wb_tunnel");
    expect(fwdCookie).toContain("app_pref=dark");
    expect(capturedHeaders.some(([k, v]) => k.toLowerCase() === "x-wirebeam-user" && v === owner.user_id)).toBe(true);

    // Ensure hosted HTTPS tunnels are unmetered and do not decrement turn_usage.estimated_bytes
    const usage = await getMonthlyTurnUsage(env.DB, owner.user_id, currentMonthKey());
    expect(usage.estimated_bytes).toBe(0);

    // 8. Public mode allows unauthenticated requests
    await apiJson(`/v1/networks/${netId}/tunnels/${tunnelId}`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ access_mode: "public" }),
    });
    const publicRes = await fetchWorker(`https://${tunnelHost}/public-check`);
    expect(publicRes.status).toBe(200);
    expect(await publicRes.text()).toBe("hello chunked world");

    // 9. Exhaust monthly TURN relay allowance -> HTTPS tunnels keep working
    const monthKey = currentMonthKey();
    await env.DB.prepare(
      "INSERT OR REPLACE INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at) VALUES (?, ?, 1, 999999999999, ?)",
    )
      .bind(owner.user_id, monthKey, Date.now())
      .run();
    const stillOkRes = await fetchWorker(`https://${tunnelHost}/over-quota`);
    expect(stillOkRes.status).toBe(200);
    expect(await stillOkRes.text()).toBe("hello chunked world");

    ws.close(1000, "done");
  });

  it("fails in-flight tunnel requests with 502 when the device disconnects", async () => {
    const owner = await loginUser("tun-disc-owner@example.com");
    const { id: netId, netSuffix } = await createNetwork(owner.token, "Disconnect Net");
    const node = await registerNode(netId, owner.token, "flaky-box", 301);

    await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: node.node_id,
        target_port: 3000,
        slug: "flaky-pub-1",
        access_mode: "public",
      }),
    });

    const ws = await openDeviceSocket(netId, node.device_token);
    ws.addEventListener("message", (event) => {
      const envMsg = JSON.parse(String(event.data)) as WsEnvelope<Record<string, unknown>>;
      if (envMsg.type === "tunnel.http_request") {
        ws.close(1011, "simulated drop");
      }
    });

    const res = await fetchWorker(`https://flaky-pub-1-${netSuffix}.wirebeam.app/slow`);
    expect(res.status).toBe(502);
  });

  it("enforces safeReturnTo, 413 request limit, invalid handoff rejection, custom-domain ingress, and device approval checks", async () => {
    const { safeReturnTo, handleCustomDomainTunnelIngress } = await import("../src/tunnels");
    const { signJwt } = await import("../src/crypto");

    // 0.6 / 4.5: safeReturnTo rejects protocol-relative, backslash, CRLF, and control chars
    expect(safeReturnTo("/dashboard?tab=1#top")).toBe("/dashboard?tab=1#top");
    expect(safeReturnTo("//evil.com/path")).toBe("/");
    expect(safeReturnTo("/\\evil.com")).toBe("/");
    expect(safeReturnTo("/foo\\bar")).toBe("/");
    expect(safeReturnTo("/ok\r\nSet-Cookie: bad=1")).toBe("/");
    expect(safeReturnTo("https://evil.com")).toBe("/");
    expect(safeReturnTo(null)).toBe("/");

    const owner = await loginUser("tun-extra-owner@example.com");
    const { id: netId, netSuffix } = await createNetwork(owner.token, "Extra Tun Net");
    const pendingNode = await registerNode(netId, owner.token, "pending-tun", 401, false);
    const approvedNode = await registerNode(netId, owner.token, "approved-tun", 402, true);

    // 0.3: Unapproved device cannot list/create tunnels
    const unapprovedList = await apiJson(`/v1/networks/${netId}/tunnels`, {
      headers: { Authorization: `Bearer ${pendingNode.device_token}` },
    });
    expect(unapprovedList.status).toBe(403);
    const unapprovedCreate = await apiJson(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${pendingNode.device_token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ target_port: 3000 }),
    });
    expect(unapprovedCreate.status).toBe(403);

    // Create private tunnel + set custom_hostname directly in D1 to test handleCustomDomainTunnelIngress
    const created = await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: approvedNode.node_id,
        target_port: 3000,
        slug: "custom-dom-1",
        access_mode: "public",
      }),
    });
    expect(created.status).toBe(201);
    const tunnelId = created.body.tunnel.id;
    const tunnelHost = `custom-dom-1-${netSuffix}.wirebeam.app`;

    // Invalid/expired handoff JWT is rejected with 403
    const expiredHandoff = await signJwt(
      {
        sub: owner.user_id,
        scope: "tunnel_handoff",
        tunnel_id: tunnelId,
        network_id: netId,
        tv: 1,
      },
      env.JWT_SECRET,
      -10,
    );
    const badCb = await fetchWorker(
      `https://${tunnelHost}/__wirebeam_auth/callback?token=${encodeURIComponent(expiredHandoff)}&return_to=/`,
    );
    expect(badCb.status).toBe(403);

    // 413 payload too large (>10 MiB streaming request body without Content-Length header)
    const bigStream = new ReadableStream<Uint8Array>({
      start(controller) {
        const chunk = new Uint8Array(1024 * 1024); // 1 MiB
        for (let i = 0; i < 11; i++) controller.enqueue(chunk);
        controller.close();
      },
    });
    const tooLarge = await fetchWorker(`https://${tunnelHost}/upload`, {
      method: "POST",
      body: bigStream,
      duplex: "half",
    } as RequestInit);
    expect(tooLarge.status).toBe(413);

    // Custom domain ingress returns null for control-plane hosts and proxies registered custom hostnames
    expect(
      await handleCustomDomainTunnelIngress(new Request("https://app.wirebeam.io/health"), env),
    ).toBeNull();
    await env.DB.prepare("UPDATE tunnels SET custom_hostname = 'portal.customer.example' WHERE id = ?")
      .bind(tunnelId)
      .run();
    const ws = await openDeviceSocket(netId, approvedNode.device_token);
    attachMockHttpResponder(ws, () => ({
      status: 200,
      headers: [["content-type", "text/plain"]],
      chunks: [btoa("custom-ok")],
    }));
    const customRes = await handleCustomDomainTunnelIngress(
      new Request("https://portal.customer.example/hello"),
      env,
    );
    expect(customRes).not.toBeNull();
    expect(customRes!.status).toBe(200);
    expect(await customRes!.text()).toBe("custom-ok");
    ws.close(1000, "done");
  });

  it("injects Wirebeam badge on free public HTML tunnels only and adds footer attribution on error pages", async () => {
    const owner = await loginUser("tun-badge-owner@example.com");
    const { id: netId, netSuffix } = await createNetwork(owner.token, "Badge Net");
    const node = await registerNode(netId, owner.token, "badge-node", 410, true);
    const created = await apiJson<{ tunnel: TunnelRecord }>(`/v1/networks/${netId}/tunnels`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        node_id: node.node_id,
        target_port: 3000,
        slug: "badge-demo",
        access_mode: "public",
      }),
    });
    expect(created.status).toBe(201);
    const tunnelId = created.body.tunnel.id;
    const host = `badge-demo-${netSuffix}.wirebeam.app`;

    const ws = await openDeviceSocket(netId, node.device_token);
    attachMockHttpResponder(ws, () => ({
      status: 200,
      headers: [["content-type", "text/html; charset=utf-8"]],
      chunks: [btoa("<html><body><h1>Hello</h1></body></html>")],
    }));

    const pubRes = await fetchWorker(`https://${host}/`);
    expect(pubRes.status).toBe(200);
    expect(pubRes.headers.get("x-powered-by")).toBe("Wirebeam");
    const pubHtml = await pubRes.text();
    expect(pubHtml).toContain("wirebeam.io/?ref=tunnel&amp;utm_source=tunnel_badge");
    expect(pubHtml).toContain("Wirebeam Tunnel");

    // Pro-tier owner (quota > 5 GB) should not receive the floating badge
    await env.DB.prepare(
      "INSERT OR REPLACE INTO subscriptions (user_id, status, turn_quota_bytes, updated_at) VALUES (?, 'active', 107374182400, ?)",
    )
      .bind(owner.user_id, Date.now())
      .run();
    const proRes = await fetchWorker(`https://${host}/`);
    expect(proRes.status).toBe(200);
    expect(await proRes.text()).toBe("<html><body><h1>Hello</h1></body></html>");

    // Custom domain should also stay badge-free
    const { handleCustomDomainTunnelIngress } = await import("../src/tunnels");
    await env.DB.prepare("UPDATE tunnels SET custom_hostname = 'app.badge-custom.example' WHERE id = ?")
      .bind(tunnelId)
      .run();
    const customRes = await handleCustomDomainTunnelIngress(
      new Request("https://app.badge-custom.example/"),
      env,
    );
    expect(customRes).not.toBeNull();
    expect(customRes!.headers.get("x-powered-by")).toBeNull();
    expect(await customRes!.text()).toBe("<html><body><h1>Hello</h1></body></html>");
    ws.close(1000, "done");

    // Error page includes Powered by Wirebeam attribution
    const notFoundRes = await fetchWorker(`https://missing-${netSuffix}.wirebeam.app/`, {
      headers: { Accept: "text/html" },
    });
    expect(notFoundRes.status).toBe(404);
    expect(await notFoundRes.text()).toContain("https://wirebeam.io/?ref=tunnel");
  });
});
