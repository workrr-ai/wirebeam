import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { handleRequest as app } from "../src/index";
import type { EgressRouteRecord, NodeRecord, PeerMapPayload, WsEnvelope } from "../src/types";

function makeKey(seed: number): string {
  return btoa(`wirebeam-egress-key--${seed.toString().padStart(11, "0")}`);
}

async function apiJson<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T }> {
  const res = await app(new Request(`http://localhost:8787${path}`, init), env);
  return { status: res.status, body: (await res.json()) as T };
}

function waitForEnvelope<T>(
  ws: WebSocket,
  predicate: (env: WsEnvelope<T>) => boolean,
  timeoutMs = 2000,
): Promise<WsEnvelope<T>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.removeEventListener("message", onMessage);
      reject(new Error(`Timed out waiting for WebSocket message after ${timeoutMs}ms`));
    }, timeoutMs);

    function onMessage(event: MessageEvent) {
      try {
        const parsed = JSON.parse(String(event.data)) as WsEnvelope<T>;
        if (predicate(parsed)) {
          clearTimeout(timer);
          ws.removeEventListener("message", onMessage);
          resolve(parsed);
        }
      } catch {
        // Ignore non-JSON frames.
      }
    }

    ws.addEventListener("message", onMessage);
  });
}

async function openDeviceSocket(networkId: string, deviceToken: string, ip?: string): Promise<WebSocket> {
  const headers: Record<string, string> = {
    Upgrade: "websocket",
    Authorization: `Bearer ${deviceToken}`,
  };
  if (ip) headers["cf-connecting-ip"] = ip;
  const res = await app(
    new Request(`http://localhost:8787/v1/networks/${networkId}/ws`, { headers }),
    env,
  );
  expect(res.status).toBe(101);
  const ws = res.webSocket!;
  ws.accept();
  return ws;
}

describe("BYO-Cloud static egress & scoped CIDR routes", () => {
  it("mints exit-node auth key, captures egress_ip, validates CIDRs, and filters peer_map by src_tag", async () => {
    const login = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "egress-owner@example.com" }),
    });
    expect(login.status).toBe(200);
    const authHeader = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${login.body.token}`,
    };

    const netRes = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ name: "egress-lab" }),
    });
    expect(netRes.status).toBe(201);
    const networkId = netRes.body.network.id;

    // /v1/my-ip echoes CF-Connecting-IP
    const myIp = await apiJson<{ ip: string | null }>("/v1/my-ip", {
      headers: { "cf-connecting-ip": "198.51.100.42" },
    });
    expect(myIp.status).toBe(200);
    expect(myIp.body.ip).toBe("198.51.100.42");

    // Create single-use pre-approved exit-node auth key
    const keyRes = await apiJson<{
      auth_key: { raw_key: string; is_exit_node: boolean };
      exit_install_command?: string;
    }>(`/v1/networks/${networkId}/auth-keys`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({
        label: "us-east-egress",
        pre_approved: true,
        is_exit_node: true,
        max_uses: 1,
        tags: ["egress"],
      }),
    });
    expect(keyRes.status).toBe(201);
    expect(keyRes.body.auth_key.is_exit_node).toBe(true);
    expect(keyRes.body.exit_install_command).toContain("/exit.sh");

    // Enroll exit node using that auth key
    const exitEnroll = await apiJson<{ node: NodeRecord; device_token: string }>(
      `/v1/networks/${networkId}/nodes`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "cf-connecting-ip": "203.0.113.10",
        },
        body: JSON.stringify({
          name: "us-east-egress",
          wg_public_key: makeKey(1),
          auth_key: keyRes.body.auth_key.raw_key,
          os: "linux",
        }),
      },
    );
    expect(exitEnroll.status).toBe(201);
    expect(exitEnroll.body.node.is_exit_node).toBe(true);
    expect(exitEnroll.body.node.approved).toBe(true);
    expect(exitEnroll.body.node.egress_ip).toBe("203.0.113.10");

    // Enroll tagged client node (app) and untagged client node (laptop)
    const appNode = await apiJson<{ node: NodeRecord; device_token: string }>(
      `/v1/networks/${networkId}/nodes`,
      {
        method: "POST",
        headers: authHeader,
        body: JSON.stringify({
          name: "app-srv",
          wg_public_key: makeKey(2),
          tags: ["app"],
        }),
      },
    );
    expect(appNode.status).toBe(201);
    await apiJson(`/v1/networks/${networkId}/nodes/${appNode.body.node.id}`, {
      method: "PATCH",
      headers: authHeader,
      body: JSON.stringify({ approved: true }),
    });

    const laptopNode = await apiJson<{ node: NodeRecord; device_token: string }>(
      `/v1/networks/${networkId}/nodes`,
      {
        method: "POST",
        headers: authHeader,
        body: JSON.stringify({
          name: "laptop",
          wg_public_key: makeKey(3),
          tags: ["dev"],
        }),
      },
    );
    expect(laptopNode.status).toBe(201);
    await apiJson(`/v1/networks/${networkId}/nodes/${laptopNode.body.node.id}`, {
      method: "PATCH",
      headers: authHeader,
      body: JSON.stringify({ approved: true }),
    });

    // Reject invalid / dangerous CIDRs and non-exit-node targets
    const badZero = await apiJson(`/v1/networks/${networkId}/egress-routes`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ cidr: "0.0.0.0/0", exit_node_id: exitEnroll.body.node.id }),
    });
    expect(badZero.status).toBe(400);

    const badMesh = await apiJson(`/v1/networks/${networkId}/egress-routes`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ cidr: "10.13.0.128/25", exit_node_id: exitEnroll.body.node.id }),
    });
    expect(badMesh.status).toBe(400);

    const badTarget = await apiJson(`/v1/networks/${networkId}/egress-routes`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ cidr: "54.12.0.0/16", exit_node_id: appNode.body.node.id }),
    });
    expect(badTarget.status).toBe(400);

    // Valid scoped route restricted to src_tag = "app"
    const routeRes = await apiJson<{ egress_route: EgressRouteRecord }>(
      `/v1/networks/${networkId}/egress-routes`,
      {
        method: "POST",
        headers: authHeader,
        body: JSON.stringify({
          cidr: "54.12.0.99/16",
          exit_node_id: exitEnroll.body.node.id,
          label: "prod-rds",
          src_tag: "app",
        }),
      },
    );
    expect(routeRes.status).toBe(201);
    expect(routeRes.body.egress_route.cidr).toBe("54.12.0.0/16");

    // Verify peer_map pushes route only to "app" node, not "dev" node
    const appWs = await openDeviceSocket(networkId, appNode.body.device_token);
    const appPmPromise = waitForEnvelope<PeerMapPayload>(appWs, (e) => e.type === "mesh.peer_map");
    appWs.send(
      JSON.stringify({
        v: 1,
        type: "node.register",
        id: "r1",
        ts: Date.now(),
        payload: { name: "app-srv", wg_public_key: makeKey(2) },
      }),
    );
    const appPm = await appPmPromise;
    expect(appPm.payload.egress_routes?.length).toBe(1);
    expect(appPm.payload.egress_routes?.[0]?.cidr).toBe("54.12.0.0/16");
    expect(appPm.payload.peers.find((p) => p.id === exitEnroll.body.node.id)?.egress_ip).toBe("203.0.113.10");

    const laptopWs = await openDeviceSocket(networkId, laptopNode.body.device_token);
    const laptopPmPromise = waitForEnvelope<PeerMapPayload>(laptopWs, (e) => e.type === "mesh.peer_map");
    laptopWs.send(
      JSON.stringify({
        v: 1,
        type: "node.register",
        id: "r2",
        ts: Date.now(),
        payload: { name: "laptop", wg_public_key: makeKey(3) },
      }),
    );
    const laptopPm = await laptopPmPromise;
    expect(laptopPm.payload.egress_routes ?? []).toHaveLength(0);

    // Exit node connecting from a new IP sets egress_ip_changed = true
    const exitWs = await openDeviceSocket(networkId, exitEnroll.body.device_token, "203.0.113.99");
    const listAfter = await apiJson<{ nodes: NodeRecord[] }>(`/v1/networks/${networkId}/nodes`, {
      headers: authHeader,
    });
    const updatedExit = listAfter.body.nodes.find((n) => n.id === exitEnroll.body.node.id)!;
    expect(updatedExit.egress_ip).toBe("203.0.113.99");
    expect(updatedExit.egress_ip_changed).toBe(true);

    // Delete route
    const delRes = await apiJson<{ deleted: boolean }>(
      `/v1/networks/${networkId}/egress-routes/${routeRes.body.egress_route.id}`,
      { method: "DELETE", headers: authHeader },
    );
    expect(delRes.status).toBe(200);
    expect(delRes.body.deleted).toBe(true);

    appWs.close();
    laptopWs.close();
    exitWs.close();
  });
});
