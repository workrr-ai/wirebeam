import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { handleRequest as app } from "../src/index";
import type { PeerMapPayload, RulesSyncPayload, WsEnvelope } from "../src/types";

function makeKey(seed: number): string {
  return btoa(`wirebeam-test-wg-key-${seed.toString().padStart(11, "0")}`);
}

async function apiJson<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T }> {
  const res = await app(
    new Request(`http://localhost:8787${path}`, init),
    env,
  );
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

async function openDeviceSocket(networkId: string, deviceToken: string): Promise<WebSocket> {
  const res = await app(
    new Request(`http://localhost:8787/v1/networks/${networkId}/ws`, {
      headers: {
        Upgrade: "websocket",
        Authorization: `Bearer ${deviceToken}`,
      },
    }),
    env,
  );
  expect(res.status).toBe(101);
  const ws = res.webSocket;
  expect(ws).not.toBeNull();
  ws!.accept();
  return ws!;
}

async function loginAndCreateNetwork(email: string, name: string) {
  const login = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  expect(login.status).toBe(200);

  const created = await apiJson<{ network: { id: string; dns_suffix: string } }>("/v1/networks", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${login.body.token}`,
    },
    body: JSON.stringify({ name }),
  });
  expect(created.status).toBe(201);

  return { token: login.body.token, userId: login.body.user.id, network: created.body.network };
}

describe("Wirebeam control plane", () => {
  it("responds to /health", async () => {
    const res = await apiJson<{ ok: boolean; service: string }>("/health");
    expect(res.status).toBe(200);
    expect(res.body.ok).toBe(true);
    expect(res.body.service).toBe("wirebeam-control-plane");
  });

  it("syncs approved peers over WebSocket, excludes unapproved nodes, and broadcasts rules", async () => {
    const { token, network } = await loginAndCreateNetwork("alice@wirebeam.dev", "home-mesh");

    // Register node 1 and node 2
    const n1 = await apiJson<{ node: { id: string; ipv4_cidr: string }; device_token: string }>(
      `/v1/networks/${network.id}/nodes`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: "laptop", wg_public_key: makeKey(1), tags: ["dev"] }),
      },
    );
    expect(n1.status).toBe(201);
    expect(n1.body.node.ipv4_cidr).toBe("10.13.0.2/32");

    const n2 = await apiJson<{ node: { id: string; ipv4_cidr: string }; device_token: string }>(
      `/v1/networks/${network.id}/nodes`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: "server", wg_public_key: makeKey(2), tags: ["staging"] }),
      },
    );
    expect(n2.status).toBe(201);
    expect(n2.body.node.ipv4_cidr).toBe("10.13.0.3/32");

    // Approve both
    for (const id of [n1.body.node.id, n2.body.node.id]) {
      const approve = await apiJson<{ node: { approved: boolean } }>(
        `/v1/networks/${network.id}/nodes/${id}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
          body: JSON.stringify({ approved: true }),
        },
      );
      expect(approve.status).toBe(200);
      expect(approve.body.node.approved).toBe(true);
    }

    // Connect both WebSockets
    const ws1 = await openDeviceSocket(network.id, n1.body.device_token);
    const ws2 = await openDeviceSocket(network.id, n2.body.device_token);

    const peerMap1Promise = waitForEnvelope<PeerMapPayload>(
      ws1,
      (m) => m.type === "mesh.peer_map" && m.payload.peers.some((p) => p.id === n2.body.node.id),
    );
    const peerMap2Promise = waitForEnvelope<PeerMapPayload>(
      ws2,
      (m) => m.type === "mesh.peer_map" && m.payload.peers.some((p) => p.id === n1.body.node.id),
    );

    ws1.send(
      JSON.stringify({
        v: 1,
        type: "node.register",
        id: "msg_1",
        ts: Date.now(),
        payload: { name: "laptop", wg_public_key: makeKey(1), os: "macos", client_version: "0.1.0" },
      }),
    );
    ws2.send(
      JSON.stringify({
        v: 1,
        type: "node.register",
        id: "msg_2",
        ts: Date.now(),
        payload: { name: "server", wg_public_key: makeKey(2), os: "linux", client_version: "0.1.0" },
      }),
    );

    const [pm1, pm2] = await Promise.all([peerMap1Promise, peerMap2Promise]);
    expect(pm1.payload.self_ipv4).toBe("10.13.0.2/32");
    expect(pm1.payload.peers.map((p) => p.name)).toEqual(["server"]);
    expect(pm2.payload.self_ipv4).toBe("10.13.0.3/32");
    expect(pm2.payload.peers.map((p) => p.name)).toEqual(["laptop"]);

    // Endpoint update propagates to peer
    const epUpdatePromise = waitForEnvelope<PeerMapPayload>(
      ws1,
      (m) =>
        m.type === "mesh.peer_map" &&
        m.payload.peers.some((p) => p.id === n2.body.node.id && p.endpoints.includes("203.0.113.10:41820")),
    );
    ws2.send(
      JSON.stringify({
        v: 1,
        type: "node.endpoint_update",
        id: "msg_3",
        ts: Date.now(),
        payload: { endpoints: ["203.0.113.10:41820"], nat_type: "cone" },
      }),
    );
    const epMsg = await epUpdatePromise;
    expect(epMsg.payload.peers[0]?.nat_type).toBe("cone");

    // Legacy WebSocket relay.packet is disabled in favor of Cloudflare TURN
    const relayErrPromise = waitForEnvelope<{ message: string }>(
      ws1,
      (m) => m.type === "error" && m.payload.message.includes("Legacy WebSocket relay is disabled"),
    );
    ws1.send(
      JSON.stringify({
        v: 1,
        type: "relay.packet",
        id: "msg_relay_1",
        ts: Date.now(),
        payload: { to: n2.body.node.id, data: btoa("opaque-wg-ciphertext") },
      }),
    );
    const relayErr = await relayErrPromise;
    expect(relayErr.payload.message).toContain("Cloudflare TURN");

    // Register 3rd unapproved node — must be excluded from active peers
    const n3 = await apiJson<{ node: { id: string; approved: boolean }; device_token: string }>(
      `/v1/networks/${network.id}/nodes`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: "pending-box", wg_public_key: makeKey(3) }),
      },
    );
    expect(n3.status).toBe(201);
    expect(n3.body.node.approved).toBe(false);

    const ws3 = await openDeviceSocket(network.id, n3.body.device_token);
    const unapprovedPm = waitForEnvelope<PeerMapPayload>(ws3, (m) => m.type === "mesh.peer_map");
    let ws1SawPending = false;
    const onWs1Msg = (evt: MessageEvent) => {
      try {
        const parsed = JSON.parse(String(evt.data)) as WsEnvelope<PeerMapPayload>;
        if (parsed.type === "mesh.peer_map" && parsed.payload.peers.some((p) => p.name === "pending-box")) {
          ws1SawPending = true;
        }
      } catch {
        // Ignore non-JSON frames.
      }
    };
    ws1.addEventListener("message", onWs1Msg);
    ws3.send(
      JSON.stringify({
        v: 1,
        type: "node.register",
        id: "msg_4",
        ts: Date.now(),
        payload: { name: "pending-box", wg_public_key: makeKey(3) },
      }),
    );
    const pm3 = await unapprovedPm;
    expect(pm3.payload.approved).toBe(false);
    expect(pm3.payload.peers).toEqual([]);
    // Adding an access rule broadcasts mesh.rules_sync (also proves ws1 never received pending-box).
    const rulesPromise = waitForEnvelope<RulesSyncPayload>(
      ws1,
      (m) => m.type === "mesh.rules_sync" && m.payload.rules.length === 1,
    );
    const ruleRes = await apiJson<{ rule: { id: string } }>(`/v1/networks/${network.id}/rules`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify({
        description: "Allow dev SSH to staging",
        src_tag: "dev",
        dst_tag: "staging",
        protocol: "tcp",
        port_range: "22",
        action: "allow",
      }),
    });
    expect(ruleRes.status).toBe(201);
    const rulesMsg = await rulesPromise;
    ws1.removeEventListener("message", onWs1Msg);
    expect(ws1SawPending).toBe(false);
    expect(rulesMsg.payload.rules[0]?.port_range).toBe("22");

    ws1.close(1000, "done");
    ws2.close(1000, "done");
    ws3.close(1000, "done");
  });

  it("allows unlimited devices on the Free tier (>25 devices)", async () => {
    const { token, network } = await loginAndCreateNetwork("free@wirebeam.dev", "free-mesh");
    for (let i = 1; i <= 26; i++) {
      const res = await apiJson(`/v1/networks/${network.id}/nodes`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: `dev-${i}`, wg_public_key: makeKey(100 + i) }),
      });
      expect(res.status).toBe(201);
    }
  });

  it("re-registers an existing wg_public_key idempotently without UNIQUE error", async () => {
    const { token, network } = await loginAndCreateNetwork("relogin@wirebeam.dev", "relogin-mesh");
    const pubKey = makeKey(77);

    const first = await apiJson<{ node: { id: string; ipv4_cidr: string } }>(
      `/v1/networks/${network.id}/nodes`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: "macbook", wg_public_key: pubKey, os: "macos", client_version: "0.1.0" }),
      },
    );
    expect(first.status).toBe(201);

    const second = await apiJson<{ node: { id: string; ipv4_cidr: string }; device_token: string }>(
      `/v1/networks/${network.id}/nodes`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: "macbook-999", wg_public_key: pubKey, os: "macos", client_version: "0.1.0" }),
      },
    );
    expect(second.status).toBe(201);
    expect(second.body.node.id).toBe(first.body.node.id);
    expect(second.body.node.ipv4_cidr).toBe(first.body.node.ipv4_cidr);
    expect(second.body.device_token.length).toBeGreaterThan(20);
  });

  it("renames a device and rejects duplicate names with 409", async () => {
    const { token, network } = await loginAndCreateNetwork("rename@wirebeam.dev", "rename-mesh");
    const auth = { "Content-Type": "application/json", Authorization: `Bearer ${token}` };

    const a = await apiJson<{ node: { id: string; name: string } }>(`/v1/networks/${network.id}/nodes`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "wirebeam-node", wg_public_key: makeKey(88) }),
    });
    const b = await apiJson<{ node: { id: string; name: string } }>(`/v1/networks/${network.id}/nodes`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ name: "macbook", wg_public_key: makeKey(89) }),
    });
    expect(a.status).toBe(201);
    expect(b.status).toBe(201);

    const renamed = await apiJson<{ node: { name: string } }>(
      `/v1/networks/${network.id}/nodes/${a.body.node.id}`,
      { method: "PATCH", headers: auth, body: JSON.stringify({ name: "glassmaster-control" }) },
    );
    expect(renamed.status).toBe(200);
    expect(renamed.body.node.name).toBe("glassmaster-control");

    const dup = await apiJson<{ error: string }>(
      `/v1/networks/${network.id}/nodes/${a.body.node.id}`,
      { method: "PATCH", headers: auth, body: JSON.stringify({ name: "macbook" }) },
    );
    expect(dup.status).toBe(409);
  });

  it("streams realtime node online/offline updates to dashboard viewers", async () => {
    const { token, network } = await loginAndCreateNetwork("viewer@wirebeam.dev", "live-mesh");
    const auth = { "Content-Type": "application/json", Authorization: `Bearer ${token}` };

    const reg = await apiJson<{ node: { id: string }; device_token: string }>(
      `/v1/networks/${network.id}/nodes`,
      { method: "POST", headers: auth, body: JSON.stringify({ name: "mac", wg_public_key: makeKey(91) }) },
    );
    expect(reg.status).toBe(201);

    const ticketRes = await apiJson<{ ticket: string }>(
      `/v1/networks/${network.id}/stream-ticket`,
      { method: "POST", headers: auth },
    );
    expect(ticketRes.status).toBe(200);

    const viewerRes = await app(
      new Request(
        `http://localhost:8787/v1/networks/${network.id}/stream?ticket=${encodeURIComponent(ticketRes.body.ticket)}`,
        { headers: { Upgrade: "websocket" } },
      ),
      env,
    );
    expect(viewerRes.status).toBe(101);
    const viewerWs = viewerRes.webSocket!;
    viewerWs.accept();

    const onlinePromise = waitForEnvelope<{ nodes: Array<{ id: string; online: boolean }> }>(
      viewerWs,
      (m) => m.type === "dashboard.nodes" && m.payload.nodes.some((n) => n.id === reg.body.node.id && n.online),
    );
    const devWs = await openDeviceSocket(network.id, reg.body.device_token);
    devWs.send(
      JSON.stringify({
        v: 1,
        type: "node.register",
        id: "msg_live_1",
        ts: Date.now(),
        payload: { name: "mac", wg_public_key: makeKey(91), os: "macos", client_version: "0.1.0" },
      }),
    );
    const onlineMsg = await onlinePromise;
    expect(onlineMsg.payload.nodes.find((n) => n.id === reg.body.node.id)?.online).toBe(true);

    const offlinePromise = waitForEnvelope<{ nodes: Array<{ id: string; online: boolean }> }>(
      viewerWs,
      (m) => m.type === "dashboard.nodes" && m.payload.nodes.some((n) => n.id === reg.body.node.id && !n.online),
    );
    devWs.close(1000, "down");
    const offlineMsg = await offlinePromise;
    expect(offlineMsg.payload.nodes.find((n) => n.id === reg.body.node.id)?.online).toBe(false);

    viewerWs.close(1000, "done");
  });

  it("renames a network with owner/admin checks and audit logging", async () => {
    const owner = await loginAndCreateNetwork("rename-owner@example.com", "personal");
    const outsider = await loginAndCreateNetwork("rename-outsider@example.com", "other");
    const memberLogin = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "rename-member@example.com" }),
    });
    expect(memberLogin.status).toBe(200);

    await env.DB.prepare(
      `INSERT INTO network_members (network_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)`,
    )
      .bind(owner.network.id, memberLogin.body.user.id, Date.now())
      .run();

    // Non-member gets 404.
    const outsiderRes = await apiJson<{ error: string }>(`/v1/networks/${owner.network.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${outsider.token}`,
      },
      body: JSON.stringify({ name: "hijacked" }),
    });
    expect(outsiderRes.status).toBe(404);

    // Member gets 403.
    const memberRes = await apiJson<{ error: string }>(`/v1/networks/${owner.network.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${memberLogin.body.token}`,
      },
      body: JSON.stringify({ name: "member-edit" }),
    });
    expect(memberRes.status).toBe(403);

    // Whitespace-only name gets 400.
    const blankRes = await apiJson<{ error: string }>(`/v1/networks/${owner.network.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${owner.token}`,
      },
      body: JSON.stringify({ name: "   " }),
    });
    expect(blankRes.status).toBe(400);

    // Overly long name gets 400.
    const longRes = await apiJson<{ error: string }>(`/v1/networks/${owner.network.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${owner.token}`,
      },
      body: JSON.stringify({ name: "a".repeat(65) }),
    });
    expect(longRes.status).toBe(400);

    // Owner rename succeeds, trims whitespace, persists, and logs an audit entry.
    const renameRes = await apiJson<{ network: { id: string; name: string } }>(`/v1/networks/${owner.network.id}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${owner.token}`,
      },
      body: JSON.stringify({ name: "  homelab  " }),
    });
    expect(renameRes.status).toBe(200);
    expect(renameRes.body.network.name).toBe("homelab");

    const listRes = await apiJson<{ networks: Array<{ id: string; name: string }> }>("/v1/networks", {
      headers: { Authorization: `Bearer ${owner.token}` },
    });
    expect(listRes.status).toBe(200);
    expect(listRes.body.networks.find((n) => n.id === owner.network.id)?.name).toBe("homelab");

    const audit = await env.DB.prepare(
      `SELECT action, target_type, target_id, metadata_json
       FROM audit_logs
       WHERE network_id = ? AND action = 'network.renamed'`,
    )
      .bind(owner.network.id)
      .first<{ action: string; target_type: string; target_id: string; metadata_json: string }>();
    expect(audit).not.toBeNull();
    expect(audit?.target_type).toBe("network");
    expect(audit?.target_id).toBe(owner.network.id);
    expect(JSON.parse(audit!.metadata_json)).toEqual({ previous_name: "personal", name: "homelab" });
  });

  it("auto-allocates non-overlapping CIDRs and updates DNS suffix on rename", async () => {
    const user = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "multicidr@example.com" }),
    });
    expect(user.status).toBe(200);
    const headers = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${user.body.token}`,
    };

    const existingRows = await env.DB.prepare("SELECT cidr_prefix FROM networks").all<{ cidr_prefix: string }>();
    const hasDefault = (existingRows.results ?? []).some((r) => r.cidr_prefix === "10.13.0.0/16");

    const n1 = await apiJson<{ network: { id: string; name: string; dns_suffix: string; cidr_prefix: string } }>("/v1/networks", {
      method: "POST",
      headers,
      body: JSON.stringify({ name: "alpha" }),
    });
    expect(n1.status).toBe(201);

    const n2 = await apiJson<{ network: { id: string; name: string; dns_suffix: string; cidr_prefix: string } }>("/v1/networks", {
      method: "POST",
      headers,
      body: JSON.stringify({ name: "beta" }),
    });
    expect(n2.status).toBe(201);
    expect(n2.body.network.cidr_prefix).not.toBe(n1.body.network.cidr_prefix);
    expect(n2.body.network.cidr_prefix).toMatch(/^10\.13\.\d+\.0\/24$/);

    const n3 = await apiJson<{ network: { id: string; name: string; dns_suffix: string; cidr_prefix: string } }>("/v1/networks", {
      method: "POST",
      headers,
      body: JSON.stringify({ name: "gamma" }),
    });
    expect(n3.status).toBe(201);
    expect(n3.body.network.cidr_prefix).not.toBe(n2.body.network.cidr_prefix);
    expect(n3.body.network.cidr_prefix).not.toBe(n1.body.network.cidr_prefix);
    expect(n3.body.network.cidr_prefix).toMatch(/^10\.13\.\d+\.0\/24$/);
    if (!hasDefault) {
      expect(n1.body.network.cidr_prefix).toMatch(/^10\.13\.\d+\.0\/24$/);
    }

    // Rename with update_dns_suffix: true updates both name and DNS suffix.
    const renamed = await apiJson<{ network: { id: string; name: string; dns_suffix: string } }>(
      `/v1/networks/${n2.body.network.id}`,
      {
        method: "PATCH",
        headers,
        body: JSON.stringify({ name: "glass", update_dns_suffix: true }),
      },
    );
    expect(renamed.status).toBe(200);
    expect(renamed.body.network.name).toBe("glass");
    expect(renamed.body.network.dns_suffix).toContain(`glass-${n2.body.network.id.slice(-6)}.`);
  });

  it("moves a device between networks with permissions, live WS notification, and audit logs", async () => {
    const owner = await loginAndCreateNetwork("move-owner@example.com", "src-net");
    const headers = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${owner.token}`,
    };

    const dst = await apiJson<{ network: { id: string; name: string; dns_suffix: string; cidr_prefix: string } }>("/v1/networks", {
      method: "POST",
      headers,
      body: JSON.stringify({ name: "dst-net" }),
    });
    expect(dst.status).toBe(201);

    const outsider = await loginAndCreateNetwork("move-outsider@example.com", "other-net");
    const memberLogin = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "move-member@example.com" }),
    });
    expect(memberLogin.status).toBe(200);
    await env.DB.prepare(
      `INSERT INTO network_members (network_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)`,
    )
      .bind(owner.network.id, memberLogin.body.user.id, Date.now())
      .run();
    await env.DB.prepare(
      `INSERT INTO network_members (network_id, user_id, role, joined_at) VALUES (?, ?, 'admin', ?)`,
    )
      .bind(dst.body.network.id, memberLogin.body.user.id, Date.now())
      .run();

    const reg = await apiJson<{ node: { id: string; name: string }; device_token: string }>(
      `/v1/networks/${owner.network.id}/nodes`,
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          name: "laptop",
          wg_public_key: makeKey(120),
          os: "macos",
          tags: ["dev"],
        }),
      },
    );
    expect(reg.status).toBe(201);

    // Same-network move -> 400.
    const sameRes = await apiJson(`/v1/networks/${owner.network.id}/nodes/${reg.body.node.id}/move`, {
      method: "POST",
      headers,
      body: JSON.stringify({ target_network_id: owner.network.id }),
    });
    expect(sameRes.status).toBe(400);

    // Member on source network -> 403.
    const memberRes = await apiJson(`/v1/networks/${owner.network.id}/nodes/${reg.body.node.id}/move`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${memberLogin.body.token}`,
      },
      body: JSON.stringify({ target_network_id: dst.body.network.id }),
    });
    expect(memberRes.status).toBe(403);

    // Outsider -> 404.
    const outsiderRes = await apiJson(`/v1/networks/${owner.network.id}/nodes/${reg.body.node.id}/move`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${outsider.token}`,
      },
      body: JSON.stringify({ target_network_id: dst.body.network.id }),
    });
    expect(outsiderRes.status).toBe(404);

    // Connect device WS on source network to verify live node.moved envelope.
    const devWs = await openDeviceSocket(owner.network.id, reg.body.device_token);
    const movedPromise = waitForEnvelope<{
      target_network_id: string;
      target_network_name: string;
      node_id: string;
      node_name: string;
      dns_suffix: string;
      cidr_prefix: string;
      ipv4_cidr: string;
      device_token: string;
    }>(devWs, (m) => m.type === "node.moved");

    const moveRes = await apiJson<{
      node: { id: string; name: string; ipv4_cidr: string };
      target_network: { id: string; name: string };
      live_notified: boolean;
    }>(`/v1/networks/${owner.network.id}/nodes/${reg.body.node.id}/move`, {
      method: "POST",
      headers,
      body: JSON.stringify({ target_network_id: dst.body.network.id }),
    });
    expect(moveRes.status).toBe(200);
    expect(moveRes.body.live_notified).toBe(true);
    expect(moveRes.body.target_network.id).toBe(dst.body.network.id);

    const movedMsg = await movedPromise;
    expect(movedMsg.payload.target_network_id).toBe(dst.body.network.id);
    expect(movedMsg.payload.target_network_name).toBe("dst-net");
    expect(movedMsg.payload.node_id).toBe(moveRes.body.node.id);
    expect(movedMsg.payload.device_token.length).toBeGreaterThan(20);
    devWs.close(1000, "moved");

    // Source node deleted, destination node present.
    const srcNodes = await apiJson<{ nodes: Array<{ id: string }> }>(`/v1/networks/${owner.network.id}/nodes`, {
      headers: { Authorization: `Bearer ${owner.token}` },
    });
    expect(srcNodes.body.nodes.some((n) => n.id === reg.body.node.id)).toBe(false);

    const dstNodes = await apiJson<{ nodes: Array<{ id: string; name: string; approved: boolean }> }>(
      `/v1/networks/${dst.body.network.id}/nodes`,
      { headers: { Authorization: `Bearer ${owner.token}` } },
    );
    const movedNode = dstNodes.body.nodes.find((n) => n.id === moveRes.body.node.id);
    expect(movedNode?.name).toBe("laptop");
    expect(movedNode?.approved).toBe(true);

    // Audit logs recorded on both networks.
    const srcAudit = await env.DB.prepare(
      `SELECT action FROM audit_logs WHERE network_id = ? AND action = 'node.moved'`,
    )
      .bind(owner.network.id)
      .first<{ action: string }>();
    const dstAudit = await env.DB.prepare(
      `SELECT action FROM audit_logs WHERE network_id = ? AND action = 'node.moved'`,
    )
      .bind(dst.body.network.id)
      .first<{ action: string }>();
    expect(srcAudit?.action).toBe("node.moved");
    expect(dstAudit?.action).toBe("node.moved");
  });

  it("allows different users to reuse the same dns_suffix while keeping it unique per owner", async () => {
    const alice = await loginAndCreateNetwork("dns-alice@example.com", "alice-net");
    const bob = await loginAndCreateNetwork("dns-bob@example.com", "bob-net");

    const aliceUpdate = await apiJson<{ network: { dns_suffix: string } }>(
      `/v1/networks/${alice.network.id}/dns`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${alice.token}`,
        },
        body: JSON.stringify({ dns_suffix: "glass-shared.wirebeam.io" }),
      },
    );
    expect(aliceUpdate.status).toBe(200);
    expect(aliceUpdate.body.network.dns_suffix).toBe("glass-shared.wirebeam.io");

    // Different owner can claim the exact same DNS suffix.
    const bobUpdate = await apiJson<{ network: { dns_suffix: string } }>(
      `/v1/networks/${bob.network.id}/dns`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${bob.token}`,
        },
        body: JSON.stringify({ dns_suffix: "glass-shared.wirebeam.io" }),
      },
    );
    expect(bobUpdate.status).toBe(200);
    expect(bobUpdate.body.network.dns_suffix).toBe("glass-shared.wirebeam.io");

    // Same owner trying to reuse the suffix on a second network gets 409.
    const aliceSecond = await apiJson<{ network: { id: string } }>("/v1/networks", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${alice.token}`,
      },
      body: JSON.stringify({ name: "alice-second" }),
    });
    expect(aliceSecond.status).toBe(201);

    const dupRes = await apiJson<{ error: string }>(
      `/v1/networks/${aliceSecond.body.network.id}/dns`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${alice.token}`,
        },
        body: JSON.stringify({ dns_suffix: "glass-shared.wirebeam.io" }),
      },
    );
    expect(dupRes.status).toBe(409);
  });
});
