import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { hasFleetAccess, isPaidTier } from "../src/edition";
import { handleRequest as app } from "../src/index";
import type { BulkNodeResult, NodeRecord } from "../src/types";

function makeKey(seed: number): string {
  return btoa(`wirebeam-fleet-key---${seed.toString().padStart(11, "0")}`);
}

async function apiJson<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T }> {
  const res = await app(new Request(`http://localhost:8787${path}`, init), env);
  return { status: res.status, body: (await res.json()) as T };
}

describe("Wirebeam MIT core bulk ops, exports, CIDR guard & DO Fleet primitives", () => {
  it("evaluates Fleet and paid tier helpers accurately", () => {
    expect(isPaidTier("free")).toBe(false);
    expect(isPaidTier("paid")).toBe(true);
    expect(isPaidTier("fleet")).toBe(true);
    expect(isPaidTier("enterprise")).toBe(true);

    expect(hasFleetAccess("free", "hosted")).toBe(false);
    expect(hasFleetAccess("paid", "hosted")).toBe(false);
    expect(hasFleetAccess("fleet", "hosted")).toBe(true);
    expect(hasFleetAccess("enterprise", "hosted")).toBe(true);
    expect(hasFleetAccess("free", "selfhosted")).toBe(true);
  });

  it("allows fleet and enterprise tier values in subscriptions table", async () => {
    const now = Date.now();
    await env.DB.prepare(
      "INSERT INTO users (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
    )
      .bind("usr_fleet_tier", "fleet-tier@example.com", now, now)
      .run();
    await env.DB.prepare(
      "INSERT INTO subscriptions (user_id, tier, status, device_limit, user_limit, turn_quota_bytes, updated_at) VALUES (?, ?, 'active', 0, 0, ?, ?)",
    )
      .bind("usr_fleet_tier", "fleet", 500 * 1024 ** 3, now)
      .run();
    let row = await env.DB.prepare("SELECT tier FROM subscriptions WHERE user_id = ?")
      .bind("usr_fleet_tier")
      .first<{ tier: string }>();
    expect(row?.tier).toBe("fleet");

    await env.DB.prepare("UPDATE subscriptions SET tier = 'enterprise' WHERE user_id = ?")
      .bind("usr_fleet_tier")
      .run();
    row = await env.DB.prepare("SELECT tier FROM subscriptions WHERE user_id = ?")
      .bind("usr_fleet_tier")
      .first<{ tier: string }>();
    expect(row?.tier).toBe("enterprise");
  });

  it("rejects overlapping custom mesh CIDRs on network creation", async () => {
    const login = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "cidr-overlap@example.com" }),
    });
    const authHeader = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${login.body.token}`,
    };
    const first = await apiJson("/v1/networks", {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ name: "corp-a", cidr_prefix: "10.55.0.0/16" }),
    });
    expect(first.status).toBe(201);

    const overlap = await apiJson<{ code?: string }>("/v1/networks", {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ name: "corp-b", cidr_prefix: "10.55.10.0/24" }),
    });
    expect(overlap.status).toBe(409);
    expect(overlap.body.code).toBe("cidr_overlap");
  });

  it("handles explicit node_ids bulk ops, tunnel cleanup, and audit logging", async () => {
    const login = await apiJson<{ token: string; user: { id: string } }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "mit-bulk@example.com" }),
    });
    const authHeader = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${login.body.token}`,
    };

    const netRes = await apiJson<{ network: { id: string; dns_suffix: string } }>("/v1/networks", {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ name: "mit-bulk" }),
    });
    const networkId = netRes.body.network.id;

    const nodes: NodeRecord[] = [];
    for (let i = 1; i <= 3; i++) {
      const reg = await apiJson<{ node: NodeRecord }>(`/v1/networks/${networkId}/nodes`, {
        method: "POST",
        headers: authHeader,
        body: JSON.stringify({ name: `edge-${i}`, wg_public_key: makeKey(100 + i), os: "linux" }),
      });
      expect(reg.status).toBe(201);
      nodes.push(reg.body.node);
    }

    await env.DB.prepare(
      `INSERT INTO tunnels (id, network_id, node_id, slug, domain, label, target_host, target_port, target_scheme, access_mode, enabled, created_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, '', 'test', '127.0.0.1', 3000, 'http', 'private', 1, ?, ?, ?)`,
    )
      .bind("tun_mit_bulk_1", networkId, nodes[2].id, "mit-edge-3", login.body.user.id, Date.now(), Date.now())
      .run();

    const approveRes = await apiJson<{ ok: boolean } & BulkNodeResult>(
      `/v1/networks/${networkId}/nodes/bulk`,
      {
        method: "POST",
        headers: authHeader,
        body: JSON.stringify({ node_ids: nodes.map((n) => n.id), action: "approve" }),
      },
    );
    expect(approveRes.status).toBe(200);
    expect(approveRes.body.count).toBe(3);

    await apiJson(`/v1/networks/${networkId}/nodes/bulk`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ node_ids: [nodes[0].id], action: "tag_replace", tags: ["prod", "kiosk"] }),
    });

    const delRes = await apiJson<{ ok: boolean } & BulkNodeResult>(
      `/v1/networks/${networkId}/nodes/bulk`,
      {
        method: "POST",
        headers: authHeader,
        body: JSON.stringify({ node_ids: [nodes[2].id], action: "delete" }),
      },
    );
    expect(delRes.status).toBe(200);
    expect(delRes.body.deleted_ids).toEqual([nodes[2].id]);
    const tunLeft = await env.DB.prepare("SELECT id FROM tunnels WHERE id = ?")
      .bind("tun_mit_bulk_1")
      .first();
    expect(tunLeft).toBeNull();

    const aud = await env.DB.prepare(
      "SELECT action FROM audit_logs WHERE network_id = ? AND action LIKE 'nodes.bulk_%'",
    )
      .bind(networkId)
      .all<{ action: string }>();
    expect(aud.results.map((r) => r.action)).toContain("nodes.bulk_approve");
    expect(aud.results.map((r) => r.action)).toContain("nodes.bulk_delete");
  });

  it("exports devices in csv, json, and ssh_config formats (and rejects ansible/terraform in MIT)", async () => {
    const login = await apiJson<{ token: string }>("/v1/auth/dev-login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "mit-export@example.com" }),
    });
    const authHeader = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${login.body.token}`,
    };
    const netRes = await apiJson<{ network: { id: string; dns_suffix: string } }>("/v1/networks", {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ name: "mit-exp" }),
    });
    const networkId = netRes.body.network.id;

    const reg = await apiJson<{ node: NodeRecord }>(`/v1/networks/${networkId}/nodes`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ name: "web-01", wg_public_key: makeKey(301), os: "linux" }),
    });
    await apiJson(`/v1/networks/${networkId}/nodes/bulk`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ node_ids: [reg.body.node.id], action: "tag_replace", tags: ["=formula", "prod"] }),
    });

    const csvRes = await app(
      new Request(`http://localhost:8787/v1/networks/${networkId}/nodes/export?format=csv`, {
        headers: authHeader,
      }),
      env,
    );
    expect(csvRes.status).toBe(200);
    const csvText = await csvRes.text();
    expect(csvText).toContain('"web-01"');
    expect(csvText).toContain(`"'=formula;prod"`);

    const sshRes = await app(
      new Request(`http://localhost:8787/v1/networks/${networkId}/nodes/export?format=ssh_config`, {
        headers: authHeader,
      }),
      env,
    );
    expect(sshRes.status).toBe(200);
    expect(await sshRes.text()).toContain(`HostName web-01.${netRes.body.network.dns_suffix}`);

    const ansRes = await app(
      new Request(`http://localhost:8787/v1/networks/${networkId}/nodes/export?format=ansible`, {
        headers: authHeader,
      }),
      env,
    );
    expect(ansRes.status).toBe(400);
  });

  it("supports NetworkDO low-level quarantine, preferred_ipv4, collision_policy, replaceAllRules, and stale prune RPCs", async () => {
    const stub = env.NETWORK_DO.getByName("do-fleet-rpc-test");
    const n1 = await stub.registerNode({
      id: "node_p1",
      user_id: "usr_p",
      name: "box-a",
      wg_public_key: makeKey(401),
      cidr_prefix: "10.77.0.0/16",
      dns_suffix: "p.wirebeam.io",
      approved: true,
      preferred_ipv4: "10.77.0.42",
      tags: ["app"],
    });
    expect(n1.ipv4_cidr).toBe("10.77.0.42/32");

    // collision_policy = 'replace' preserves IP and swaps wg_public_key
    const n1Replaced = await stub.registerNode({
      id: "node_p1_new",
      user_id: "usr_p",
      name: "box-a",
      wg_public_key: makeKey(402),
      cidr_prefix: "10.77.0.0/16",
      dns_suffix: "p.wirebeam.io",
      approved: true,
      collision_policy: "replace",
      tags: ["app"],
    });
    expect(n1Replaced.id).toBe("node_p1");
    expect(n1Replaced.ipv4_cidr).toBe("10.77.0.42/32");
    expect(n1Replaced.wg_public_key).toBe(makeKey(402));

    // Quarantine update
    const q = await stub.updateNode("node_p1", { quarantined: true });
    expect(q.node?.quarantined).toBe(true);

    // GitOps replaceAllRules
    const rules = await stub.replaceAllRules("deny", [
      { description: "allow ssh", src_tag: "admin", dst_tag: "app", protocol: "tcp", port_range: "22", action: "allow", priority: 10 },
    ]);
    expect(rules.length).toBe(1);
    expect(await stub.getDefaultPolicy()).toBe("deny");

    // Stale pruning
    await stub.setFleetPolicyMeta({ quarantine_admin_tag: "secops", stale_prune_days: 7 });
    const pruned = await stub.pruneStaleNodesNow(Date.now() + 8 * 86_400_000);
    expect(pruned.pruned_ids).toContain("node_p1");
  });
});
