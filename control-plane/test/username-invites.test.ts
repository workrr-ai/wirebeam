import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { handleRequest as workerFetch } from "../src/index";

const mockCtx = {
  waitUntil: () => {},
  passThroughOnException: () => {},
} as unknown as ExecutionContext;

async function fetchWorker(url: string, init: RequestInit = {}): Promise<Response> {
  return workerFetch(new Request(url, init), env, mockCtx);
}

async function loginUser(email: string): Promise<{ token: string; user_id: string }> {
  const res = await fetchWorker("https://wirebeam.io/v1/auth/dev-login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { token: string; user: { id: string } };
  return { token: body.token, user_id: body.user.id };
}

async function createNetwork(ownerToken: string, name = "Username Test Net"): Promise<{ id: string; do_id: string }> {
  const res = await fetchWorker("https://wirebeam.io/v1/networks", {
    method: "POST",
    headers: { Authorization: `Bearer ${ownerToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ name }),
  });
  expect(res.status).toBe(201);
  const body = (await res.json()) as { network: { id: string; do_id: string } };
  return body.network;
}

describe("Username-only invites", () => {
  it("validates username invite payloads", async () => {
    const owner = await loginUser("uname-val-owner@example.com");
    const net = await createNetwork(owner.token, "Validation Net");

    // Neither email nor username
    const neitherRes = await fetchWorker(`https://wirebeam.io/v1/networks/${net.id}/invites`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ role: "member" }),
    });
    expect(neitherRes.status).toBe(400);

    // Both email and username
    const bothRes = await fetchWorker(`https://wirebeam.io/v1/networks/${net.id}/invites`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@example.com", username: "alice", role: "member" }),
    });
    expect(bothRes.status).toBe(400);

    // Too short / invalid characters
    const shortRes = await fetchWorker(`https://wirebeam.io/v1/networks/${net.id}/invites`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ username: "a", role: "member" }),
    });
    expect(shortRes.status).toBe(400);

    const badCharsRes = await fetchWorker(`https://wirebeam.io/v1/networks/${net.id}/invites`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ username: "bad user!", role: "member" }),
    });
    expect(badCharsRes.status).toBe(400);
  });

  it("invites, accepts, and lists multiple username-only users with nullable email", async () => {
    const owner = await loginUser("uname-team-owner@example.com");
    const net = await createNetwork(owner.token, "No-Email Team");

    // Invite @Alice (tests leading @ stripping + lowercase normalization)
    const inv1Res = await fetchWorker(`https://wirebeam.io/v1/networks/${net.id}/invites`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ username: "@Alice", display_name: "Alice Worker", role: "member" }),
    });
    expect(inv1Res.status).toBe(201);
    const inv1 = (await inv1Res.json()) as { invite_id: string; email_sent: boolean; invite_url: string; dev_token?: string };
    expect(inv1.email_sent).toBe(false);
    expect(inv1.invite_url).toContain("/invites/accept?token=");

    // Pending invite appears in members endpoint with email: null, username: "alice"
    const pendingRes = await fetchWorker(`https://wirebeam.io/v1/networks/${net.id}/members`, {
      headers: { Authorization: `Bearer ${owner.token}` },
    });
    expect(pendingRes.status).toBe(200);
    const pendingBody = (await pendingRes.json()) as {
      invites: Array<{ id: string; email: string | null; username: string | null; display_name: string | null }>;
    };
    const foundInv = pendingBody.invites.find((i) => i.id === inv1.invite_id)!;
    expect(foundInv.id).toBe(inv1.invite_id);
    expect(foundInv.email).toBeNull();
    expect(foundInv.username).toBe("alice");
    expect(foundInv.display_name).toBe("Alice Worker");

    // Accept invite #1
    const tok1 = new URL(inv1.invite_url).searchParams.get("token")!;
    const acc1Res = await fetchWorker("https://wirebeam.io/v1/invites/accept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: tok1 }),
    });
    expect(acc1Res.status).toBe(200);
    const acc1 = (await acc1Res.json()) as { ok: boolean; token: string; role: string };
    expect(acc1.ok).toBe(true);
    expect(acc1.role).toBe("member");

    // /v1/me returns username: "alice", email: null
    const me1Res = await fetchWorker("https://wirebeam.io/v1/me", {
      headers: { Authorization: `Bearer ${acc1.token}` },
    });
    expect(me1Res.status).toBe(200);
    const me1 = (await me1Res.json()) as {
      user: { id: string; email: string | null; username: string | null; display_name: string | null };
    };
    expect(me1.user.email).toBeNull();
    expect(me1.user.username).toBe("alice");
    expect(me1.user.display_name).toBe("Alice Worker");

    // Invite & accept a second username-only user (proves UNIQUE allows multiple NULL emails)
    const inv2Res = await fetchWorker(`https://wirebeam.io/v1/networks/${net.id}/invites`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ username: "bob.ops", role: "member" }),
    });
    expect(inv2Res.status).toBe(201);
    const inv2 = (await inv2Res.json()) as { invite_url: string };
    const tok2 = new URL(inv2.invite_url).searchParams.get("token")!;
    const acc2Res = await fetchWorker("https://wirebeam.io/v1/invites/accept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: tok2 }),
    });
    expect(acc2Res.status).toBe(200);

    const membersRes = await fetchWorker(`https://wirebeam.io/v1/networks/${net.id}/members`, {
      headers: { Authorization: `Bearer ${owner.token}` },
    });
    const membersBody = (await membersRes.json()) as {
      members: Array<{ email: string | null; username: string | null }>;
    };
    const usernames = membersBody.members.map((m) => m.username).filter(Boolean).sort();
    expect(usernames).toEqual(["alice", "bob.ops"]);

    // Audit log uses @alice instead of null
    const auditRes = await fetchWorker(`https://wirebeam.io/v1/networks/${net.id}/audit-logs`, {
      headers: { Authorization: `Bearer ${owner.token}` },
    });
    expect(auditRes.status).toBe(200);
    const auditBody = (await auditRes.json()) as {
      audit_logs: Array<{ action: string; actor_email: string | null; actor_username: string | null }>;
    };
    const joinLog = auditBody.audit_logs.find((a) => a.action === "member.joined" && a.actor_username === "alice");
    expect(joinLog?.actor_email).toBe("@alice");
  });

});
