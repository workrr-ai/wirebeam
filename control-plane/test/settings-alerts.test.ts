import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { formatWebhookBody, validateAlertWebhookUrl } from "../src/alerts";
import { handleRequest as workerFetch } from "../src/index";
import type { NetworkAlertsConfig } from "../src/types";

const mockCtx = {
  waitUntil: () => {},
  passThroughOnException: () => {},
} as unknown as ExecutionContext;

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

async function createNetwork(ownerToken: string, name = "Settings Test Net"): Promise<string> {
  const res = await apiJson<{ network: { id: string } }>("/v1/networks", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${ownerToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ name }),
  });
  expect(res.status).toBe(201);
  return res.body.network.id;
}

describe("Settings: Cloudflare Integration & Alerts", () => {
  it("validates webhook URLs and formats slack/discord/generic payloads", () => {
    expect(validateAlertWebhookUrl("")).toBe("");
    expect(validateAlertWebhookUrl("https://hooks.slack.com/services/T0/B0/XXX")).toBe(
      "https://hooks.slack.com/services/T0/B0/XXX",
    );

    expect(() => validateAlertWebhookUrl("http://example.com/hook")).toThrow(/https/i);
    expect(() => validateAlertWebhookUrl("https://localhost/hook")).toThrow(/local/i);
    expect(() => validateAlertWebhookUrl("https://127.0.0.1/hook")).toThrow(/private|loopback/i);
    expect(() => validateAlertWebhookUrl("https://169.254.169.254/latest/meta-data")).toThrow(/link-local|private/i);
    expect(() => validateAlertWebhookUrl("https://10.0.0.5/hook")).toThrow(/private/i);
    expect(() => validateAlertWebhookUrl("https://192.168.1.10/hook")).toThrow(/private/i);
    expect(() => validateAlertWebhookUrl("https://app.wirebeam.io/hook")).toThrow(/wirebeam|control-plane/i);
    expect(() => validateAlertWebhookUrl("https://[::1]/hook")).toThrow(/ipv6/i);

    const net = { id: "net_1", name: "Acme" };
    const evt = {
      type: "tunnel.public_enabled" as const,
      title: "Public tunnel enabled",
      summary: "demo-acme.wirebeam.dev is now public",
      actor: "usr_1",
      metadata: { url: "https://demo-acme.wirebeam.dev" },
      ts: 1700000000000,
    };

    const slack = formatWebhookBody("slack", net, evt);
    expect(slack.text).toContain("Acme");
    expect(Array.isArray(slack.blocks)).toBe(true);

    const discord = formatWebhookBody("discord", net, evt);
    expect(discord.content).toContain("Public tunnel enabled");
    expect(Array.isArray(discord.embeds)).toBe(true);

    const generic = formatWebhookBody("generic", net, evt);
    expect(generic.source).toBe("wirebeam");
    expect(generic.event).toBe("tunnel.public_enabled");
    expect(generic.network).toEqual(net);
  });

  it("manages network alert settings, masks webhook URL for members, blocks SSRF, and runs test alerts", async () => {
    const owner = await loginUser("alerts-owner@example.com");
    const member = await loginUser("alerts-member@example.com");
    const netId = await createNetwork(owner.token, "Alerts Net");

    await env.DB.prepare(
      "INSERT INTO network_members (network_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)",
    )
      .bind(netId, member.user_id, Date.now())
      .run();

    // Reject SSRF webhook URL
    const ssrf = await apiJson(`/v1/networks/${netId}/alerts`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled: true,
        webhook_enabled: true,
        webhook_url: "https://127.0.0.1/internal",
        webhook_format: "generic",
        events: ["device.pending"],
      }),
    });
    expect(ssrf.status).toBe(400);

    // Owner saves valid email + webhook alert settings
    const saved = await apiJson<{ alerts: NetworkAlertsConfig & { webhook_configured: boolean } }>(
      `/v1/networks/${netId}/alerts`,
      {
        method: "PUT",
        headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          enabled: true,
          email_enabled: true,
          email_recipients: ["Ops@Example.com", "ops@example.com"],
          webhook_enabled: true,
          webhook_url: "https://hooks.slack.com/services/T00/B00/SECRET",
          webhook_format: "slack",
          events: ["device.pending", "member.joined", "tunnel.public_enabled"],
        }),
      },
    );
    expect(saved.status).toBe(200);
    expect(saved.body.alerts.enabled).toBe(true);
    expect(saved.body.alerts.email_recipients).toEqual(["ops@example.com"]);
    expect(saved.body.alerts.webhook_format).toBe("slack");
    expect(saved.body.alerts.webhook_configured).toBe(true);

    // Member GET masks webhook_url
    const memberGet = await apiJson<{ alerts: NetworkAlertsConfig & { webhook_configured: boolean } }>(
      `/v1/networks/${netId}/alerts`,
      { headers: { Authorization: `Bearer ${member.token}` } },
    );
    expect(memberGet.status).toBe(200);
    expect(memberGet.body.alerts.webhook_url).toBe("");
    expect(memberGet.body.alerts.webhook_configured).toBe(true);

    // Member cannot PUT or test
    const memberPut = await apiJson(`/v1/networks/${netId}/alerts`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${member.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: false }),
    });
    expect(memberPut.status).toBe(403);

    const memberTest = await apiJson(`/v1/networks/${netId}/alerts/test`, {
      method: "POST",
      headers: { Authorization: `Bearer ${member.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(memberTest.status).toBe(403);

    // Owner test alert with email-only (uses mocked Cloudflare EMAIL binding in Miniflare)
    const testRes = await apiJson<{
      ok: boolean;
      result: { email: { attempted: number; sent: number; failed: number; reasons: string[] } };
    }>(`/v1/networks/${netId}/alerts/test`, {
      method: "POST",
      headers: { Authorization: `Bearer ${owner.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled: true,
        email_enabled: true,
        email_recipients: ["ops@example.com"],
        webhook_enabled: false,
        webhook_url: "",
        webhook_format: "generic",
        events: ["device.pending"],
      }),
    });
    expect(testRes.status).toBe(200);
    expect(testRes.body.ok).toBe(true);
    expect(testRes.body.result.email.attempted).toBe(1);
    expect(testRes.body.result.email.sent).toBe(1);
    expect(testRes.body.result.email.failed).toBe(0);
  });

  it("persists user timezone preference via /v1/me/preferences and validates IANA zones", async () => {
    const user = await loginUser("tz-user@example.com");

    // Unauthenticated rejected
    const unauth = await apiJson("/v1/me/preferences", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ timezone: "UTC" }),
    });
    expect(unauth.status).toBe(401);

    // Default is "local" with onboarding incomplete
    const initialMe = await apiJson<{
      user: { timezone: string; onboarding_completed: boolean; onboarding_goals: string[] };
    }>("/v1/me", {
      headers: { Authorization: `Bearer ${user.token}` },
    });
    expect(initialMe.status).toBe(200);
    expect(initialMe.body.user.timezone).toBe("local");
    expect(initialMe.body.user.onboarding_completed).toBe(false);
    expect(initialMe.body.user.onboarding_goals).toEqual([]);

    // Reject invalid timezone
    const badTz = await apiJson("/v1/me/preferences", {
      method: "PATCH",
      headers: { Authorization: `Bearer ${user.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ timezone: "Mars/Olympus" }),
    });
    expect(badTz.status).toBe(400);

    // Reject invalid onboarding goal
    const badGoal = await apiJson("/v1/me/preferences", {
      method: "PATCH",
      headers: { Authorization: `Bearer ${user.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ onboarding_goals: ["invalid_goal"] }),
    });
    expect(badGoal.status).toBe(400);

    // Persist onboarding goals and completion
    const obRes = await apiJson<{
      ok: boolean;
      onboarding_completed: boolean;
      onboarding_goals: string[];
    }>("/v1/me/preferences", {
      method: "PATCH",
      headers: { Authorization: `Bearer ${user.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ onboarding_goals: ["mesh", "ai", "ai"], onboarding_completed: true }),
    });
    expect(obRes.status).toBe(200);
    expect(obRes.body.onboarding_completed).toBe(true);
    expect(obRes.body.onboarding_goals).toEqual(["mesh", "ai"]);

    // Accept valid IANA timezones, UTC, and local
    for (const tz of ["America/Denver", "Asia/Tokyo", "UTC", "local"]) {
      const updated = await apiJson<{ ok: boolean; timezone: string }>("/v1/me/preferences", {
        method: "PATCH",
        headers: { Authorization: `Bearer ${user.token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ timezone: tz }),
      });
      expect(updated.status).toBe(200);
      expect(updated.body.timezone).toBe(tz);

      const meAfter = await apiJson<{ user: { timezone: string } }>("/v1/me", {
        headers: { Authorization: `Bearer ${user.token}` },
      });
      expect(meAfter.body.user.timezone).toBe(tz);
    }
  });
});
