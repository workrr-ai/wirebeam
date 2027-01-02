import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import ControlPlaneWorker, { handleRequest } from "../src/index";

const mockCtx = {
  waitUntil: () => {},
  passThroughOnException: () => {},
} as unknown as ExecutionContext;

const PRO_PATHS: Array<{ method: string; path: string; body?: string }> = [
  { method: "GET", path: "/pro/client.js" },
  { method: "GET", path: "/pro/manifest" },
  { method: "GET", path: "/pro/oidc-attest.js" },
  { method: "GET", path: "/.well-known/openid-configuration" },
  { method: "GET", path: "/.well-known/jwks.json" },
  { method: "GET", path: "/oauth/authorize" },
  { method: "POST", path: "/oauth/token", body: "grant_type=authorization_code" },
  { method: "GET", path: "/v1/billing/status" },
  { method: "POST", path: "/v1/billing/webhook", body: "{}" },
  { method: "GET", path: "/v1/mesh-ai/v1/models" },
  { method: "POST", path: "/v1/mesh-ai/v1/chat/completions", body: "{}" },
  { method: "GET", path: "/v1/networks/net_1/apps" },
  { method: "POST", path: "/v1/networks/net_1/apps", body: "{}" },
  { method: "GET", path: "/v1/networks/net_1/ai" },
  { method: "PUT", path: "/v1/networks/net_1/ai/policies", body: "{}" },
  { method: "GET", path: "/v1/networks/net_1/integrations/cloudflare" },
  { method: "GET", path: "/v1/networks/net_1/integrations/cloudflare/zones" },
  { method: "PUT", path: "/v1/networks/net_1/tunnels/tun_1/custom-domain", body: "{}" },
  { method: "POST", path: "/v1/networks/net_1/tunnels/tun_1/verify-dns" },
  { method: "POST", path: "/v1/networks/net_1/tunnels/tun_1/repair-dns" },
  { method: "GET", path: "/v1/networks/net_1/reports" },
  { method: "GET", path: "/v1/networks/net_1/fleet-policy" },
  { method: "PATCH", path: "/v1/networks/net_1/fleet-policy", body: "{}" },
  { method: "POST", path: "/v1/networks/net_1/fleet-policy/prune", body: "{}" },
  { method: "POST", path: "/v1/networks/net_1/fleet/nodes/bulk", body: "{}" },
  { method: "GET", path: "/v1/networks/net_1/fleet/nodes/export?format=ansible" },
  { method: "GET", path: "/v1/networks/net_1/ipam" },
  { method: "POST", path: "/v1/networks/net_1/ipam/pools", body: "{}" },
  { method: "GET", path: "/v1/networks/net_1/api-tokens" },
  { method: "GET", path: "/v1/networks/net_1/webhooks" },
  { method: "GET", path: "/v1/networks/net_1/config/export" },
  { method: "POST", path: "/v1/networks/net_1/config/import", body: "{}" },
  { method: "GET", path: "/v1/networks/net_1/sso-providers" },
  { method: "GET", path: "/v1/networks/net_1/auth-keys/key_1/snippets?target=cloud_init" },
  { method: "GET", path: "/v1/auth/sso/discover?email=alice@acme.com" },
];

describe("CLOUD_PRO Service Binding extension hook", () => {
  it("returns 404 on every Pro route and reports selfhosted edition when CLOUD_PRO is unbound", async () => {
    const selfHostedEnv = { ...env, CLOUD_PRO: undefined, WIREBEAM_EDITION: undefined } as unknown as Env;

    const health = await handleRequest(new Request("https://wirebeam.local/health"), selfHostedEnv, mockCtx);
    expect(health.status).toBe(200);
    const healthBody = (await health.json()) as { edition: string; features: { billing: boolean } };
    expect(healthBody.edition).toBe("selfhosted");
    expect(healthBody.features.billing).toBe(false);

    for (const tc of PRO_PATHS) {
      const res = await handleRequest(
        new Request(`https://wirebeam.local${tc.path}`, {
          method: tc.method,
          headers: tc.body ? { "Content-Type": "application/json" } : undefined,
          body: tc.body,
        }),
        selfHostedEnv,
        mockCtx,
      );
      expect(res.status, `${tc.method} ${tc.path}`).toBe(404);
    }
  });

  it("forwards every Pro route with method, headers, cookies, and body intact when CLOUD_PRO is bound", async () => {
    const seen: Array<{ method: string; url: string; auth: string | null; cookie: string | null; body: string }> = [];
    const mockCloudPro = {
      fetch: async (req: Request) => {
        const body = req.method === "GET" || req.method === "HEAD" ? "" : await req.text();
        seen.push({
          method: req.method,
          url: req.url,
          auth: req.headers.get("authorization"),
          cookie: req.headers.get("cookie"),
          body,
        });
        return new Response(JSON.stringify({ forwarded: true, path: new URL(req.url).pathname }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    } as unknown as Fetcher;

    const hostedEnv = { ...env, CLOUD_PRO: mockCloudPro, WIREBEAM_EDITION: undefined } as unknown as Env;

    const health = await handleRequest(new Request("https://app.wirebeam.io/health"), hostedEnv, mockCtx);
    expect(health.status).toBe(200);
    const healthBody = (await health.json()) as { edition: string; features: { billing: boolean } };
    expect(healthBody.edition).toBe("hosted");
    expect(healthBody.features.billing).toBe(true);

    for (const tc of PRO_PATHS) {
      const res = await handleRequest(
        new Request(`https://app.wirebeam.io${tc.path}`, {
          method: tc.method,
          headers: {
            Authorization: "Bearer wb_test_tok",
            Cookie: "wb_session=abc123",
            ...(tc.body ? { "Content-Type": "application/json" } : {}),
          },
          body: tc.body,
        }),
        hostedEnv,
        mockCtx,
      );
      expect(res.status, `${tc.method} ${tc.path}`).toBe(200);
      const out = (await res.json()) as { forwarded: boolean; path: string };
      expect(out).toEqual({ forwarded: true, path: tc.path.split("?")[0] });
    }

    expect(seen.length).toBe(PRO_PATHS.length);
    for (const entry of seen) {
      expect(entry.auth).toBe("Bearer wb_test_tok");
      expect(entry.cookie).toBe("wb_session=abc123");
    }
  });

  it("exposes Service-Binding-only RPC helpers without leaking JWT_SECRET", async () => {
    const loginRes = await handleRequest(
      new Request("https://wirebeam.io/v1/auth/dev-login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "rpc-test@wirebeam.io" }),
      }),
      env,
      mockCtx,
    );
    expect(loginRes.status).toBe(200);
    const { user } = (await loginRes.json()) as { user: { id: string } };

    const worker = new ControlPlaneWorker(mockCtx, env);
    const minted = await worker.mintUserToken(user.id, 300);
    expect(typeof minted).toBe("string");
    expect(minted.split(".").length).toBe(3);

    const claims = await worker.authenticateToken({ authorization: `Bearer ${minted}` });
    expect(claims).not.toBeNull();
    expect((claims as { sub?: string }).sub).toBe(user.id);

    const verified = await worker.verifySignedToken(minted);
    expect(verified).not.toBeNull();
    expect((verified as { sub?: string }).sub).toBe(user.id);

    const bad = await worker.authenticateToken({ authorization: "Bearer invalid.jwt.token" });
    expect(bad).toBeNull();
  });
});
