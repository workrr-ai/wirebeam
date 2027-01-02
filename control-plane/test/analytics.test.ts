import { env } from "cloudflare:test";
import { describe, expect, it, vi } from "vitest";
import { sanitizePath, sanitizeReferrerHost, sanitizeToken } from "../src/analytics";
import { handleRequest as app } from "../src/index";

describe("Zero-cookie Cloudflare analytics & CSP", () => {
  it("sanitizes paths, referrer hosts, and campaign tokens safely", () => {
    expect(sanitizePath("/vs/tailscale?utm_source=hn#pricing")).toBe("/vs/tailscale");
    expect(sanitizePath("docs")).toBe("/docs");
    expect(sanitizePath("")).toBe("/");
    expect(sanitizePath(`/${"a".repeat(120)}`).length).toBe(64);

    expect(sanitizeReferrerHost("https://news.ycombinator.com/item?id=123")).toBe("news.ycombinator.com");
    expect(sanitizeReferrerHost("https://wirebeam.io/docs")).toBe("");
    expect(sanitizeReferrerHost("https://app.wirebeam.io/")).toBe("");
    expect(sanitizeReferrerHost("javascript:alert(1)")).toBe("");
    expect(sanitizeReferrerHost("not-a-url")).toBe("");

    expect(sanitizeToken("hacker_news-2027")).toBe("hacker_news-2027");
    expect(sanitizeToken("bad value!")).toBe("");
    expect(sanitizeToken("x".repeat(60))).toBe("");
  });

  it("handles POST /v1/telemetry/pageview with 204, no-store, no cookies, and zero PII", async () => {
    const writeDataPoint = vi.fn();
    const testEnv = {
      ...env,
      ANALYTICS: { writeDataPoint },
    } as typeof env;

    const req = new Request("https://wirebeam.io/v1/telemetry/pageview", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "CF-Connecting-IP": "203.0.113.99",
        "User-Agent": "SecretBrowser/1.0",
      },
      body: JSON.stringify({
        path: "/vs/ngrok?secret=abc",
        referrer: "https://github.com/workrr-ai/wirebeam?tab=readme",
        utm_source: "github",
        ref: "launch-2027",
      }),
    });
    const res = await app(req, testEnv);
    expect(res.status).toBe(204);
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(res.headers.get("set-cookie")).toBeNull();
    expect(writeDataPoint).toHaveBeenCalledTimes(1);
    const callArg = writeDataPoint.mock.calls[0][0];
    expect(callArg.blobs[0]).toBe("web.pageview");
    expect(callArg.blobs[1]).toBe("wirebeam.io");
    expect(callArg.blobs[2]).toBe("/vs/ngrok");
    expect(callArg.blobs[4]).toBe("github.com");
    expect(callArg.blobs[5]).toBe("github");
    expect(callArg.blobs[6]).toBe("launch-2027");
    expect(JSON.stringify(callArg)).not.toContain("203.0.113.99");
    expect(JSON.stringify(callArg)).not.toContain("SecretBrowser");
    expect(JSON.stringify(callArg)).not.toContain("secret=abc");

    // Also succeeds cleanly without ANALYTICS binding.
    const noAnalyticsEnv = { ...env, ANALYTICS: undefined } as unknown as typeof env;
    const res2 = await app(
      new Request("https://wirebeam.io/v1/telemetry/pageview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: "/" }),
      }),
      noAnalyticsEnv,
    );
    expect(res2.status).toBe(204);
  });

  it("sets CSP on hosted responses to allow static.cloudflareinsights.com and drop agents.workrr.ai", async () => {
    const res = await app(new Request("https://wirebeam.io/health"), env);
    expect(res.status).toBe(200);
    const csp = res.headers.get("content-security-policy") ?? "";
    expect(csp).toContain("https://static.cloudflareinsights.com");
    expect(csp).not.toContain("https://agents.workrr.ai");
  });
});
