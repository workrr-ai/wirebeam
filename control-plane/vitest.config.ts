import path from "node:path";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest(async () => ({
      wrangler: { configPath: "./wrangler.jsonc" },
      remoteBindings: false,
      miniflare: {
        bindings: {
          TEST_MIGRATIONS: await readD1Migrations(path.join(import.meta.dirname, "migrations")),
          APP_ENV: "development",
          PUBLIC_BASE_URL: "https://wirebeam.io",
          DNS_ROOT_DOMAIN: "wirebeam.io",
          TUNNEL_BASE_DOMAIN: "wirebeam.app",
          TUNNEL_BASE_DOMAINS: "wirebeam.app,wirebeam.dev",
          ALLOW_DEV_AUTH: "true",
          JWT_SECRET: "test-jwt-secret-key-for-vitest-min-32-chars",
          STRIPE_BILLING_MODE: "test",
          STRIPE_PRICE_PAID: "price_test_paid_monthly",
          STRIPE_SECRET_KEY: "sk_test_vitest_placeholder",
          STRIPE_WEBHOOK_SECRET: "whsec_test_vitest_secret",
          AI_GATEWAY_ID: "wirebeam-gateway",
          TURN_KEY_ID: "",
          TURN_API_TOKEN: "",
          TURNSTILE_SECRET_KEY: "",
        },
      },
    })),
  ],
  test: { setupFiles: ["./test/setup.ts"] },
});
