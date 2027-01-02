import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { pruneRetentionData } from "../src/index";

describe("D1 tiered retention pruner", () => {
  it("prunes magic_links >24h and telemetry by owner tier (30d free / 90d pro)", async () => {
    const now = Date.now();
    const day = 86_400_000;

    // Seed users, subscriptions, and networks
    await env.DB.batch([
      env.DB.prepare(
        "INSERT OR IGNORE INTO users (id, email, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
      ).bind("u_free", "ret-free@wirebeam.io", "Free", now, now),
      env.DB.prepare(
        "INSERT OR IGNORE INTO users (id, email, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
      ).bind("u_pro", "ret-pro@wirebeam.io", "Pro", now, now),
      env.DB.prepare(
        "INSERT OR IGNORE INTO subscriptions (user_id, tier, status, device_limit, user_limit, turn_quota_bytes, updated_at) VALUES (?, 'free', 'active', 0, 0, 5368709120, ?)",
      ).bind("u_free", now),
      env.DB.prepare(
        "INSERT OR IGNORE INTO subscriptions (user_id, tier, status, device_limit, user_limit, turn_quota_bytes, updated_at) VALUES (?, 'paid', 'active', 0, 0, 107374182400, ?)",
      ).bind("u_pro", now),
      env.DB.prepare(
        "INSERT OR IGNORE INTO networks (id, owner_user_id, name, dns_suffix, cidr_prefix, do_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      ).bind("net_free", "u_free", "free-net", "free-ret.wirebeam.io", "10.13.0.0/16", "do_free", now),
      env.DB.prepare(
        "INSERT OR IGNORE INTO networks (id, owner_user_id, name, dns_suffix, cidr_prefix, do_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      ).bind("net_pro", "u_pro", "pro-net", "pro-ret.wirebeam.io", "10.13.0.0/16", "do_pro", now),
      // magic links: one stale (2d), one fresh (1h)
      env.DB.prepare(
        "INSERT INTO magic_links (token_hash, email, expires_at, created_at) VALUES (?, ?, ?, ?)",
      ).bind("ml_old", "ret-free@wirebeam.io", now - day, now - 2 * day),
      env.DB.prepare(
        "INSERT INTO magic_links (token_hash, email, expires_at, created_at) VALUES (?, ?, ?, ?)",
      ).bind("ml_new", "ret-free@wirebeam.io", now + day, now - 3_600_000),
      // turn_byte_reports: free 35d (prune), free 10d (keep), pro 30d (keep), pro 100d (prune)
      env.DB.prepare(
        "INSERT INTO turn_byte_reports (id, user_id, network_id, node_id, tx_bytes, rx_bytes, month_key, created_at) VALUES (?, ?, ?, ?, 100, 100, '2026-12', ?)",
      ).bind("r_free_old", "u_free", "net_free", "n1", now - 35 * day),
      env.DB.prepare(
        "INSERT INTO turn_byte_reports (id, user_id, network_id, node_id, tx_bytes, rx_bytes, month_key, created_at) VALUES (?, ?, ?, ?, 100, 100, '2026-12', ?)",
      ).bind("r_free_new", "u_free", "net_free", "n1", now - 10 * day),
      env.DB.prepare(
        "INSERT INTO turn_byte_reports (id, user_id, network_id, node_id, tx_bytes, rx_bytes, month_key, created_at) VALUES (?, ?, ?, ?, 100, 100, '2026-12', ?)",
      ).bind("r_pro_mid", "u_pro", "net_pro", "n2", now - 30 * day),
      env.DB.prepare(
        "INSERT INTO turn_byte_reports (id, user_id, network_id, node_id, tx_bytes, rx_bytes, month_key, created_at) VALUES (?, ?, ?, ?, 100, 100, '2026-12', ?)",
      ).bind("r_pro_old", "u_pro", "net_pro", "n2", now - 100 * day),
    ]);

    const res = await pruneRetentionData(env.DB, now);
    expect(res.magic_links).toBeGreaterThanOrEqual(1);
    expect(res.turn_byte_reports).toBeGreaterThanOrEqual(2);

    const remainingReports = await env.DB.prepare(
      "SELECT id FROM turn_byte_reports WHERE id IN ('r_free_old', 'r_free_new', 'r_pro_mid', 'r_pro_old') ORDER BY id",
    ).all<{ id: string }>();
    expect(remainingReports.results.map((r) => r.id)).toEqual(["r_free_new", "r_pro_mid"]);

    const remainingLinks = await env.DB.prepare(
      "SELECT token_hash FROM magic_links WHERE token_hash IN ('ml_old', 'ml_new')",
    ).all<{ token_hash: string }>();
    expect(remainingLinks.results.map((r) => r.token_hash)).toEqual(["ml_new"]);
  });
});
