-- 0024_fleet.sql
-- Expand subscriptions.tier CHECK constraint to allow 'fleet' and 'enterprise'.
-- Paywalled Fleet tables live in private wirebeam-cloud migrations.

PRAGMA defer_foreign_keys = ON;

CREATE TABLE subscriptions_new (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  tier TEXT NOT NULL CHECK (tier IN ('free', 'paid', 'fleet', 'enterprise')) DEFAULT 'free',
  stripe_customer_id TEXT UNIQUE,
  stripe_subscription_id TEXT UNIQUE,
  status TEXT NOT NULL DEFAULT 'active',
  device_limit INTEGER NOT NULL DEFAULT 0,
  user_limit INTEGER NOT NULL DEFAULT 0,
  turn_quota_bytes INTEGER NOT NULL DEFAULT 5368709120,
  current_period_end INTEGER,
  updated_at INTEGER NOT NULL
);

INSERT INTO subscriptions_new (
  user_id, tier, stripe_customer_id, stripe_subscription_id, status,
  device_limit, user_limit, turn_quota_bytes, current_period_end, updated_at
)
SELECT
  user_id, tier, stripe_customer_id, stripe_subscription_id, status,
  device_limit, user_limit, turn_quota_bytes, current_period_end, updated_at
FROM subscriptions;

DROP TABLE subscriptions;
ALTER TABLE subscriptions_new RENAME TO subscriptions;
CREATE INDEX IF NOT EXISTS idx_subscriptions_stripe_customer ON subscriptions(stripe_customer_id);
CREATE INDEX IF NOT EXISTS idx_subscriptions_stripe_sub ON subscriptions(stripe_subscription_id);
