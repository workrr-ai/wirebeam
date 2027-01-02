-- Mesh AI Binding: opt-in per-network prepaid credit wallet, top-ups, and hourly usage rollups.
-- All monetary amounts are stored as integer microcents (1 USD = 100_000_000 microcents).

CREATE TABLE IF NOT EXISTS network_ai_wallets (
  network_id TEXT PRIMARY KEY,
  mesh_ai_enabled INTEGER NOT NULL DEFAULT 0,
  balance_microcents INTEGER NOT NULL DEFAULT 0,
  terms_accepted_at INTEGER,
  terms_accepted_by TEXT,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS network_ai_topups (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  stripe_session_id TEXT UNIQUE,
  amount_microcents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'completed',
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_topups_network
  ON network_ai_topups (network_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ai_usage_rollup_hourly (
  bucket_hour INTEGER NOT NULL,
  network_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  tag TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL,
  workload TEXT NOT NULL DEFAULT '',
  requests INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0,
  rate_limited INTEGER NOT NULL DEFAULT 0,
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  cost_microcents INTEGER NOT NULL DEFAULT 0,
  total_ms INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket_hour, network_id, node_id, model, workload)
);

CREATE INDEX IF NOT EXISTS idx_ai_usage_net_hour
  ON ai_usage_rollup_hourly (network_id, bucket_hour DESC);
