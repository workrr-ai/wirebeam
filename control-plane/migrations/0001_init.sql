CREATE TABLE users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE networks (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  dns_suffix TEXT NOT NULL UNIQUE,       -- e.g. "team.wirebeam.net"
  cidr_prefix TEXT NOT NULL DEFAULT '100.64.0.0/16',
  do_id TEXT NOT NULL,                   -- Durable Object name/ID
  created_at INTEGER NOT NULL
);

CREATE TABLE network_members (
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
  invited_by TEXT,
  joined_at INTEGER NOT NULL,
  PRIMARY KEY (network_id, user_id)
);

CREATE TABLE subscriptions (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  tier TEXT NOT NULL CHECK (tier IN ('free', 'paid')) DEFAULT 'free',
  stripe_customer_id TEXT UNIQUE,
  stripe_subscription_id TEXT UNIQUE,
  status TEXT NOT NULL DEFAULT 'active', -- active | past_due | canceled
  device_limit INTEGER NOT NULL DEFAULT 10,
  user_limit INTEGER NOT NULL DEFAULT 1,
  turn_quota_bytes INTEGER NOT NULL DEFAULT 5368709120, -- e.g. 5 GB/mo free
  current_period_end INTEGER,
  updated_at INTEGER NOT NULL
);

CREATE TABLE auth_keys (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  key_hash TEXT NOT NULL UNIQUE,         -- SHA-256 of raw bearer/CI key
  label TEXT NOT NULL,
  ephemeral INTEGER NOT NULL DEFAULT 0,  -- 1 = remove node when offline
  pre_approved INTEGER NOT NULL DEFAULT 1,
  tags_json TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER,
  used_count INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL
);

CREATE TABLE audit_logs (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  actor_user_id TEXT,
  actor_node_id TEXT,
  action TEXT NOT NULL,                  -- e.g. "node.approved", "rule.created"
  target_type TEXT,
  target_id TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);

CREATE INDEX idx_audit_network_time ON audit_logs(network_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_subscriptions_stripe_customer ON subscriptions(stripe_customer_id);
CREATE INDEX IF NOT EXISTS idx_subscriptions_stripe_sub ON subscriptions(stripe_subscription_id);
