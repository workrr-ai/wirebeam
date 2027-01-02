CREATE TABLE IF NOT EXISTS network_invites (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
  token_hash TEXT NOT NULL UNIQUE,
  invited_by TEXT NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL,
  accepted_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_invites_network ON network_invites(network_id, created_at DESC);

CREATE TABLE IF NOT EXISTS turn_byte_reports (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  month_key TEXT NOT NULL,
  tx_bytes INTEGER NOT NULL,
  rx_bytes INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_turn_reports_user_month ON turn_byte_reports(user_id, month_key);
