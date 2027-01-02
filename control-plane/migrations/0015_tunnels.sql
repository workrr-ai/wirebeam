CREATE TABLE IF NOT EXISTS tunnels (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL,
  slug TEXT NOT NULL,
  domain TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL DEFAULT '',
  target_host TEXT NOT NULL DEFAULT '127.0.0.1',
  target_port INTEGER NOT NULL,
  target_scheme TEXT NOT NULL DEFAULT 'http' CHECK (target_scheme IN ('http', 'https')),
  access_mode TEXT NOT NULL DEFAULT 'private' CHECK (access_mode IN ('private', 'public')),
  enabled INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(slug, domain)
);

CREATE INDEX IF NOT EXISTS idx_tunnels_network ON tunnels(network_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_node ON tunnels(network_id, node_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_slug_domain ON tunnels(slug, domain);
