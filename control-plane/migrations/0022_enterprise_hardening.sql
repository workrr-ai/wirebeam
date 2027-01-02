-- 0022_enterprise_hardening.sql
-- 1. Extend audit_logs with request context columns (actor_ip, user_agent, request_id, outcome)
--    and drop the ON DELETE CASCADE FK to networks(id) so audit history survives network
--    deletion and supports global auth events (network_id = '_auth').
-- 2. Make created_by / invited_by nullable with ON DELETE SET NULL on auth_keys,
--    network_invites, and tunnels so GDPR user erasure (DELETE /v1/me) preserves
--    shared network resources cleanly while removing user foreign-key references.
-- Note: Cloudflare D1 executes migrations with foreign keys enforced.

PRAGMA defer_foreign_keys = ON;

-- 1. Rebuild audit_logs with context columns and no cascading FK to networks.
CREATE TABLE audit_logs_new (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL,
  actor_user_id TEXT,
  actor_node_id TEXT,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  actor_ip TEXT,
  user_agent TEXT,
  request_id TEXT,
  outcome TEXT NOT NULL DEFAULT 'success',
  created_at INTEGER NOT NULL
);

INSERT INTO audit_logs_new (
  id, network_id, actor_user_id, actor_node_id, action, target_type, target_id,
  metadata_json, actor_ip, user_agent, request_id, outcome, created_at
)
SELECT
  id, network_id, actor_user_id, actor_node_id, action, target_type, target_id,
  metadata_json, NULL, NULL, NULL, 'success', created_at
FROM audit_logs;

DROP TABLE audit_logs;
ALTER TABLE audit_logs_new RENAME TO audit_logs;
CREATE INDEX idx_audit_network_time ON audit_logs(network_id, created_at DESC);

-- 2. Rebuild auth_keys with created_by ON DELETE SET NULL.
CREATE TABLE auth_keys_new (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  key_hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  ephemeral INTEGER NOT NULL DEFAULT 0,
  pre_approved INTEGER NOT NULL DEFAULT 1,
  tags_json TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER,
  used_count INTEGER NOT NULL DEFAULT 0,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  max_uses INTEGER,
  is_exit_node INTEGER NOT NULL DEFAULT 0
);

INSERT INTO auth_keys_new (
  id, network_id, key_hash, label, ephemeral, pre_approved, tags_json,
  expires_at, used_count, created_by, created_at, max_uses, is_exit_node
)
SELECT
  id, network_id, key_hash, label, ephemeral, pre_approved, tags_json,
  expires_at, used_count, created_by, created_at, max_uses, is_exit_node
FROM auth_keys;

DROP TABLE auth_keys;
ALTER TABLE auth_keys_new RENAME TO auth_keys;

-- 3. Rebuild network_invites with invited_by ON DELETE SET NULL.
CREATE TABLE network_invites_new (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  email TEXT,
  username TEXT,
  display_name TEXT,
  role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
  token_hash TEXT NOT NULL UNIQUE,
  invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  expires_at INTEGER NOT NULL,
  accepted_at INTEGER,
  created_at INTEGER NOT NULL,
  CHECK (email IS NOT NULL OR username IS NOT NULL)
);

INSERT INTO network_invites_new (
  id, network_id, email, username, display_name, role,
  token_hash, invited_by, expires_at, accepted_at, created_at
)
SELECT
  id, network_id, email, username, display_name, role,
  token_hash, invited_by, expires_at, accepted_at, created_at
FROM network_invites;

DROP TABLE network_invites;
ALTER TABLE network_invites_new RENAME TO network_invites;
CREATE INDEX IF NOT EXISTS idx_invites_network ON network_invites(network_id, created_at DESC);

-- 4. Rebuild tunnels with created_by ON DELETE SET NULL.
CREATE TABLE tunnels_new (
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
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  custom_hostname TEXT,
  cf_zone_id TEXT,
  cf_dns_record_id TEXT,
  cf_dns_target TEXT,
  cf_dns_status TEXT NOT NULL DEFAULT '',
  cf_dns_checked_at INTEGER,
  UNIQUE(slug, domain)
);

INSERT INTO tunnels_new (
  id, network_id, node_id, slug, domain, label, target_host, target_port,
  target_scheme, access_mode, enabled, created_by, created_at, updated_at,
  custom_hostname, cf_zone_id, cf_dns_record_id, cf_dns_target, cf_dns_status, cf_dns_checked_at
)
SELECT
  id, network_id, node_id, slug, domain, label, target_host, target_port,
  target_scheme, access_mode, enabled, created_by, created_at, updated_at,
  custom_hostname, cf_zone_id, cf_dns_record_id, cf_dns_target, cf_dns_status, cf_dns_checked_at
FROM tunnels;

DROP TABLE tunnels;
ALTER TABLE tunnels_new RENAME TO tunnels;
CREATE INDEX IF NOT EXISTS idx_tunnels_network ON tunnels(network_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_node ON tunnels(network_id, node_id);
CREATE INDEX IF NOT EXISTS idx_tunnels_slug_domain ON tunnels(slug, domain);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tunnels_custom_hostname
  ON tunnels(custom_hostname) WHERE custom_hostname IS NOT NULL AND custom_hostname != '';
