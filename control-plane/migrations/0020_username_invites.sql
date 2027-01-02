-- Approach A: First-class username support with nullable email
-- Rebuilds users, network_invites, oidc_auth_codes, and oidc_tokens so email
-- can be NULL while username is a unique lowercase handle.
--
-- Cloudflare D1 runs migrations inside an implicit transaction with foreign keys
-- enforced (PRAGMA foreign_keys = OFF is ignored). Snapshot and clear all
-- referencing tables in reverse dependency order before DROP TABLE users so
-- SQLite's deferred FK violation counter remains 0 and no ON DELETE CASCADE
-- rows are lost, then restore everything in dependency order.

PRAGMA defer_foreign_keys = ON;

-- Snapshot all tables referencing users or networks
CREATE TABLE _bk_oidc_tokens AS SELECT * FROM oidc_tokens;
CREATE TABLE _bk_oidc_auth_codes AS SELECT * FROM oidc_auth_codes;
CREATE TABLE _bk_oidc_apps AS SELECT * FROM oidc_apps;
CREATE TABLE _bk_tunnels AS SELECT * FROM tunnels;
CREATE TABLE _bk_network_invites AS SELECT * FROM network_invites;
CREATE TABLE _bk_anomaly_digests AS SELECT * FROM anomaly_digests;
CREATE TABLE _bk_audit_logs AS SELECT * FROM audit_logs;
CREATE TABLE _bk_auth_keys AS SELECT * FROM auth_keys;
CREATE TABLE _bk_network_members AS SELECT * FROM network_members;
CREATE TABLE _bk_subscriptions AS SELECT * FROM subscriptions;
CREATE TABLE _bk_networks AS SELECT * FROM networks;

-- Clear referencing rows in reverse dependency order
DELETE FROM oidc_tokens;
DELETE FROM oidc_auth_codes;
DELETE FROM oidc_apps;
DELETE FROM tunnels;
DELETE FROM network_invites;
DELETE FROM anomaly_digests;
DELETE FROM audit_logs;
DELETE FROM auth_keys;
DELETE FROM network_members;
DELETE FROM subscriptions;
DELETE FROM networks;

-- 1. Rebuild users with nullable email and unique username
CREATE TABLE users_new (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE,
  username TEXT UNIQUE,
  display_name TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  token_version INTEGER NOT NULL DEFAULT 1,
  timezone TEXT NOT NULL DEFAULT 'local',
  onboarding_completed_at INTEGER,
  onboarding_goals_json TEXT NOT NULL DEFAULT '[]',
  CHECK (email IS NOT NULL OR username IS NOT NULL)
);

INSERT INTO users_new (
  id, email, username, display_name, created_at, updated_at,
  token_version, timezone, onboarding_completed_at, onboarding_goals_json
)
SELECT
  id, email, NULL, display_name, created_at, updated_at,
  token_version, timezone, onboarding_completed_at, onboarding_goals_json
FROM users;

DROP TABLE users;
ALTER TABLE users_new RENAME TO users;

-- 2. Rebuild network_invites with nullable email, username, display_name
CREATE TABLE network_invites_new (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
  email TEXT,
  username TEXT,
  display_name TEXT,
  role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
  token_hash TEXT NOT NULL UNIQUE,
  invited_by TEXT NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL,
  accepted_at INTEGER,
  created_at INTEGER NOT NULL,
  CHECK (email IS NOT NULL OR username IS NOT NULL)
);

DROP TABLE network_invites;
ALTER TABLE network_invites_new RENAME TO network_invites;
CREATE INDEX IF NOT EXISTS idx_invites_network ON network_invites(network_id, created_at DESC);

-- 3. Rebuild oidc_auth_codes with nullable email and username
CREATE TABLE oidc_auth_codes_new (
  code_hash TEXT PRIMARY KEY,
  app_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  email TEXT,
  username TEXT,
  node_id TEXT,
  device_name TEXT,
  device_tags_json TEXT NOT NULL DEFAULT '[]',
  device_required INTEGER NOT NULL DEFAULT 0,
  redirect_uri TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'openid email profile',
  nonce TEXT,
  code_challenge TEXT,
  code_challenge_method TEXT,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (app_id) REFERENCES oidc_apps(id) ON DELETE CASCADE
);

DROP TABLE oidc_auth_codes;
ALTER TABLE oidc_auth_codes_new RENAME TO oidc_auth_codes;
CREATE INDEX IF NOT EXISTS idx_oidc_auth_codes_expires ON oidc_auth_codes(expires_at);

-- 4. Rebuild oidc_tokens with nullable email and username
CREATE TABLE oidc_tokens_new (
  id TEXT PRIMARY KEY,
  app_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  email TEXT,
  username TEXT,
  node_id TEXT,
  device_name TEXT,
  device_tags_json TEXT NOT NULL DEFAULT '[]',
  device_required INTEGER NOT NULL DEFAULT 0,
  access_token_hash TEXT NOT NULL UNIQUE,
  refresh_token_hash TEXT UNIQUE,
  scope TEXT NOT NULL DEFAULT 'openid email profile',
  access_expires_at INTEGER NOT NULL,
  refresh_expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (app_id) REFERENCES oidc_apps(id) ON DELETE CASCADE
);

DROP TABLE oidc_tokens;
ALTER TABLE oidc_tokens_new RENAME TO oidc_tokens;
CREATE INDEX IF NOT EXISTS idx_oidc_tokens_app_user ON oidc_tokens(app_id, user_id);

-- Restore all snapshotted tables in dependency order
INSERT INTO networks SELECT * FROM _bk_networks;
INSERT INTO subscriptions SELECT * FROM _bk_subscriptions;
INSERT INTO network_members SELECT * FROM _bk_network_members;
INSERT INTO auth_keys SELECT * FROM _bk_auth_keys;
INSERT INTO audit_logs SELECT * FROM _bk_audit_logs;
INSERT INTO anomaly_digests SELECT * FROM _bk_anomaly_digests;
INSERT INTO network_invites (
  id, network_id, email, username, display_name, role,
  token_hash, invited_by, expires_at, accepted_at, created_at
)
SELECT
  id, network_id, email, NULL, NULL, role,
  token_hash, invited_by, expires_at, accepted_at, created_at
FROM _bk_network_invites;
INSERT INTO tunnels SELECT * FROM _bk_tunnels;
INSERT INTO oidc_apps SELECT * FROM _bk_oidc_apps;
INSERT INTO oidc_auth_codes (
  code_hash, app_id, network_id, user_id, email, username, node_id, device_name,
  device_tags_json, device_required, redirect_uri, scope, nonce,
  code_challenge, code_challenge_method, expires_at, consumed_at, created_at
)
SELECT
  code_hash, app_id, network_id, user_id, email, NULL, node_id, device_name,
  device_tags_json, device_required, redirect_uri, scope, nonce,
  code_challenge, code_challenge_method, expires_at, consumed_at, created_at
FROM _bk_oidc_auth_codes;
INSERT INTO oidc_tokens (
  id, app_id, network_id, user_id, email, username, node_id, device_name,
  device_tags_json, device_required, access_token_hash, refresh_token_hash,
  scope, access_expires_at, refresh_expires_at, revoked_at, created_at
)
SELECT
  id, app_id, network_id, user_id, email, NULL, node_id, device_name,
  device_tags_json, device_required, access_token_hash, refresh_token_hash,
  scope, access_expires_at, refresh_expires_at, revoked_at, created_at
FROM _bk_oidc_tokens;

-- Clean up backup tables
DROP TABLE _bk_oidc_tokens;
DROP TABLE _bk_oidc_auth_codes;
DROP TABLE _bk_oidc_apps;
DROP TABLE _bk_tunnels;
DROP TABLE _bk_network_invites;
DROP TABLE _bk_anomaly_digests;
DROP TABLE _bk_audit_logs;
DROP TABLE _bk_auth_keys;
DROP TABLE _bk_network_members;
DROP TABLE _bk_subscriptions;
DROP TABLE _bk_networks;
