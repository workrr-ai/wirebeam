-- OIDC SSO Apps & Device-Tag Attestation (Sign in with Wirebeam)
-- Enables standard OpenID Connect login + continuous device posture checks
-- without managing external DNS or proxying application traffic.

CREATE TABLE IF NOT EXISTS oidc_signing_keys (
  kid TEXT PRIMARY KEY,
  alg TEXT NOT NULL DEFAULT 'ES256',
  public_jwk_json TEXT NOT NULL,
  private_jwk_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS oidc_apps (
  id TEXT PRIMARY KEY,
  network_id TEXT NOT NULL,
  name TEXT NOT NULL,
  client_id TEXT NOT NULL UNIQUE,
  client_secret_hash TEXT NOT NULL,
  redirect_uris_json TEXT NOT NULL DEFAULT '[]',
  policy_json TEXT NOT NULL,
  access_token_ttl_sec INTEGER NOT NULL DEFAULT 900,
  refresh_token_ttl_sec INTEGER NOT NULL DEFAULT 28800,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_oidc_apps_network ON oidc_apps(network_id);

CREATE TABLE IF NOT EXISTS oidc_auth_codes (
  code_hash TEXT PRIMARY KEY,
  app_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  email TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_oidc_auth_codes_expires ON oidc_auth_codes(expires_at);

CREATE TABLE IF NOT EXISTS oidc_tokens (
  id TEXT PRIMARY KEY,
  app_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  email TEXT NOT NULL,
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

CREATE INDEX IF NOT EXISTS idx_oidc_tokens_app_user ON oidc_tokens(app_id, user_id);
