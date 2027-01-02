-- Replace global UNIQUE constraint on networks.dns_suffix with per-owner
-- UNIQUE(owner_user_id, dns_suffix). BeamDNS resolves purely locally per
-- network Durable Object, so separate customers can reuse the same suffix
-- (e.g. glass.wirebeam.io, homelab.lan) while network UUIDs (networks.id)
-- remain globally unique for invites and routing.

PRAGMA defer_foreign_keys = ON;

CREATE TABLE _bk_oidc_tokens AS SELECT * FROM oidc_tokens;
CREATE TABLE _bk_oidc_auth_codes AS SELECT * FROM oidc_auth_codes;
CREATE TABLE _bk_oidc_apps AS SELECT * FROM oidc_apps;
CREATE TABLE _bk_tunnels AS SELECT * FROM tunnels;
CREATE TABLE _bk_network_invites AS SELECT * FROM network_invites;
CREATE TABLE _bk_anomaly_digests AS SELECT * FROM anomaly_digests;
CREATE TABLE _bk_audit_logs AS SELECT * FROM audit_logs;
CREATE TABLE _bk_auth_keys AS SELECT * FROM auth_keys;
CREATE TABLE _bk_network_members AS SELECT * FROM network_members;
CREATE TABLE _bk_networks AS SELECT * FROM networks;

DELETE FROM oidc_tokens;
DELETE FROM oidc_auth_codes;
DELETE FROM oidc_apps;
DELETE FROM tunnels;
DELETE FROM network_invites;
DELETE FROM anomaly_digests;
DELETE FROM audit_logs;
DELETE FROM auth_keys;
DELETE FROM network_members;
DELETE FROM networks;

CREATE TABLE networks_new (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  dns_suffix TEXT NOT NULL,
  cidr_prefix TEXT NOT NULL DEFAULT '10.13.0.0/16',
  do_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  magic_dns_enabled INTEGER NOT NULL DEFAULT 1,
  UNIQUE(owner_user_id, dns_suffix)
);

INSERT INTO networks_new (
  id, owner_user_id, name, dns_suffix, cidr_prefix, do_id, created_at, magic_dns_enabled
)
SELECT
  id, owner_user_id, name, dns_suffix, cidr_prefix, do_id, created_at, magic_dns_enabled
FROM _bk_networks;

DROP TABLE networks;
ALTER TABLE networks_new RENAME TO networks;

INSERT INTO network_members SELECT * FROM _bk_network_members;
INSERT INTO auth_keys SELECT * FROM _bk_auth_keys;
INSERT INTO audit_logs SELECT * FROM _bk_audit_logs;
INSERT INTO anomaly_digests SELECT * FROM _bk_anomaly_digests;
INSERT INTO network_invites SELECT * FROM _bk_network_invites;
INSERT INTO tunnels SELECT * FROM _bk_tunnels;
INSERT INTO oidc_apps SELECT * FROM _bk_oidc_apps;
INSERT INTO oidc_auth_codes SELECT * FROM _bk_oidc_auth_codes;
INSERT INTO oidc_tokens SELECT * FROM _bk_oidc_tokens;

DROP TABLE _bk_oidc_tokens;
DROP TABLE _bk_oidc_auth_codes;
DROP TABLE _bk_oidc_apps;
DROP TABLE _bk_tunnels;
DROP TABLE _bk_network_invites;
DROP TABLE _bk_anomaly_digests;
DROP TABLE _bk_audit_logs;
DROP TABLE _bk_auth_keys;
DROP TABLE _bk_network_members;
DROP TABLE _bk_networks;
