-- 0023_perf_indexes.sql
-- 1. Add missing secondary indexes for hot TURN, network listing, auth-key, invite,
--    magic-link, webhook, and retention-pruning queries.
-- 2. Drop redundant idx_tunnels_slug_domain (already covered by UNIQUE(slug, domain)).
-- 3. Add deterministic atomic CIDR allocation tables and backfill from existing networks.
-- 4. Seed global monthly TURN usage rollup rows (user_id = '__global__').

CREATE INDEX IF NOT EXISTS idx_turn_usage_month ON turn_usage(month_key);
CREATE INDEX IF NOT EXISTS idx_network_members_user ON network_members(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_keys_network ON auth_keys(network_id);
CREATE INDEX IF NOT EXISTS idx_auth_keys_expires ON auth_keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_magic_links_created ON magic_links(created_at);
CREATE INDEX IF NOT EXISTS idx_turn_byte_reports_created ON turn_byte_reports(created_at);
CREATE INDEX IF NOT EXISTS idx_turn_byte_reports_network ON turn_byte_reports(network_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_anomaly_digests_created ON anomaly_digests(created_at);
CREATE INDEX IF NOT EXISTS idx_stripe_webhook_events_processed ON stripe_webhook_events(processed_at);
CREATE INDEX IF NOT EXISTS idx_network_invites_expires ON network_invites(expires_at);

DROP INDEX IF EXISTS idx_tunnels_slug_domain;

CREATE TABLE IF NOT EXISTS cidr_allocations (
  cidr_prefix TEXT PRIMARY KEY,
  network_id TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cidr_counter (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  next_index INTEGER NOT NULL
);

INSERT OR IGNORE INTO cidr_allocations (cidr_prefix, network_id, created_at)
SELECT cidr_prefix, id, created_at FROM networks;

-- Backfill monotonic index past all existing 10.13.x.0/24 (0..255) and 100.y.z.0/24 (256..16639) subnets.
-- Note: 100.64.0.0/16 legacy default overlaps 100.64.1..255.0/24 (indices 256..510), so bump past 511 if present.
INSERT INTO cidr_counter (id, next_index)
VALUES (
  1,
  COALESCE(
    (
      SELECT MAX(
        CASE
          WHEN cidr_prefix = '100.64.0.0/16' THEN 512
          WHEN cidr_prefix GLOB '10.13.[0-9]*.0/24' THEN
            CAST(SUBSTR(cidr_prefix, 7, INSTR(SUBSTR(cidr_prefix, 7), '.') - 1) AS INTEGER) + 1
          WHEN cidr_prefix GLOB '100.[0-9]*.[0-9]*.0/24' THEN
            256
            + (CAST(SUBSTR(cidr_prefix, 5, INSTR(SUBSTR(cidr_prefix, 5), '.') - 1) AS INTEGER) - 64) * 256
            + CAST(
                SUBSTR(
                  cidr_prefix,
                  5 + INSTR(SUBSTR(cidr_prefix, 5), '.'),
                  INSTR(SUBSTR(cidr_prefix, 5 + INSTR(SUBSTR(cidr_prefix, 5), '.')), '.') - 1
                ) AS INTEGER
              )
          ELSE 0
        END
      )
      FROM networks
    ),
    0
  )
)
ON CONFLICT(id) DO NOTHING;

-- Seed atomic global monthly TURN counter rows for any existing usage months.
INSERT OR REPLACE INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at)
SELECT
  '__global__',
  month_key,
  COALESCE(SUM(credentials_issued), 0),
  COALESCE(SUM(estimated_bytes), 0),
  COALESCE(MAX(updated_at), 0)
FROM turn_usage
WHERE user_id != '__global__'
GROUP BY month_key;
