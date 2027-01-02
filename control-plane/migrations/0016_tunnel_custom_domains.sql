ALTER TABLE tunnels ADD COLUMN custom_hostname TEXT;
ALTER TABLE tunnels ADD COLUMN cf_zone_id TEXT;
ALTER TABLE tunnels ADD COLUMN cf_dns_record_id TEXT;
ALTER TABLE tunnels ADD COLUMN cf_dns_target TEXT;
ALTER TABLE tunnels ADD COLUMN cf_dns_status TEXT NOT NULL DEFAULT '';
ALTER TABLE tunnels ADD COLUMN cf_dns_checked_at INTEGER;

CREATE UNIQUE INDEX IF NOT EXISTS idx_tunnels_custom_hostname
  ON tunnels(custom_hostname) WHERE custom_hostname IS NOT NULL AND custom_hostname != '';
