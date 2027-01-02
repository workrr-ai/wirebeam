-- 0025_cidr_counter_fix.sql
-- Fix cidr_counter backfill after 0023_perf_indexes.sql:
-- 1. Account for the default '10.13.0.0/16' network (and general 10.13.x.0/16..24 subnets)
--    which previously fell into ELSE 0 and caused overlapping 10.13.0.0/24 allocations.
-- 2. Constrain 100.y.z.0/16..24 backfill to valid CGNAT octets (y BETWEEN 64 AND 127, z BETWEEN 0 AND 255)
--    and avoid off-by-one/non-digit GLOB matches.
-- 3. Never decrease an existing cidr_counter.next_index; ensure cidr_allocations stays populated.

INSERT OR IGNORE INTO cidr_allocations (cidr_prefix, network_id, created_at)
SELECT cidr_prefix, id, created_at FROM networks;

INSERT OR IGNORE INTO cidr_counter (id, next_index) VALUES (1, 0);

UPDATE cidr_counter
SET next_index = MAX(
  next_index,
  COALESCE(
    (
      SELECT MAX(
        CASE
          WHEN cidr_prefix = '10.13.0.0/16' THEN 256
          WHEN cidr_prefix = '100.64.0.0/16' THEN 512
          WHEN (
            cidr_prefix GLOB '10.13.[0-9]*.0/[12][0-9]'
            AND cidr_prefix NOT GLOB '10.13.*[^0-9]*.0/*'
            AND CAST(SUBSTR(cidr_prefix, 7, INSTR(SUBSTR(cidr_prefix, 7), '.') - 1) AS INTEGER) BETWEEN 0 AND 255
            AND CAST(SUBSTR(cidr_prefix, INSTR(cidr_prefix, '/') + 1) AS INTEGER) BETWEEN 16 AND 24
          ) THEN
            MIN(
              256,
              CAST(SUBSTR(cidr_prefix, 7, INSTR(SUBSTR(cidr_prefix, 7), '.') - 1) AS INTEGER)
              + CASE CAST(SUBSTR(cidr_prefix, INSTR(cidr_prefix, '/') + 1) AS INTEGER)
                  WHEN 16 THEN 256
                  WHEN 17 THEN 128
                  WHEN 18 THEN 64
                  WHEN 19 THEN 32
                  WHEN 20 THEN 16
                  WHEN 21 THEN 8
                  WHEN 22 THEN 4
                  WHEN 23 THEN 2
                  ELSE 1
                END
            )
          WHEN (
            cidr_prefix GLOB '100.[0-9]*.[0-9]*.0/[12][0-9]'
            AND cidr_prefix NOT GLOB '100.*[^0-9.]*.0/*'
            AND CAST(SUBSTR(cidr_prefix, 5, INSTR(SUBSTR(cidr_prefix, 5), '.') - 1) AS INTEGER) BETWEEN 64 AND 127
            AND CAST(
              SUBSTR(
                SUBSTR(cidr_prefix, 5 + INSTR(SUBSTR(cidr_prefix, 5), '.')),
                1,
                INSTR(SUBSTR(cidr_prefix, 5 + INSTR(SUBSTR(cidr_prefix, 5), '.')), '.') - 1
              ) AS INTEGER
            ) BETWEEN 0 AND 255
            AND CAST(SUBSTR(cidr_prefix, INSTR(cidr_prefix, '/') + 1) AS INTEGER) BETWEEN 16 AND 24
          ) THEN
            MIN(
              16639,
              255
              + (CAST(SUBSTR(cidr_prefix, 5, INSTR(SUBSTR(cidr_prefix, 5), '.') - 1) AS INTEGER) - 64) * 256
              + CAST(
                  SUBSTR(
                    SUBSTR(cidr_prefix, 5 + INSTR(SUBSTR(cidr_prefix, 5), '.')),
                    1,
                    INSTR(SUBSTR(cidr_prefix, 5 + INSTR(SUBSTR(cidr_prefix, 5), '.')), '.') - 1
                  ) AS INTEGER
                )
              + CASE CAST(SUBSTR(cidr_prefix, INSTR(cidr_prefix, '/') + 1) AS INTEGER)
                  WHEN 16 THEN 256
                  WHEN 17 THEN 128
                  WHEN 18 THEN 64
                  WHEN 19 THEN 32
                  WHEN 20 THEN 16
                  WHEN 21 THEN 8
                  WHEN 22 THEN 4
                  WHEN 23 THEN 2
                  ELSE 1
                END
            )
          ELSE 0
        END
      )
      FROM networks
    ),
    0
  )
)
WHERE id = 1;
