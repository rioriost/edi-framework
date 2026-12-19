-- One writer-wide sample. Set run_id and writer_id with psql -v.
\set ON_ERROR_STOP on
BEGIN READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL statement_timeout = '5s';

WITH insertion AS MATERIALIZED (
    SELECT CASE WHEN NOT pg_is_in_recovery() THEN pg_current_wal_insert_lsn() END AS wal_lsn
)
SELECT jsonb_build_object(
    'run_id', :'run_id',
    'writer_id', :'writer_id',
    'sampled_unix_us', floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint,
    'postmaster_started_unix_us', floor(extract(epoch FROM pg_postmaster_start_time()) * 1000000)::bigint,
    'stats_reset_unix_us', floor(extract(epoch FROM stats_reset) * 1000000)::bigint,
    'in_recovery', wal_lsn IS NULL,
    'wal_lsn', wal_lsn,
    'wal_timeline', CASE WHEN wal_lsn IS NOT NULL THEN left(pg_walfile_name(wal_lsn), 8) END,
    'wal_bytes', wal_bytes,
    'wal_records', wal_records,
    'wal_fpi', wal_fpi
)
FROM pg_stat_wal CROSS JOIN insertion;
COMMIT;
