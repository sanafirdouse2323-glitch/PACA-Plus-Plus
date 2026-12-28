-- DBA only, once on a dedicated PACA++ PostgreSQL 18 cluster.
-- This role reads every tenant and database. Never grant it to an application.
-- Run with psql -X -v ON_ERROR_STOP=1. No existing role is modified.
-- The new login has no password. Use interactive psql \password paca_backup
-- over a verified admin connection, then store the URI only in the backup runner.
-- Test PACA_BACKUP_IDENTITY_AUDIT_ONLY=true before scheduling the new image.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
BEGIN
    IF current_setting('server_version_num')::integer < 180000 THEN
        RAISE EXCEPTION 'PostgreSQL 18 or later required';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_database WHERE NOT datistemplate
               AND datname NOT IN ('postgres', 'railway')) THEN
        RAISE EXCEPTION 'Unexpected database on backup cluster';
    END IF;
END $$;
CREATE ROLE paca_backup LOGIN INHERIT BYPASSRLS NOSUPERUSER NOCREATEDB
    NOCREATEROLE NOREPLICATION PASSWORD NULL;
GRANT pg_read_all_data TO paca_backup WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
COMMIT;
