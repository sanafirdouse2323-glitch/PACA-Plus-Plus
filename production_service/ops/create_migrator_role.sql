-- PACA++ PostgreSQL 18, DBA session only. This does not enable migration apply.
-- Connect to the correct production cluster using verify-full and psql -X.
-- Run with -f, never as a service startup hook. An existing login is not modified.
-- Supply a fresh password at the hidden prompts from an approved secret manager.
-- Store its connection string only as PACA_MIGRATOR_DATABASE_URL on the
-- migration runner. Never replace DATABASE_URL or PACA_RUNTIME_DATABASE_URL.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '15s';
SET LOCAL password_encryption = 'scram-sha-256';
DO $guard$
BEGIN
    IF current_database() <> 'railway' OR current_user <> 'postgres'
       OR session_user <> current_user OR pg_is_in_recovery()
       OR current_setting('server_version_num')::int / 10000 <> 18
       OR NOT EXISTS (SELECT FROM pg_stat_ssl WHERE pid = pg_backend_pid() AND ssl)
       OR NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'paca_runtime'
                      AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls)
       OR to_regclass('public.audit_events') IS NULL
       OR EXISTS (SELECT FROM pg_database WHERE NOT datistemplate
                  AND datname NOT IN ('postgres','railway')) THEN
        RAISE EXCEPTION 'Unexpected database, identity or transport';
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'paca_migrator') THEN
        RAISE EXCEPTION 'Existing identity must be audited separately';
    END IF;
END
$guard$;
CREATE ROLE paca_migrator LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS
    NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 1 PASSWORD NULL;
GRANT CONNECT ON DATABASE railway TO paca_migrator;
ALTER ROLE paca_migrator SET default_transaction_read_only = on;
ALTER ROLE paca_migrator SET search_path = pg_catalog;
-- Default read-only is a convenience. Check effective PUBLIC privileges too.
DO $audit$
DECLARE
    who oid := 'paca_migrator'::regrole;
BEGIN
    IF EXISTS (SELECT FROM pg_auth_members WHERE member = who OR roleid = who)
       OR EXISTS (SELECT FROM pg_database WHERE has_database_privilege(who,oid,'CREATE'))
       OR EXISTS (SELECT FROM pg_namespace WHERE nspname !~ '^pg_'
                  AND has_schema_privilege(who,oid,'CREATE'))
       OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                  WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                  AND c.relkind IN ('r','p','v','m','f')
                  AND (has_table_privilege(who,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                       OR has_any_column_privilege(who,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')))
       OR EXISTS (SELECT FROM pg_class WHERE CASE WHEN relkind='S'
                  THEN has_sequence_privilege(who,oid,'USAGE,SELECT,UPDATE') ELSE false END)
       OR EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                  WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
                  AND p.prosecdef AND has_function_privilege(who,p.oid,'EXECUTE')) THEN
        RAISE EXCEPTION 'Unexpected application access; review grants before proceeding';
    END IF;
END
$audit$;
\password paca_migrator
DO $check$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_authid WHERE rolname = 'paca_migrator'
                   AND rolpassword LIKE 'SCRAM-SHA-256$%') THEN
        RAISE EXCEPTION 'Missing SCRAM credential';
    END IF;
END
$check$;
COMMIT;
