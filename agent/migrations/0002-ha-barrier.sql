-- Optional automatic HA only. Run separately in the state and ledger DBs
-- as their trusted owners, with psql -v runtime_role=<exact runtime role>.
\set ON_ERROR_STOP on
BEGIN;
SELECT (current_user <> :'runtime_role'
        AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=:'runtime_role'
                    AND rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb
                                             OR rolreplication OR rolbypassrls))
        AND NOT EXISTS (SELECT 1 FROM pg_auth_members
                        WHERE member=(SELECT oid FROM pg_roles WHERE rolname=:'runtime_role'))) AS safe_role
\gset
\if :safe_role
\else
DO $$ BEGIN RAISE EXCEPTION 'unsafe HA runtime role'; END $$;
\endif
SELECT format('REVOKE CREATE,TEMPORARY ON DATABASE %I FROM PUBLIC,%I',
              current_database(), :'runtime_role') \gexec
REVOKE CREATE ON SCHEMA public FROM PUBLIC, :"runtime_role";
CREATE SCHEMA IF NOT EXISTS paca_data_ha;
ALTER SCHEMA paca_data_ha OWNER TO CURRENT_USER;
REVOKE ALL ON SCHEMA paca_data_ha FROM PUBLIC, :"runtime_role";
CREATE TABLE IF NOT EXISTS paca_data_ha.barriers (
    slot integer PRIMARY KEY CHECK (slot BETWEEN 0 AND 127),
    pulse boolean NOT NULL DEFAULT false
);
ALTER TABLE paca_data_ha.barriers OWNER TO CURRENT_USER;
REVOKE ALL ON TABLE paca_data_ha.barriers FROM PUBLIC, :"runtime_role";
INSERT INTO paca_data_ha.barriers(slot)
SELECT generate_series(0,127) ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.paca_data_ha_barrier()
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $barrier$
BEGIN
    UPDATE paca_data_ha.barriers SET pulse=NOT pulse
    WHERE slot=pg_catalog.pg_backend_pid() % 128;
    RETURN FOUND;
END;
$barrier$;
ALTER FUNCTION public.paca_data_ha_barrier() OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.paca_data_ha_barrier() FROM PUBLIC, :"runtime_role";
GRANT EXECUTE ON FUNCTION public.paca_data_ha_barrier() TO :"runtime_role";
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO :"runtime_role";
COMMIT;
