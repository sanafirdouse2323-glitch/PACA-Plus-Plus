-- Optional HA profile only. Run offline with the trusted migration owner and
-- PostgreSQL administrator before enabling PACA_GATEWAY_HA_ENABLED.
-- Never run as the runtime identity. No tenant data or keys in this table.
BEGIN;
DO $guard$
BEGIN
    IF current_user = 'paca_runtime' THEN
        RAISE EXCEPTION 'gateway HA setup requires a trusted administrator';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='paca_runtime'
               AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
       OR EXISTS (SELECT 1 FROM pg_auth_members
                  WHERE member=(SELECT oid FROM pg_roles WHERE rolname='paca_runtime')) THEN
        RAISE EXCEPTION 'gateway HA runtime role is elevated';
    END IF;
END;
$guard$;
DO $db$
BEGIN
    EXECUTE format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM PUBLIC, paca_runtime',
                   current_database());
END;
$db$;
CREATE TABLE IF NOT EXISTS paca_private.gateway_ha_barriers (
    slot integer PRIMARY KEY CHECK (slot BETWEEN 0 AND 127),
    pulse boolean NOT NULL DEFAULT false
);
ALTER TABLE paca_private.gateway_ha_barriers OWNER TO CURRENT_USER;
REVOKE ALL ON TABLE paca_private.gateway_ha_barriers FROM PUBLIC, paca_runtime;
INSERT INTO paca_private.gateway_ha_barriers(slot)
SELECT generate_series(0,127) ON CONFLICT DO NOTHING;

-- A fixed-size, sharded WAL barrier. No caller parameters, no unbounded table,
-- no access to tenant data. Every transaction touches exactly one slot.
CREATE OR REPLACE FUNCTION public.paca_ha_barrier()
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $barrier$
BEGIN
    UPDATE paca_private.gateway_ha_barriers
    SET pulse=NOT pulse
    WHERE slot=pg_catalog.pg_backend_pid() % 128;
    RETURN FOUND;
END;
$barrier$;
ALTER FUNCTION public.paca_ha_barrier() OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.paca_ha_barrier() FROM PUBLIC, paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_ha_barrier() TO paca_runtime;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO paca_runtime;
COMMIT;
