-- Run as the downstream owner after effect_receiver_schema.sql. For enterprise
-- applications use psql -v expected_database=reviewed_database; never guess.
-- The default preserves the dedicated synthetic receiver installation.
\if :{?expected_database}
\else
\set expected_database paca_effects
\endif
BEGIN;
SELECT set_config('paca_effect_receiver.expected_database', :'expected_database', true);
DO $guard$
BEGIN
    IF current_database() <> current_setting('paca_effect_receiver.expected_database')
       OR current_user='paca_effect_receiver'
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='paca_effect_receiver'
                      AND rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb
                                               OR rolreplication OR rolbypassrls))
       OR EXISTS (SELECT 1 FROM pg_auth_members
                  WHERE member=(SELECT oid FROM pg_roles WHERE rolname='paca_effect_receiver')) THEN
        RAISE EXCEPTION 'unsafe upstream HA database or role';
    END IF;
    -- The owner must review impact on all other application users before
    -- revoking PUBLIC privileges; restore necessary narrow explicit grants.
    EXECUTE format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM PUBLIC, paca_effect_receiver',
                   current_database());
END;
$guard$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC, paca_effect_receiver;
CREATE SCHEMA IF NOT EXISTS paca_effect_ha;
ALTER SCHEMA paca_effect_ha OWNER TO CURRENT_USER;
REVOKE ALL ON SCHEMA paca_effect_ha FROM PUBLIC, paca_effect_receiver;
CREATE TABLE IF NOT EXISTS paca_effect_ha.barriers (
    slot integer PRIMARY KEY CHECK (slot BETWEEN 0 AND 127),
    pulse boolean NOT NULL DEFAULT false
);
ALTER TABLE paca_effect_ha.barriers OWNER TO CURRENT_USER;
REVOKE ALL ON TABLE paca_effect_ha.barriers FROM PUBLIC, paca_effect_receiver;
INSERT INTO paca_effect_ha.barriers(slot)
SELECT generate_series(0,127) ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION public.paca_ha_barrier()
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $barrier$
BEGIN
    UPDATE paca_effect_ha.barriers SET pulse=NOT pulse
    WHERE slot=pg_catalog.pg_backend_pid() % 128;
    RETURN FOUND;
END;
$barrier$;
ALTER FUNCTION public.paca_ha_barrier() OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.paca_ha_barrier() FROM PUBLIC, paca_effect_receiver;
GRANT EXECUTE ON FUNCTION public.paca_ha_barrier() TO paca_effect_receiver;
GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO paca_effect_receiver;
COMMIT;
