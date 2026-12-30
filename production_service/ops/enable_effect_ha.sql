-- Optional HA upstream only; run in the dedicated paca_effects DB as owner,
-- after effect_receiver_schema.sql and the customer's transactional schema.
BEGIN;
DO $guard$
BEGIN
    IF current_database() <> 'paca_effects' OR current_user='paca_effect_receiver'
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='paca_effect_receiver'
                      AND rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb
                                               OR rolreplication OR rolbypassrls))
       OR EXISTS (SELECT 1 FROM pg_auth_members
                  WHERE member=(SELECT oid FROM pg_roles WHERE rolname='paca_effect_receiver')) THEN
        RAISE EXCEPTION 'unsafe upstream HA database or role';
    END IF;
END;
$guard$;
REVOKE CREATE, TEMPORARY ON DATABASE paca_effects FROM PUBLIC, paca_effect_receiver;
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
