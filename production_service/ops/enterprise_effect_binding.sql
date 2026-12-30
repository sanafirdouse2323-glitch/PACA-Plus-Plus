-- Owner-only. Run via psql on the reviewed CUSTOMER database, after
-- effect_receiver_schema.sql and enable_effect_ha.sql. No tenant is inferred.
-- psql -v ON_ERROR_STOP=1 -v expected_database=... -v expected_tenant=... -f ...
BEGIN;
SELECT set_config('paca_effect_receiver.expected_database', :'expected_database', true),
       set_config('paca_effect_receiver.expected_tenant', :'expected_tenant', true);
DO $guard$
BEGIN
    IF current_database() <> current_setting('paca_effect_receiver.expected_database')
       OR current_setting('paca_effect_receiver.expected_tenant') !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$'
       OR current_user='paca_effect_receiver'
       OR pg_has_role('paca_effect_receiver', current_user, 'MEMBER') THEN
        RAISE EXCEPTION 'invalid enterprise receiver owner or identity';
    END IF;
END;
$guard$;
CREATE TABLE IF NOT EXISTS paca_effect_receiver.tenant_binding (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    tenant_id text NOT NULL UNIQUE CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$')
);
ALTER TABLE paca_effect_receiver.tenant_binding OWNER TO CURRENT_USER;
REVOKE ALL ON paca_effect_receiver.tenant_binding FROM PUBLIC, paca_effect_receiver;
INSERT INTO paca_effect_receiver.tenant_binding(singleton,tenant_id)
VALUES (true,current_setting('paca_effect_receiver.expected_tenant'))
ON CONFLICT (singleton) DO NOTHING;
DO $pin$
BEGIN
    IF (SELECT tenant_id FROM paca_effect_receiver.tenant_binding) IS DISTINCT FROM
       current_setting('paca_effect_receiver.expected_tenant') THEN
        RAISE EXCEPTION 'tenant binding is immutable; use a separate reviewed database';
    END IF;
END;
$pin$;
-- Protect existing and future receipt rows against cross-tenant substitution.
-- A pre-existing receipt of another tenant makes this migration fail atomically.
ALTER TABLE paca_effect_receiver.receipts DROP CONSTRAINT IF EXISTS enterprise_receipts_tenant_fk;
ALTER TABLE paca_effect_receiver.receipts ADD CONSTRAINT enterprise_receipts_tenant_fk
    FOREIGN KEY (tenant_id) REFERENCES paca_effect_receiver.tenant_binding(tenant_id)
    ON DELETE RESTRICT ON UPDATE RESTRICT;
GRANT SELECT(tenant_id) ON paca_effect_receiver.tenant_binding TO paca_effect_receiver;
COMMIT;
