-- Optional downstream database only. Provision the dedicated runtime role
-- separately; this migration must be executed by a distinct trusted owner.
BEGIN;
CREATE SCHEMA IF NOT EXISTS paca_effect_receiver;
DO $owner$
BEGIN
    IF current_user='paca_effect_receiver'
       OR pg_has_role('paca_effect_receiver', current_user, 'MEMBER')
       OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname='paca_effect_receiver'
                   AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication)) THEN
        RAISE EXCEPTION 'unsafe effect receiver role';
    END IF;
END;
$owner$;
ALTER SCHEMA paca_effect_receiver OWNER TO CURRENT_USER;
REVOKE ALL ON SCHEMA paca_effect_receiver FROM PUBLIC, paca_effect_receiver;
CREATE TABLE IF NOT EXISTS paca_effect_receiver.receipts (
    execution_id uuid PRIMARY KEY,
    tenant_id text NOT NULL,
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    status integer CHECK (status BETWEEN 200 AND 299),
    key_id text CHECK (key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    sealed_body bytea CHECK (octet_length(sealed_body) BETWEEN 28 AND 1000028),
    CHECK ((status IS NULL AND key_id IS NULL AND sealed_body IS NULL)
        OR (status IS NOT NULL AND key_id IS NOT NULL AND sealed_body IS NOT NULL))
);
-- Never silently accept an earlier plaintext reference schema.
DO $shape$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_attribute
                WHERE attrelid='paca_effect_receiver.receipts'::regclass
                  AND attname='body' AND NOT attisdropped) THEN
        RAISE EXCEPTION 'plaintext receipt migration requires controlled offline encryption';
    END IF;
END;
$shape$;
ALTER TABLE paca_effect_receiver.receipts OWNER TO CURRENT_USER;
CREATE OR REPLACE FUNCTION paca_effect_receiver.guard_receipt_update()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
    IF OLD.status IS NOT NULL OR NEW.status IS NULL
       OR NEW.execution_id IS DISTINCT FROM OLD.execution_id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.request_digest IS DISTINCT FROM OLD.request_digest THEN
        RAISE EXCEPTION 'immutable effect receipt' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$guard$;
ALTER FUNCTION paca_effect_receiver.guard_receipt_update() OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION paca_effect_receiver.guard_receipt_update() FROM PUBLIC, paca_effect_receiver;
DROP TRIGGER IF EXISTS receipt_update_guard ON paca_effect_receiver.receipts;
CREATE TRIGGER receipt_update_guard BEFORE UPDATE ON paca_effect_receiver.receipts
FOR EACH ROW EXECUTE FUNCTION paca_effect_receiver.guard_receipt_update();
REVOKE ALL ON paca_effect_receiver.receipts FROM PUBLIC, paca_effect_receiver;
GRANT USAGE ON SCHEMA paca_effect_receiver TO paca_effect_receiver;
GRANT SELECT, INSERT(execution_id,tenant_id,request_digest), UPDATE(status,key_id,sealed_body)
ON paca_effect_receiver.receipts TO paca_effect_receiver;
COMMIT;
