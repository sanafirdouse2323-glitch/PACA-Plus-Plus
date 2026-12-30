-- Synthetic upstream only. Run as the isolated database owner after
-- effect_receiver_schema.sql, never as the runtime or on a live customer DB.
BEGIN;
CREATE TABLE paca_effect_receiver.documents (
    tenant_id text NOT NULL,
    resource_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('pending', 'reviewed')),
    revision integer NOT NULL CHECK (revision IN (0, 1)),
    PRIMARY KEY (tenant_id, resource_id),
    CHECK ((state='pending' AND revision=0) OR (state='reviewed' AND revision=1))
);
-- The runtime may make only a forward transition; CHECK constraints alone
-- would permit a reviewed document to be reset to pending.
CREATE FUNCTION paca_effect_receiver.guard_document_transition()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
    IF OLD.state <> 'pending' OR OLD.revision <> 0
       OR NEW.state <> 'reviewed' OR NEW.revision <> 1
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.resource_id IS DISTINCT FROM OLD.resource_id THEN
        RAISE EXCEPTION 'invalid document transition' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END;
$guard$;
REVOKE ALL ON FUNCTION paca_effect_receiver.guard_document_transition()
FROM PUBLIC, paca_effect_receiver;
CREATE TRIGGER document_transition_guard BEFORE UPDATE ON paca_effect_receiver.documents
FOR EACH ROW EXECUTE FUNCTION paca_effect_receiver.guard_document_transition();
REVOKE ALL ON paca_effect_receiver.documents FROM PUBLIC, paca_effect_receiver;
GRANT SELECT, UPDATE(state,revision)
ON paca_effect_receiver.documents TO paca_effect_receiver;
COMMIT;
