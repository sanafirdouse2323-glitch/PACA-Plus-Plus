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
REVOKE ALL ON paca_effect_receiver.documents FROM PUBLIC, paca_effect_receiver;
GRANT SELECT, UPDATE(state,revision)
ON paca_effect_receiver.documents TO paca_effect_receiver;
COMMIT;
