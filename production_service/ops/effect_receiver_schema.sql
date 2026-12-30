-- Apply separately on a trusted downstream effect database, not gateway state.
-- Provision the unprivileged paca_effect_receiver role first; owner must differ.
BEGIN;
CREATE SCHEMA IF NOT EXISTS paca_effect_receiver;
REVOKE ALL ON SCHEMA paca_effect_receiver FROM PUBLIC;
CREATE TABLE IF NOT EXISTS paca_effect_receiver.receipts (
    execution_id uuid PRIMARY KEY,
    tenant_id text NOT NULL,
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    status integer CHECK (status BETWEEN 200 AND 299),
    body bytea CHECK (octet_length(body) <= 1000000),
    CHECK ((status IS NULL) = (body IS NULL))
);
REVOKE ALL ON paca_effect_receiver.receipts FROM PUBLIC;
GRANT USAGE ON SCHEMA paca_effect_receiver TO paca_effect_receiver;
GRANT SELECT, INSERT, UPDATE(status,body) ON paca_effect_receiver.receipts TO paca_effect_receiver;
COMMIT;
