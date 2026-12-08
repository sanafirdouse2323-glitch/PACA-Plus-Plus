-- Encrypted evidence artifact storage for the bounded PACA++ prototype.
-- The API encrypts bytes with AES-256-GCM before they reach PostgreSQL.
-- No URL fetching, external connector trust or source-system authenticity is implied.
BEGIN;
DO $paca_migration_guard$
BEGIN
    IF current_user = 'paca_runtime' THEN
        RAISE EXCEPTION 'evidence_vault.sql must run as a trusted database administrator';
    END IF;
END
$paca_migration_guard$;

CREATE TABLE IF NOT EXISTS public.ai_risk_mitigation_evidence_blobs (
    tenant_id TEXT NOT NULL,
    risk_id UUID NOT NULL,
    mitigation_id UUID NOT NULL,
    evidence_id UUID NOT NULL,
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    content_type TEXT NOT NULL CHECK (content_type IN (
        'application/pdf', 'application/json', 'text/plain',
        'image/png', 'application/octet-stream'
    )),
    content_length INTEGER NOT NULL CHECK (content_length BETWEEN 1 AND 1048576),
    encryption_key_id TEXT NOT NULL CHECK (encryption_key_id = btrim(encryption_key_id) AND length(encryption_key_id) BETWEEN 1 AND 64),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 17 AND 1048592),
    uploaded_by TEXT NOT NULL CHECK (uploaded_by = btrim(uploaded_by) AND length(uploaded_by) BETWEEN 1 AND 256),
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, risk_id, mitigation_id, evidence_id),
    FOREIGN KEY (tenant_id, risk_id, mitigation_id, evidence_id)
        REFERENCES public.ai_risk_mitigation_evidence (tenant_id, risk_id, mitigation_id, evidence_id)
);

ALTER TABLE public.ai_risk_mitigation_evidence_blobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_mitigation_evidence_blobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_risk_mitigation_evidence_blobs_tenant_isolation
    ON public.ai_risk_mitigation_evidence_blobs;
CREATE POLICY ai_risk_mitigation_evidence_blobs_tenant_isolation
    ON public.ai_risk_mitigation_evidence_blobs
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_reject_ai_risk_mitigation_evidence_blob_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_evidence_blob_guard$
BEGIN
    RAISE EXCEPTION 'stored evidence artifacts are immutable' USING ERRCODE = '42501';
END;
$paca_evidence_blob_guard$;

DROP TRIGGER IF EXISTS ai_risk_mitigation_evidence_blobs_no_mutation
    ON public.ai_risk_mitigation_evidence_blobs;
CREATE TRIGGER ai_risk_mitigation_evidence_blobs_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_risk_mitigation_evidence_blobs
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_risk_mitigation_evidence_blob_mutation();

CREATE OR REPLACE FUNCTION public.paca_store_ai_risk_mitigation_evidence_blob(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_risk_id UUID,
    p_mitigation_id UUID,
    p_evidence_id UUID,
    p_sha256 TEXT,
    p_content_type TEXT,
    p_content_length INTEGER,
    p_encryption_key_id TEXT,
    p_nonce BYTEA,
    p_ciphertext BYTEA
)
RETURNS SETOF public.ai_risk_mitigation_evidence_blobs
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_store_evidence_blob$
DECLARE
    evidence_row public.ai_risk_mitigation_evidence%ROWTYPE;
    blob_row public.ai_risk_mitigation_evidence_blobs%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'evidence artifact identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_risk_id IS NULL OR p_mitigation_id IS NULL OR p_evidence_id IS NULL
       OR p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}$'
       OR p_content_type IS NULL OR p_content_type NOT IN (
            'application/pdf', 'application/json', 'text/plain',
            'image/png', 'application/octet-stream'
       )
       OR p_content_length IS NULL OR p_content_length NOT BETWEEN 1 AND 1048576
       OR p_encryption_key_id IS NULL OR p_encryption_key_id <> btrim(p_encryption_key_id)
          OR length(p_encryption_key_id) NOT BETWEEN 1 AND 64
       OR p_nonce IS NULL OR octet_length(p_nonce) <> 12
       OR p_ciphertext IS NULL OR octet_length(p_ciphertext) NOT BETWEEN 17 AND 1048592 THEN
        RAISE EXCEPTION 'invalid encrypted evidence artifact fields' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO evidence_row
    FROM public.ai_risk_mitigation_evidence
    WHERE tenant_id = p_tenant_id
      AND risk_id = p_risk_id
      AND mitigation_id = p_mitigation_id
      AND evidence_id = p_evidence_id
    FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF evidence_row.verification_status <> 'pending' THEN
        RAISE EXCEPTION 'evidence artifact upload requires pending evidence' USING ERRCODE = '22023';
    END IF;
    IF evidence_row.sha256 IS DISTINCT FROM p_sha256 THEN
        RAISE EXCEPTION 'uploaded artifact digest does not match evidence metadata' USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.ai_risk_mitigation_evidence_blobs (
        tenant_id, risk_id, mitigation_id, evidence_id, sha256, content_type,
        content_length, encryption_key_id, nonce, ciphertext, uploaded_by
    ) VALUES (
        p_tenant_id, p_risk_id, p_mitigation_id, p_evidence_id, p_sha256, p_content_type,
        p_content_length, p_encryption_key_id, p_nonce, p_ciphertext, p_actor_subject
    ) RETURNING * INTO blob_row;

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_risk_evidence_artifact_uploaded',
        'ai_risk_evidence.artifact.upload', p_evidence_id::text, 'encrypted_artifact_stored',
        jsonb_build_object(
            'risk_id', p_risk_id,
            'mitigation_id', p_mitigation_id,
            'evidence_id', p_evidence_id,
            'sha256', p_sha256,
            'content_type', p_content_type,
            'content_length', p_content_length,
            'encryption_key_id', p_encryption_key_id
        )
    );
    RETURN NEXT blob_row;
END;
$paca_store_evidence_blob$;

REVOKE ALL ON TABLE public.ai_risk_mitigation_evidence_blobs FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_mitigation_evidence_blob_mutation()
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_store_ai_risk_mitigation_evidence_blob(
    text, text, text, uuid, uuid, uuid, text, text, integer, text, bytea, bytea
) FROM PUBLIC, paca_runtime;
COMMIT;
