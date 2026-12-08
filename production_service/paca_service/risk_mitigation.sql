-- Tenant-scoped AI risk mitigation tasks and evidence metadata.
-- Apply after schema.sql, security_monitoring.sql, incident_management.sql and
-- enterprise_policy.sql, and before runtime_grants.sql.
--
-- Evidence payloads are never uploaded or fetched by PACA. The reference is an
-- opaque source-system identifier and sha256 is a digest supplied by the caller.
BEGIN;

CREATE TABLE IF NOT EXISTS public.ai_risk_mitigations (
    tenant_id TEXT NOT NULL,
    risk_id UUID NOT NULL,
    mitigation_id UUID NOT NULL,
    title TEXT NOT NULL CHECK (title = btrim(title) AND length(title) BETWEEN 1 AND 200),
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    owner_subject TEXT NOT NULL CHECK (owner_subject = btrim(owner_subject) AND length(owner_subject) BETWEEN 1 AND 256),
    due_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_progress', 'completed', 'cancelled')),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    created_by TEXT NOT NULL CHECK (created_by = btrim(created_by) AND length(created_by) BETWEEN 1 AND 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, risk_id, mitigation_id),
    FOREIGN KEY (tenant_id, risk_id)
        REFERENCES public.ai_risks (tenant_id, risk_id)
);

CREATE INDEX IF NOT EXISTS ai_risk_mitigations_tenant_risk_status_idx
    ON public.ai_risk_mitigations (tenant_id, risk_id, status, due_at);

ALTER TABLE public.ai_risk_mitigations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_mitigations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_risk_mitigations_tenant_isolation ON public.ai_risk_mitigations;
CREATE POLICY ai_risk_mitigations_tenant_isolation ON public.ai_risk_mitigations
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE TABLE IF NOT EXISTS public.ai_risk_mitigation_history (
    history_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    risk_id UUID NOT NULL,
    mitigation_id UUID NOT NULL,
    actor_subject TEXT NOT NULL CHECK (actor_subject = btrim(actor_subject) AND length(actor_subject) BETWEEN 1 AND 256),
    event_type TEXT NOT NULL CHECK (event_type IN ('created', 'updated', 'status_changed')),
    rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 1 AND 1000),
    previous_state JSONB,
    new_state JSONB NOT NULL CHECK (jsonb_typeof(new_state) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, risk_id, mitigation_id)
        REFERENCES public.ai_risk_mitigations (tenant_id, risk_id, mitigation_id)
);

CREATE INDEX IF NOT EXISTS ai_risk_mitigation_history_lookup_idx
    ON public.ai_risk_mitigation_history
       (tenant_id, risk_id, mitigation_id, occurred_at DESC, history_id DESC);

ALTER TABLE public.ai_risk_mitigation_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_mitigation_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_risk_mitigation_history_tenant_isolation
    ON public.ai_risk_mitigation_history;
CREATE POLICY ai_risk_mitigation_history_tenant_isolation
    ON public.ai_risk_mitigation_history
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_reject_ai_risk_mitigation_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_risk_mitigation_history_guard$
BEGIN
    RAISE EXCEPTION 'ai_risk_mitigation_history is append-only';
END;
$paca_risk_mitigation_history_guard$;

REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_mitigation_history_mutation()
    FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_risk_mitigation_history_no_mutation
    ON public.ai_risk_mitigation_history;
CREATE TRIGGER ai_risk_mitigation_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_risk_mitigation_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_risk_mitigation_history_mutation();

CREATE TABLE IF NOT EXISTS public.ai_risk_mitigation_evidence (
    tenant_id TEXT NOT NULL,
    risk_id UUID NOT NULL,
    mitigation_id UUID NOT NULL,
    evidence_id UUID NOT NULL,
    evidence_type TEXT NOT NULL
        CHECK (evidence_type IN ('test_run', 'change_ticket', 'policy_review', 'document_reference', 'other')),
    evidence_reference TEXT NOT NULL
        CHECK (evidence_reference ~ '^[A-Za-z0-9][A-Za-z0-9._#-]{0,255}$'),
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    submitted_by TEXT NOT NULL CHECK (submitted_by = btrim(submitted_by) AND length(submitted_by) BETWEEN 1 AND 256),
    verification_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (verification_status IN ('pending', 'accepted', 'rejected')),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    verified_by TEXT,
    verification_rationale TEXT,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, risk_id, mitigation_id, evidence_id),
    FOREIGN KEY (tenant_id, risk_id, mitigation_id)
        REFERENCES public.ai_risk_mitigations (tenant_id, risk_id, mitigation_id),
    CHECK (
        (verification_status = 'pending'
            AND verified_by IS NULL AND verification_rationale IS NULL AND verified_at IS NULL)
        OR
        (verification_status IN ('accepted', 'rejected')
            AND verified_by IS NOT NULL AND verification_rationale IS NOT NULL AND verified_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS ai_risk_mitigation_evidence_lookup_idx
    ON public.ai_risk_mitigation_evidence
       (tenant_id, risk_id, mitigation_id, verification_status, created_at DESC);

ALTER TABLE public.ai_risk_mitigation_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_mitigation_evidence FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_risk_mitigation_evidence_tenant_isolation
    ON public.ai_risk_mitigation_evidence;
CREATE POLICY ai_risk_mitigation_evidence_tenant_isolation
    ON public.ai_risk_mitigation_evidence
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE TABLE IF NOT EXISTS public.ai_risk_mitigation_evidence_history (
    history_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    risk_id UUID NOT NULL,
    mitigation_id UUID NOT NULL,
    evidence_id UUID NOT NULL,
    actor_subject TEXT NOT NULL CHECK (actor_subject = btrim(actor_subject) AND length(actor_subject) BETWEEN 1 AND 256),
    event_type TEXT NOT NULL CHECK (event_type IN ('submitted', 'verified')),
    rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 1 AND 1000),
    previous_state JSONB,
    new_state JSONB NOT NULL CHECK (jsonb_typeof(new_state) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, risk_id, mitigation_id, evidence_id)
        REFERENCES public.ai_risk_mitigation_evidence (tenant_id, risk_id, mitigation_id, evidence_id)
);

CREATE INDEX IF NOT EXISTS ai_risk_mitigation_evidence_history_lookup_idx
    ON public.ai_risk_mitigation_evidence_history
       (tenant_id, risk_id, mitigation_id, evidence_id, occurred_at DESC, history_id DESC);

ALTER TABLE public.ai_risk_mitigation_evidence_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_mitigation_evidence_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_risk_mitigation_evidence_history_tenant_isolation
    ON public.ai_risk_mitigation_evidence_history;
CREATE POLICY ai_risk_mitigation_evidence_history_tenant_isolation
    ON public.ai_risk_mitigation_evidence_history
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_reject_ai_risk_mitigation_evidence_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_risk_mitigation_evidence_history_guard$
BEGIN
    RAISE EXCEPTION 'ai_risk_mitigation_evidence_history is append-only';
END;
$paca_risk_mitigation_evidence_history_guard$;

REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_mitigation_evidence_history_mutation()
    FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_risk_mitigation_evidence_history_no_mutation
    ON public.ai_risk_mitigation_evidence_history;
CREATE TRIGGER ai_risk_mitigation_evidence_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_risk_mitigation_evidence_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_risk_mitigation_evidence_history_mutation();

-- The evidence identity, source reference, digest and submitter are immutable.
-- The only permitted update is the one-time pending -> accepted/rejected decision.
CREATE OR REPLACE FUNCTION public.paca_guard_ai_risk_mitigation_evidence()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_risk_mitigation_evidence_guard$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'risk mitigation evidence cannot be deleted';
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.risk_id IS DISTINCT FROM OLD.risk_id
       OR NEW.mitigation_id IS DISTINCT FROM OLD.mitigation_id
       OR NEW.evidence_id IS DISTINCT FROM OLD.evidence_id
       OR NEW.evidence_type IS DISTINCT FROM OLD.evidence_type
       OR NEW.evidence_reference IS DISTINCT FROM OLD.evidence_reference
       OR NEW.sha256 IS DISTINCT FROM OLD.sha256
       OR NEW.description IS DISTINCT FROM OLD.description
       OR NEW.submitted_by IS DISTINCT FROM OLD.submitted_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR OLD.verification_status <> 'pending'
       OR NEW.verification_status NOT IN ('accepted', 'rejected')
       OR NEW.version <> OLD.version + 1
       OR NEW.verified_by IS NULL
       OR NEW.verification_rationale IS NULL
       OR NEW.verified_at IS NULL THEN
        RAISE EXCEPTION 'risk mitigation evidence is immutable except for one verification decision';
    END IF;
    RETURN NEW;
END;
$paca_risk_mitigation_evidence_guard$;

REVOKE ALL ON FUNCTION public.paca_guard_ai_risk_mitigation_evidence()
    FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_risk_mitigation_evidence_guard
    ON public.ai_risk_mitigation_evidence;
CREATE TRIGGER ai_risk_mitigation_evidence_guard
    BEFORE UPDATE OR DELETE ON public.ai_risk_mitigation_evidence
    FOR EACH ROW EXECUTE FUNCTION public.paca_guard_ai_risk_mitigation_evidence();

-- The risk row is locked by every mitigation/evidence transition below. This
-- trigger is a second line of defence for all callers of the existing risk API.
CREATE OR REPLACE FUNCTION public.paca_guard_ai_risk_close()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_risk_close_guard$
BEGIN
    IF NEW.status = 'closed' AND OLD.status <> 'closed' THEN
        IF EXISTS (
            SELECT 1 FROM public.ai_risk_mitigations m
            WHERE m.tenant_id = NEW.tenant_id AND m.risk_id = NEW.risk_id
              AND m.status IN ('open', 'in_progress')
        ) OR EXISTS (
            SELECT 1 FROM public.ai_risk_mitigation_evidence e
            WHERE e.tenant_id = NEW.tenant_id AND e.risk_id = NEW.risk_id
              AND e.verification_status = 'pending'
        ) THEN
            RAISE EXCEPTION 'risk cannot be closed while mitigation work or evidence verification is outstanding'
                USING ERRCODE = '22023';
        END IF;
    END IF;
    RETURN NEW;
END;
$paca_risk_close_guard$;

REVOKE ALL ON FUNCTION public.paca_guard_ai_risk_close() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_risk_close_requires_mitigations_resolved ON public.ai_risks;
CREATE TRIGGER ai_risk_close_requires_mitigations_resolved
    BEFORE UPDATE OF status ON public.ai_risks
    FOR EACH ROW EXECUTE FUNCTION public.paca_guard_ai_risk_close();

CREATE OR REPLACE FUNCTION public.paca_create_ai_risk_mitigation(
    p_tenant_id TEXT, p_actor_subject TEXT, p_request_id TEXT,
    p_risk_id UUID, p_mitigation_id UUID, p_title TEXT, p_description TEXT,
    p_owner_subject TEXT, p_due_at TIMESTAMPTZ
)
RETURNS SETOF public.ai_risk_mitigations
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_create_ai_risk_mitigation$
DECLARE
    current_risk public.ai_risks%ROWTYPE;
    created_row public.ai_risk_mitigations%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'risk mitigation creation identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_risk_id IS NULL OR p_mitigation_id IS NULL
       OR p_title IS NULL OR p_title <> btrim(p_title) OR length(p_title) NOT BETWEEN 1 AND 200
       OR p_description IS NULL OR length(p_description) NOT BETWEEN 1 AND 2000
       OR p_owner_subject IS NULL OR p_owner_subject <> btrim(p_owner_subject)
          OR length(p_owner_subject) NOT BETWEEN 1 AND 256 THEN
        RAISE EXCEPTION 'invalid risk mitigation fields' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO current_risk FROM public.ai_risks
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF current_risk.status NOT IN ('open', 'mitigating') THEN
        RAISE EXCEPTION 'mitigations can only be added to open or mitigating risks'
            USING ERRCODE = '22023';
    END IF;
    INSERT INTO public.ai_risk_mitigations (
        tenant_id, risk_id, mitigation_id, title, description, owner_subject, due_at, created_by
    ) VALUES (
        p_tenant_id, p_risk_id, p_mitigation_id, p_title, p_description,
        p_owner_subject, p_due_at, p_actor_subject
    ) RETURNING * INTO created_row;
    INSERT INTO public.ai_risk_mitigation_history (
        tenant_id, risk_id, mitigation_id, actor_subject, event_type,
        rationale, previous_state, new_state
    ) VALUES (
        p_tenant_id, p_risk_id, p_mitigation_id, p_actor_subject, 'created',
        'Initial mitigation task assignment', NULL, to_jsonb(created_row)
    );
    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id, reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_risk_mitigation_created',
        'ai_risk_mitigation.create', p_mitigation_id::text, 'mitigation_assigned',
        jsonb_build_object('risk_id', p_risk_id, 'mitigation_id', p_mitigation_id, 'version', 1)
    );
    RETURN NEXT created_row;
END;
$paca_create_ai_risk_mitigation$;

REVOKE ALL ON FUNCTION public.paca_create_ai_risk_mitigation(
    text, text, text, uuid, uuid, text, text, text, timestamptz
) FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_update_ai_risk_mitigation(
    p_tenant_id TEXT, p_actor_subject TEXT, p_request_id TEXT,
    p_risk_id UUID, p_mitigation_id UUID, p_expected_version INTEGER,
    p_title TEXT, p_description TEXT, p_owner_subject TEXT, p_due_at TIMESTAMPTZ,
    p_status TEXT, p_rationale TEXT
)
RETURNS SETOF public.ai_risk_mitigations
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_update_ai_risk_mitigation$
DECLARE
    risk_row public.ai_risks%ROWTYPE;
    current_row public.ai_risk_mitigations%ROWTYPE;
    updated_row public.ai_risk_mitigations%ROWTYPE;
    event_type TEXT;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'risk mitigation update identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_risk_id IS NULL OR p_mitigation_id IS NULL
       OR p_expected_version IS NULL OR p_expected_version < 1
       OR p_title IS NULL OR p_title <> btrim(p_title) OR length(p_title) NOT BETWEEN 1 AND 200
       OR p_description IS NULL OR length(p_description) NOT BETWEEN 1 AND 2000
       OR p_owner_subject IS NULL OR p_owner_subject <> btrim(p_owner_subject)
          OR length(p_owner_subject) NOT BETWEEN 1 AND 256
       OR p_status IS NULL OR p_status NOT IN ('open', 'in_progress', 'completed', 'cancelled')
       OR p_rationale IS NULL OR length(btrim(p_rationale)) NOT BETWEEN 12 AND 1000 THEN
        RAISE EXCEPTION 'invalid risk mitigation update fields' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO risk_row FROM public.ai_risks
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF risk_row.status = 'closed' THEN
        RAISE EXCEPTION 'closed risks cannot change mitigation tasks' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO current_row FROM public.ai_risk_mitigations
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id AND mitigation_id = p_mitigation_id
    FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF current_row.version <> p_expected_version THEN
        RAISE EXCEPTION 'risk mitigation version conflict' USING ERRCODE = '40001';
    END IF;
    IF current_row.status IN ('completed', 'cancelled') THEN
        RAISE EXCEPTION 'completed or cancelled mitigation tasks are terminal' USING ERRCODE = '22023';
    END IF;
    IF NOT (
        current_row.status = p_status
        OR (current_row.status = 'open' AND p_status IN ('in_progress', 'completed', 'cancelled'))
        OR (current_row.status = 'in_progress' AND p_status IN ('open', 'completed', 'cancelled'))
    ) THEN
        RAISE EXCEPTION 'risk mitigation status transition not permitted' USING ERRCODE = '22023';
    END IF;
    IF p_status = 'completed' AND (
        NOT EXISTS (
            SELECT 1 FROM public.ai_risk_mitigation_evidence e
            WHERE e.tenant_id = p_tenant_id AND e.risk_id = p_risk_id
              AND e.mitigation_id = p_mitigation_id AND e.verification_status = 'accepted'
        )
        OR EXISTS (
            SELECT 1 FROM public.ai_risk_mitigation_evidence e
            WHERE e.tenant_id = p_tenant_id AND e.risk_id = p_risk_id
              AND e.mitigation_id = p_mitigation_id AND e.verification_status = 'pending'
        )
    ) THEN
        RAISE EXCEPTION 'mitigation completion requires accepted evidence and no pending evidence'
            USING ERRCODE = '22023';
    END IF;
    UPDATE public.ai_risk_mitigations
    SET title = p_title, description = p_description, owner_subject = p_owner_subject,
        due_at = p_due_at, status = p_status, version = version + 1, updated_at = now()
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id AND mitigation_id = p_mitigation_id
    RETURNING * INTO updated_row;
    event_type := CASE WHEN current_row.status <> updated_row.status THEN 'status_changed' ELSE 'updated' END;
    INSERT INTO public.ai_risk_mitigation_history (
        tenant_id, risk_id, mitigation_id, actor_subject, event_type,
        rationale, previous_state, new_state
    ) VALUES (
        p_tenant_id, p_risk_id, p_mitigation_id, p_actor_subject, event_type,
        btrim(p_rationale), to_jsonb(current_row), to_jsonb(updated_row)
    );
    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id, reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_risk_mitigation_updated',
        'ai_risk_mitigation.update', p_mitigation_id::text, event_type,
        jsonb_build_object('risk_id', p_risk_id, 'mitigation_id', p_mitigation_id,
                           'status', updated_row.status, 'version', updated_row.version)
    );
    RETURN NEXT updated_row;
END;
$paca_update_ai_risk_mitigation$;

REVOKE ALL ON FUNCTION public.paca_update_ai_risk_mitigation(
    text, text, text, uuid, uuid, integer, text, text, text, timestamptz, text, text
) FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_submit_ai_risk_mitigation_evidence(
    p_tenant_id TEXT, p_actor_subject TEXT, p_request_id TEXT,
    p_risk_id UUID, p_mitigation_id UUID, p_evidence_id UUID,
    p_evidence_type TEXT, p_evidence_reference TEXT, p_sha256 TEXT, p_description TEXT
)
RETURNS SETOF public.ai_risk_mitigation_evidence
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_submit_ai_risk_mitigation_evidence$
DECLARE
    risk_row public.ai_risks%ROWTYPE;
    mitigation_row public.ai_risk_mitigations%ROWTYPE;
    created_row public.ai_risk_mitigation_evidence%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'risk evidence submission identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_risk_id IS NULL OR p_mitigation_id IS NULL OR p_evidence_id IS NULL
       OR p_evidence_type IS NULL
       OR p_evidence_type NOT IN ('test_run', 'change_ticket', 'policy_review', 'document_reference', 'other')
       OR p_evidence_reference IS NULL
       OR p_evidence_reference !~ '^[A-Za-z0-9][A-Za-z0-9._#-]{0,255}$'
       OR p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}$'
       OR p_description IS NULL OR length(p_description) NOT BETWEEN 1 AND 2000 THEN
        RAISE EXCEPTION 'invalid risk mitigation evidence fields' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO risk_row FROM public.ai_risks
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF risk_row.status NOT IN ('open', 'mitigating') THEN
        RAISE EXCEPTION 'evidence can only be submitted for open or mitigating risks'
            USING ERRCODE = '22023';
    END IF;
    SELECT * INTO mitigation_row FROM public.ai_risk_mitigations
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id AND mitigation_id = p_mitigation_id
    FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF mitigation_row.status NOT IN ('open', 'in_progress') THEN
        RAISE EXCEPTION 'evidence can only be added to active mitigation tasks'
            USING ERRCODE = '22023';
    END IF;
    INSERT INTO public.ai_risk_mitigation_evidence (
        tenant_id, risk_id, mitigation_id, evidence_id, evidence_type,
        evidence_reference, sha256, description, submitted_by
    ) VALUES (
        p_tenant_id, p_risk_id, p_mitigation_id, p_evidence_id,
        p_evidence_type, p_evidence_reference, p_sha256, p_description, p_actor_subject
    ) RETURNING * INTO created_row;
    INSERT INTO public.ai_risk_mitigation_evidence_history (
        tenant_id, risk_id, mitigation_id, evidence_id, actor_subject,
        event_type, rationale, previous_state, new_state
    ) VALUES (
        p_tenant_id, p_risk_id, p_mitigation_id, p_evidence_id, p_actor_subject,
        'submitted', 'Evidence submitted for independent review', NULL, to_jsonb(created_row)
    );
    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id, reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_risk_mitigation_evidence_submitted',
        'ai_risk_mitigation.evidence.submit', p_evidence_id::text, 'evidence_submitted',
        jsonb_build_object('risk_id', p_risk_id, 'mitigation_id', p_mitigation_id,
                           'evidence_id', p_evidence_id, 'evidence_type', p_evidence_type)
    );
    RETURN NEXT created_row;
END;
$paca_submit_ai_risk_mitigation_evidence$;

REVOKE ALL ON FUNCTION public.paca_submit_ai_risk_mitigation_evidence(
    text, text, text, uuid, uuid, uuid, text, text, text, text
) FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_verify_ai_risk_mitigation_evidence(
    p_tenant_id TEXT, p_actor_subject TEXT, p_request_id TEXT,
    p_risk_id UUID, p_mitigation_id UUID, p_evidence_id UUID,
    p_expected_version INTEGER, p_decision TEXT, p_rationale TEXT
)
RETURNS SETOF public.ai_risk_mitigation_evidence
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_verify_ai_risk_mitigation_evidence$
DECLARE
    risk_row public.ai_risks%ROWTYPE;
    evidence_row public.ai_risk_mitigation_evidence%ROWTYPE;
    updated_row public.ai_risk_mitigation_evidence%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'risk evidence verification identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_risk_id IS NULL OR p_mitigation_id IS NULL OR p_evidence_id IS NULL
       OR p_expected_version IS NULL OR p_expected_version < 1
       OR p_decision IS NULL OR p_decision NOT IN ('accepted', 'rejected')
       OR p_rationale IS NULL OR length(btrim(p_rationale)) NOT BETWEEN 12 AND 1000 THEN
        RAISE EXCEPTION 'invalid risk evidence verification fields' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO risk_row FROM public.ai_risks
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF risk_row.status = 'closed' THEN
        RAISE EXCEPTION 'evidence cannot be verified for a closed risk' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO evidence_row FROM public.ai_risk_mitigation_evidence
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id
      AND mitigation_id = p_mitigation_id AND evidence_id = p_evidence_id
    FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF evidence_row.version <> p_expected_version THEN
        RAISE EXCEPTION 'risk mitigation evidence version conflict' USING ERRCODE = '40001';
    END IF;
    IF evidence_row.verification_status <> 'pending' THEN
        RAISE EXCEPTION 'risk mitigation evidence has already been reviewed'
            USING ERRCODE = '22023';
    END IF;
    IF evidence_row.submitted_by = p_actor_subject THEN
        RAISE EXCEPTION 'evidence submitter cannot verify their own evidence'
            USING ERRCODE = '42501';
    END IF;
    UPDATE public.ai_risk_mitigation_evidence
    SET verification_status = p_decision, version = version + 1,
        verified_by = p_actor_subject, verification_rationale = btrim(p_rationale),
        verified_at = now()
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id
      AND mitigation_id = p_mitigation_id AND evidence_id = p_evidence_id
    RETURNING * INTO updated_row;
    INSERT INTO public.ai_risk_mitigation_evidence_history (
        tenant_id, risk_id, mitigation_id, evidence_id, actor_subject,
        event_type, rationale, previous_state, new_state
    ) VALUES (
        p_tenant_id, p_risk_id, p_mitigation_id, p_evidence_id, p_actor_subject,
        'verified', btrim(p_rationale), to_jsonb(evidence_row), to_jsonb(updated_row)
    );
    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id, reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_risk_mitigation_evidence_verified',
        'ai_risk_mitigation.evidence.verify', p_evidence_id::text, p_decision,
        jsonb_build_object('risk_id', p_risk_id, 'mitigation_id', p_mitigation_id,
                           'evidence_id', p_evidence_id, 'version', updated_row.version)
    );
    RETURN NEXT updated_row;
END;
$paca_verify_ai_risk_mitigation_evidence$;

REVOKE ALL ON FUNCTION public.paca_verify_ai_risk_mitigation_evidence(
    text, text, text, uuid, uuid, uuid, integer, text, text
) FROM PUBLIC, paca_runtime;

-- Objects are owned by the trusted migration principal. The runtime receives
-- read-only table access and execute rights only through runtime_grants.sql.
ALTER TABLE public.ai_risk_mitigations OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_mitigation_history OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_mitigation_evidence OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_mitigation_evidence_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_risk_mitigation_history_history_id_seq OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_risk_mitigation_evidence_history_history_id_seq OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_ai_risk_mitigation_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_ai_risk_mitigation_evidence_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_guard_ai_risk_mitigation_evidence() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_guard_ai_risk_close() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_create_ai_risk_mitigation(
    text, text, text, uuid, uuid, text, text, text, timestamptz
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_update_ai_risk_mitigation(
    text, text, text, uuid, uuid, integer, text, text, text, timestamptz, text, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_submit_ai_risk_mitigation_evidence(
    text, text, text, uuid, uuid, uuid, text, text, text, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_verify_ai_risk_mitigation_evidence(
    text, text, text, uuid, uuid, uuid, integer, text, text
) OWNER TO CURRENT_USER;

REVOKE ALL ON TABLE
    public.ai_risk_mitigations,
    public.ai_risk_mitigation_history,
    public.ai_risk_mitigation_evidence,
    public.ai_risk_mitigation_evidence_history
FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE
    public.ai_risk_mitigation_history_history_id_seq,
    public.ai_risk_mitigation_evidence_history_history_id_seq
FROM PUBLIC, paca_runtime;

COMMIT;
