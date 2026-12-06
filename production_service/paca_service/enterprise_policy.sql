-- Tenant-scoped, application-bound, versioned enterprise policies.
-- Apply as the trusted database migration administrator, never paca_runtime.
BEGIN;
DO $paca_migration_guard$
BEGIN
    IF current_user = 'paca_runtime' THEN
        RAISE EXCEPTION 'enterprise_policy.sql must run as a trusted database administrator';
    END IF;
END
$paca_migration_guard$;

CREATE TABLE IF NOT EXISTS public.ai_application_policies (
    tenant_id TEXT NOT NULL,
    policy_id UUID NOT NULL,
    application_id UUID NOT NULL,
    name TEXT NOT NULL CHECK (name <> '' AND length(name) <= 200),
    created_by TEXT NOT NULL CHECK (created_by <> '' AND length(created_by) <= 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, policy_id),
    CONSTRAINT ai_application_policies_one_per_app UNIQUE (tenant_id, application_id),
    CONSTRAINT ai_application_policies_app_fk
        FOREIGN KEY (tenant_id, application_id)
        REFERENCES public.ai_applications (tenant_id, application_id)
);

CREATE TABLE IF NOT EXISTS public.ai_application_policy_versions (
    tenant_id TEXT NOT NULL,
    policy_version_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    version_number INTEGER NOT NULL CHECK (version_number > 0),
    definition JSONB NOT NULL CHECK (jsonb_typeof(definition) = 'object'),
    definition_digest TEXT NOT NULL CHECK (definition_digest ~ '^[0-9a-f]{64}$'),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'approved', 'rejected', 'active')),
    created_by TEXT NOT NULL CHECK (created_by <> '' AND length(created_by) <= 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    tested_by TEXT,
    tested_at TIMESTAMPTZ,
    test_digest TEXT CHECK (test_digest IS NULL OR test_digest ~ '^[0-9a-f]{64}$'),
    reviewed_by TEXT,
    reviewed_at TIMESTAMPTZ,
    review_rationale TEXT,
    last_activated_by TEXT,
    last_activated_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, policy_version_id),
    CONSTRAINT ai_application_policy_versions_number_unique
        UNIQUE (tenant_id, policy_id, version_number),
    CONSTRAINT ai_application_policy_versions_policy_fk
        FOREIGN KEY (tenant_id, policy_id)
        REFERENCES public.ai_application_policies (tenant_id, policy_id),
    CONSTRAINT ai_application_policy_versions_review_pair
        CHECK ((reviewed_by IS NULL) = (reviewed_at IS NULL)),
    CONSTRAINT ai_application_policy_versions_test_pair
        CHECK ((tested_by IS NULL) = (tested_at IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS ai_application_policy_versions_one_active
    ON public.ai_application_policy_versions (tenant_id, policy_id)
    WHERE status = 'active';
CREATE INDEX IF NOT EXISTS ai_application_policies_app_idx
    ON public.ai_application_policies (tenant_id, application_id);
CREATE INDEX IF NOT EXISTS ai_application_policy_versions_history_idx
    ON public.ai_application_policy_versions (tenant_id, policy_id, version_number DESC);

CREATE TABLE IF NOT EXISTS public.ai_application_policy_history (
    history_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_id UUID NOT NULL,
    policy_version_id UUID,
    actor_subject TEXT NOT NULL CHECK (actor_subject <> '' AND length(actor_subject) <= 256),
    event_type TEXT NOT NULL CHECK (event_type IN (
        'created', 'version_created', 'tested', 'approved', 'rejected',
        'activated', 'rolled_back', 'deactivated'
    )),
    rationale TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ai_application_policy_history_policy_fk
        FOREIGN KEY (tenant_id, policy_id)
        REFERENCES public.ai_application_policies (tenant_id, policy_id),
    CONSTRAINT ai_application_policy_history_version_fk
        FOREIGN KEY (tenant_id, policy_version_id)
        REFERENCES public.ai_application_policy_versions (tenant_id, policy_version_id)
);
CREATE INDEX IF NOT EXISTS ai_application_policy_history_tenant_policy_idx
    ON public.ai_application_policy_history (tenant_id, policy_id, history_id DESC);

ALTER TABLE public.ai_application_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_application_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE public.ai_application_policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_application_policy_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE public.ai_application_policy_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_application_policy_history FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS ai_application_policies_tenant_isolation
    ON public.ai_application_policies;
CREATE POLICY ai_application_policies_tenant_isolation
    ON public.ai_application_policies
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());
DROP POLICY IF EXISTS ai_application_policy_versions_tenant_isolation
    ON public.ai_application_policy_versions;
CREATE POLICY ai_application_policy_versions_tenant_isolation
    ON public.ai_application_policy_versions
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());
DROP POLICY IF EXISTS ai_application_policy_history_tenant_isolation
    ON public.ai_application_policy_history;
CREATE POLICY ai_application_policy_history_tenant_isolation
    ON public.ai_application_policy_history
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_lock_active_ai_application_policy(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_application_id UUID
)
RETURNS SETOF public.ai_application_policy_versions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_lock_active_application_policy$
DECLARE
    active_version public.ai_application_policy_versions%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'active policy lock identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_application_id IS NULL THEN
        RAISE EXCEPTION 'active policy lock requires an application ID'
            USING ERRCODE = '22023';
    END IF;

    -- Hold shared locks until the caller's transaction completes. Activation,
    -- rollback and deactivation take conflicting row locks on these records.
    SELECT v.* INTO active_version
    FROM public.ai_application_policies AS p
    JOIN public.ai_application_policy_versions AS v
      ON v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
    WHERE p.tenant_id = p_tenant_id
      AND p.application_id = p_application_id
      AND v.status = 'active'
    FOR SHARE OF p, v;

    IF FOUND THEN
        RETURN NEXT active_version;
    END IF;
    RETURN;
END;
$paca_lock_active_application_policy$;

CREATE OR REPLACE FUNCTION public.paca_reject_ai_application_policy_version_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_policy_version_immutable$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'policy versions cannot be deleted' USING ERRCODE = '42501';
    END IF;
    IF OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
       OR OLD.policy_version_id IS DISTINCT FROM NEW.policy_version_id
       OR OLD.policy_id IS DISTINCT FROM NEW.policy_id
       OR OLD.version_number IS DISTINCT FROM NEW.version_number
       OR OLD.definition IS DISTINCT FROM NEW.definition
       OR OLD.definition_digest IS DISTINCT FROM NEW.definition_digest
       OR OLD.created_by IS DISTINCT FROM NEW.created_by
       OR OLD.created_at IS DISTINCT FROM NEW.created_at THEN
        RAISE EXCEPTION 'policy version content and authorship are immutable'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$paca_policy_version_immutable$;

DROP TRIGGER IF EXISTS ai_application_policy_versions_immutable
    ON public.ai_application_policy_versions;
CREATE TRIGGER ai_application_policy_versions_immutable
    BEFORE UPDATE OR DELETE ON public.ai_application_policy_versions
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_application_policy_version_mutation();

CREATE OR REPLACE FUNCTION public.paca_reject_ai_application_policy_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_policy_history_immutable$
BEGIN
    RAISE EXCEPTION 'policy history is append-only' USING ERRCODE = '42501';
END;
$paca_policy_history_immutable$;

DROP TRIGGER IF EXISTS ai_application_policy_history_no_mutation
    ON public.ai_application_policy_history;
CREATE TRIGGER ai_application_policy_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_application_policy_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_application_policy_history_mutation();

CREATE OR REPLACE FUNCTION public.paca_create_ai_application_policy(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_policy_id UUID,
    p_policy_version_id UUID,
    p_application_id UUID,
    p_name TEXT,
    p_definition JSONB,
    p_definition_digest TEXT
)
RETURNS SETOF public.ai_application_policy_versions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_create_application_policy$
DECLARE
    created_version public.ai_application_policy_versions%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'policy creation identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_policy_id IS NULL OR p_policy_version_id IS NULL OR p_application_id IS NULL
       OR p_name IS NULL OR length(btrim(p_name)) < 1 OR length(p_name) > 200
       OR p_definition IS NULL OR jsonb_typeof(p_definition) <> 'object'
       OR pg_column_size(p_definition) > 32768
       OR p_definition_digest IS NULL OR p_definition_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid enterprise policy fields' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.ai_applications
        WHERE tenant_id = p_tenant_id AND application_id = p_application_id
    ) THEN
        RAISE EXCEPTION 'AI application not found' USING ERRCODE = 'P0002';
    END IF;

    INSERT INTO public.ai_application_policies
        (tenant_id, policy_id, application_id, name, created_by)
    VALUES (p_tenant_id, p_policy_id, p_application_id, btrim(p_name), p_actor_subject);

    INSERT INTO public.ai_application_policy_versions
        (tenant_id, policy_version_id, policy_id, version_number,
         definition, definition_digest, status, created_by)
    VALUES
        (p_tenant_id, p_policy_version_id, p_policy_id, 1,
         p_definition, p_definition_digest, 'draft', p_actor_subject)
    RETURNING * INTO created_version;

    INSERT INTO public.ai_application_policy_history
        (tenant_id, policy_id, policy_version_id, actor_subject, event_type, details)
    VALUES
        (p_tenant_id, p_policy_id, p_policy_version_id, p_actor_subject, 'created',
         jsonb_build_object('application_id', p_application_id, 'version_number', 1,
                            'definition_digest', p_definition_digest));

    INSERT INTO public.audit_events
        (request_id, tenant_id, principal_id, event_type, action, resource_id,
         reason_code, details)
    VALUES
        (p_request_id, p_tenant_id, p_actor_subject, 'enterprise_policy_created',
         'policy.create', p_policy_id::text, 'initial_version_draft',
         jsonb_build_object('policy_id', p_policy_id, 'application_id', p_application_id,
                            'version_number', 1, 'definition_digest', p_definition_digest));
    RETURN NEXT created_version;
    RETURN;
END;
$paca_create_application_policy$;

CREATE OR REPLACE FUNCTION public.paca_create_ai_application_policy_version(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_policy_id UUID,
    p_policy_version_id UUID,
    p_definition JSONB,
    p_definition_digest TEXT
)
RETURNS SETOF public.ai_application_policy_versions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_create_application_policy_version$
DECLARE
    next_version INTEGER;
    created_version public.ai_application_policy_versions%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'policy version identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_policy_version_id IS NULL OR p_definition IS NULL
       OR jsonb_typeof(p_definition) <> 'object' OR pg_column_size(p_definition) > 32768
       OR p_definition_digest IS NULL OR p_definition_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid enterprise policy version fields' USING ERRCODE = '22023';
    END IF;
    PERFORM 1 FROM public.ai_application_policies
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;

    SELECT coalesce(max(version_number), 0) + 1 INTO next_version
    FROM public.ai_application_policy_versions
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id;

    INSERT INTO public.ai_application_policy_versions
        (tenant_id, policy_version_id, policy_id, version_number,
         definition, definition_digest, status, created_by)
    VALUES
        (p_tenant_id, p_policy_version_id, p_policy_id, next_version,
         p_definition, p_definition_digest, 'draft', p_actor_subject)
    RETURNING * INTO created_version;

    UPDATE public.ai_application_policies SET updated_at = now()
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id;

    INSERT INTO public.ai_application_policy_history
        (tenant_id, policy_id, policy_version_id, actor_subject, event_type, details)
    VALUES
        (p_tenant_id, p_policy_id, p_policy_version_id, p_actor_subject, 'version_created',
         jsonb_build_object('version_number', next_version,
                            'definition_digest', p_definition_digest));
    INSERT INTO public.audit_events
        (request_id, tenant_id, principal_id, event_type, action, resource_id,
         reason_code, details)
    VALUES
        (p_request_id, p_tenant_id, p_actor_subject, 'enterprise_policy_version_created',
         'policy.version.create', p_policy_id::text, 'new_draft_version',
         jsonb_build_object('policy_id', p_policy_id, 'version_number', next_version,
                            'definition_digest', p_definition_digest));
    RETURN NEXT created_version;
    RETURN;
END;
$paca_create_application_policy_version$;

CREATE OR REPLACE FUNCTION public.paca_mark_ai_application_policy_tested(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_policy_id UUID,
    p_version_number INTEGER,
    p_test_digest TEXT,
    p_test_summary JSONB
)
RETURNS SETOF public.ai_application_policy_versions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_mark_application_policy_tested$
DECLARE
    updated_version public.ai_application_policy_versions%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'policy test identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_test_digest IS NULL OR p_test_digest !~ '^[0-9a-f]{64}$'
       OR p_test_summary IS NULL OR jsonb_typeof(p_test_summary) <> 'object'
       OR pg_column_size(p_test_summary) > 4096 THEN
        RAISE EXCEPTION 'invalid enterprise policy test evidence' USING ERRCODE = '22023';
    END IF;
    UPDATE public.ai_application_policy_versions
    SET tested_by = p_actor_subject, tested_at = now(), test_digest = p_test_digest
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id
      AND version_number = p_version_number AND status = 'draft'
    RETURNING * INTO updated_version;
    IF NOT FOUND THEN RETURN; END IF;

    INSERT INTO public.ai_application_policy_history
        (tenant_id, policy_id, policy_version_id, actor_subject, event_type, details)
    VALUES
        (p_tenant_id, p_policy_id, updated_version.policy_version_id, p_actor_subject,
         'tested', p_test_summary || jsonb_build_object('test_digest', p_test_digest));
    INSERT INTO public.audit_events
        (request_id, tenant_id, principal_id, event_type, action, resource_id,
         reason_code, details)
    VALUES
        (p_request_id, p_tenant_id, p_actor_subject, 'enterprise_policy_tested',
         'policy.test', p_policy_id::text, 'tests_passed',
         p_test_summary || jsonb_build_object('policy_id', p_policy_id,
             'version_number', p_version_number, 'test_digest', p_test_digest));
    RETURN NEXT updated_version;
    RETURN;
END;
$paca_mark_application_policy_tested$;

CREATE OR REPLACE FUNCTION public.paca_review_ai_application_policy_version(
    p_tenant_id TEXT,
    p_reviewer_subject TEXT,
    p_request_id TEXT,
    p_policy_id UUID,
    p_version_number INTEGER,
    p_decision TEXT,
    p_rationale TEXT
)
RETURNS SETOF public.ai_application_policy_versions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_review_application_policy_version$
DECLARE
    target_version public.ai_application_policy_versions%ROWTYPE;
    updated_version public.ai_application_policy_versions%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_reviewer_subject THEN
        RAISE EXCEPTION 'policy review identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_decision NOT IN ('approved', 'rejected')
       OR p_rationale IS NULL OR length(btrim(p_rationale)) < 12
       OR length(p_rationale) > 1000 THEN
        RAISE EXCEPTION 'invalid enterprise policy review' USING ERRCODE = '22023';
    END IF;
    SELECT v.* INTO target_version
    FROM public.ai_application_policy_versions AS v
    WHERE v.tenant_id = p_tenant_id AND v.policy_id = p_policy_id
      AND v.version_number = p_version_number
    FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF target_version.status <> 'draft' OR target_version.tested_at IS NULL
       OR target_version.test_digest IS NULL THEN
        RAISE EXCEPTION 'policy version must pass tests before review' USING ERRCODE = '22023';
    END IF;
    IF p_decision = 'approved' AND target_version.created_by = p_reviewer_subject THEN
        RAISE EXCEPTION 'policy author cannot approve their own version' USING ERRCODE = '22023';
    END IF;

    UPDATE public.ai_application_policy_versions
    SET status = p_decision, reviewed_by = p_reviewer_subject,
        reviewed_at = now(), review_rationale = btrim(p_rationale)
    WHERE tenant_id = p_tenant_id AND policy_version_id = target_version.policy_version_id
    RETURNING * INTO updated_version;

    INSERT INTO public.ai_application_policy_history
        (tenant_id, policy_id, policy_version_id, actor_subject, event_type, rationale, details)
    VALUES
        (p_tenant_id, p_policy_id, target_version.policy_version_id, p_reviewer_subject,
         p_decision, btrim(p_rationale),
         jsonb_build_object('version_number', p_version_number,
                            'definition_digest', target_version.definition_digest));
    INSERT INTO public.audit_events
        (request_id, tenant_id, principal_id, event_type, action, resource_id,
         reason_code, details)
    VALUES
        (p_request_id, p_tenant_id, p_reviewer_subject, 'enterprise_policy_reviewed',
         'policy.review', p_policy_id::text, p_decision,
         jsonb_build_object('policy_id', p_policy_id, 'version_number', p_version_number,
                            'decision', p_decision,
                            'definition_digest', target_version.definition_digest));
    RETURN NEXT updated_version;
    RETURN;
END;
$paca_review_application_policy_version$;

CREATE OR REPLACE FUNCTION public.paca_activate_ai_application_policy_version(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_policy_id UUID,
    p_version_number INTEGER,
    p_rationale TEXT
)
RETURNS SETOF public.ai_application_policy_versions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_activate_application_policy_version$
DECLARE
    policy_row public.ai_application_policies%ROWTYPE;
    target_version public.ai_application_policy_versions%ROWTYPE;
    previous_version public.ai_application_policy_versions%ROWTYPE;
    event_name TEXT;
    updated_version public.ai_application_policy_versions%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'policy activation identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_rationale IS NULL OR length(btrim(p_rationale)) < 12
       OR length(p_rationale) > 1000 THEN
        RAISE EXCEPTION 'policy activation rationale is required' USING ERRCODE = '22023';
    END IF;
    SELECT p.* INTO policy_row FROM public.ai_application_policies AS p
    WHERE p.tenant_id = p_tenant_id AND p.policy_id = p_policy_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;

    SELECT v.* INTO target_version
    FROM public.ai_application_policy_versions AS v
    WHERE v.tenant_id = p_tenant_id AND v.policy_id = p_policy_id
      AND v.version_number = p_version_number
    FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF target_version.status NOT IN ('approved', 'active')
       OR target_version.tested_at IS NULL OR target_version.reviewed_by IS NULL
       OR target_version.reviewed_by = target_version.created_by THEN
        RAISE EXCEPTION 'only an independently approved and tested policy version can be activated'
            USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.ai_applications
        WHERE tenant_id = p_tenant_id AND application_id = policy_row.application_id
          AND status = 'approved'
    ) THEN
        RAISE EXCEPTION 'AI application must be approved before policy activation'
            USING ERRCODE = '22023';
    END IF;

    -- A policy version cannot be switched while an external effect for the
    -- application is still executing. This keeps the active policy stable
    -- through input checks, adapter execution and output inspection/finalization.
    IF EXISTS (
        SELECT 1 FROM public.authz_executions AS execution
        WHERE execution.tenant_id = p_tenant_id
          AND execution.workload_application_id = policy_row.application_id
          AND execution.status = 'executing'
    ) THEN
        RAISE EXCEPTION 'AI application has an execution in progress'
            USING ERRCODE = '55006';
    END IF;

    SELECT v.* INTO previous_version
    FROM public.ai_application_policy_versions AS v
    WHERE v.tenant_id = p_tenant_id AND v.policy_id = p_policy_id
      AND v.status = 'active' FOR UPDATE;
    IF previous_version.policy_version_id IS NOT NULL
       AND previous_version.policy_version_id <> target_version.policy_version_id THEN
        UPDATE public.ai_application_policy_versions SET status = 'approved'
        WHERE tenant_id = p_tenant_id
          AND policy_version_id = previous_version.policy_version_id;
    END IF;

    UPDATE public.ai_application_policy_versions
    SET status = 'active', last_activated_by = p_actor_subject, last_activated_at = now()
    WHERE tenant_id = p_tenant_id AND policy_version_id = target_version.policy_version_id
    RETURNING * INTO updated_version;

    event_name := CASE
        WHEN previous_version.policy_version_id IS NOT NULL
             AND previous_version.policy_version_id <> target_version.policy_version_id
             AND target_version.version_number < previous_version.version_number
        THEN 'rolled_back'
        ELSE 'activated'
    END;
    UPDATE public.ai_application_policies
    SET updated_at = now()
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id;

    INSERT INTO public.ai_application_policy_history
        (tenant_id, policy_id, policy_version_id, actor_subject, event_type, rationale, details)
    VALUES
        (p_tenant_id, p_policy_id, target_version.policy_version_id, p_actor_subject,
         event_name, btrim(p_rationale),
         jsonb_build_object('version_number', p_version_number,
             'previous_version_number', previous_version.version_number,
             'definition_digest', target_version.definition_digest));
    INSERT INTO public.audit_events
        (request_id, tenant_id, principal_id, event_type, action, resource_id,
         reason_code, details)
    VALUES
        (p_request_id, p_tenant_id, p_actor_subject, 'enterprise_policy_activated',
         'policy.activate', p_policy_id::text, event_name,
         jsonb_build_object('policy_id', p_policy_id, 'application_id', policy_row.application_id,
             'version_number', p_version_number,
             'previous_version_number', previous_version.version_number,
             'definition_digest', target_version.definition_digest));
    RETURN NEXT updated_version;
    RETURN;
END;
$paca_activate_application_policy_version$;

CREATE OR REPLACE FUNCTION public.paca_deactivate_ai_application_policy(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_policy_id UUID,
    p_rationale TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_deactivate_application_policy$
DECLARE
    active_version public.ai_application_policy_versions%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'policy deactivation identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_rationale IS NULL OR length(btrim(p_rationale)) < 12
       OR length(p_rationale) > 1000 THEN
        RAISE EXCEPTION 'policy deactivation rationale is required' USING ERRCODE = '22023';
    END IF;
    PERFORM 1 FROM public.ai_application_policies
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id FOR UPDATE;
    IF NOT FOUND THEN RETURN FALSE; END IF;
    IF EXISTS (
        SELECT 1
        FROM public.ai_application_policies AS policy
        JOIN public.authz_executions AS execution
          ON execution.tenant_id = policy.tenant_id
         AND execution.workload_application_id = policy.application_id
        WHERE policy.tenant_id = p_tenant_id
          AND policy.policy_id = p_policy_id
          AND execution.status = 'executing'
    ) THEN
        RAISE EXCEPTION 'AI application has an execution in progress'
            USING ERRCODE = '55006';
    END IF;
    SELECT v.* INTO active_version
    FROM public.ai_application_policy_versions AS v
    WHERE v.tenant_id = p_tenant_id AND v.policy_id = p_policy_id
      AND v.status = 'active' FOR UPDATE;
    IF NOT FOUND THEN RETURN FALSE; END IF;

    UPDATE public.ai_application_policy_versions SET status = 'approved'
    WHERE tenant_id = p_tenant_id
      AND policy_version_id = active_version.policy_version_id;
    UPDATE public.ai_application_policies SET updated_at = now()
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id;

    INSERT INTO public.ai_application_policy_history
        (tenant_id, policy_id, policy_version_id, actor_subject, event_type, rationale, details)
    VALUES
        (p_tenant_id, p_policy_id, active_version.policy_version_id, p_actor_subject,
         'deactivated', btrim(p_rationale),
         jsonb_build_object('version_number', active_version.version_number));
    INSERT INTO public.audit_events
        (request_id, tenant_id, principal_id, event_type, action, resource_id,
         reason_code, details)
    VALUES
        (p_request_id, p_tenant_id, p_actor_subject, 'enterprise_policy_deactivated',
         'policy.deactivate', p_policy_id::text, 'policy_deactivated',
         jsonb_build_object('policy_id', p_policy_id,
             'version_number', active_version.version_number));
    RETURN TRUE;
END;
$paca_deactivate_application_policy$;

-- Remove direct runtime object ownership/privileges and expose only the
-- reviewed SECURITY DEFINER transitions below through runtime_grants.sql.
REVOKE ALL ON TABLE public.ai_application_policies,
    public.ai_application_policy_versions,
    public.ai_application_policy_history FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE public.ai_application_policy_history_history_id_seq
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_lock_active_ai_application_policy(
    text, text, uuid
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_application_policy_version_mutation()
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_application_policy_history_mutation()
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_create_ai_application_policy(
    text, text, text, uuid, uuid, uuid, text, jsonb, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_create_ai_application_policy_version(
    text, text, text, uuid, uuid, jsonb, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_mark_ai_application_policy_tested(
    text, text, text, uuid, integer, text, jsonb
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_review_ai_application_policy_version(
    text, text, text, uuid, integer, text, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_activate_ai_application_policy_version(
    text, text, text, uuid, integer, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_deactivate_ai_application_policy(
    text, text, text, uuid, text
) FROM PUBLIC, paca_runtime;
COMMIT;
