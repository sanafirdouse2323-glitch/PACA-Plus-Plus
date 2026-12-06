-- Additive tenant-scoped application policy catalog and assignment lifecycle.
-- Apply after incident_management.sql and before runtime_grants.sql.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- This migration's SECURITY DEFINER functions also touch the existing authorization
-- permit/audit tables. Require the same trusted owner as the registry reviewer.
DO $paca_policy_owner_guard$
DECLARE
    reviewer_owner NAME;
    object_owner_count INTEGER;
BEGIN
    SELECT pg_get_userbyid(proowner)
      INTO reviewer_owner
    FROM pg_proc
    WHERE oid = 'public.paca_review_ai_application(text,text,uuid,text,text,jsonb)'::regprocedure;

    SELECT count(DISTINCT pg_get_userbyid(c.relowner))
      INTO object_owner_count
    FROM pg_class AS c
    WHERE c.oid IN (
        'public.ai_applications'::regclass,
        'public.authz_permits'::regclass,
        'public.authz_executions'::regclass,
        'public.audit_events'::regclass
    );

    IF reviewer_owner IS DISTINCT FROM current_user
       OR object_owner_count <> 1
       OR NOT EXISTS (
            SELECT 1 FROM pg_class AS c
            WHERE c.oid = 'public.ai_applications'::regclass
              AND pg_get_userbyid(c.relowner) = current_user
       )
       OR NOT EXISTS (
            SELECT 1 FROM pg_class AS c
            WHERE c.oid = 'public.authz_permits'::regclass
              AND pg_get_userbyid(c.relowner) = current_user
       )
       OR NOT EXISTS (
            SELECT 1 FROM pg_class AS c
            WHERE c.oid = 'public.authz_executions'::regclass
              AND pg_get_userbyid(c.relowner) = current_user
       )
       OR NOT EXISTS (
            SELECT 1 FROM pg_class AS c
            WHERE c.oid = 'public.audit_events'::regclass
              AND pg_get_userbyid(c.relowner) = current_user
       ) THEN
        RAISE EXCEPTION 'policy migration must run as the trusted authorization schema owner';
    END IF;
END;
$paca_policy_owner_guard$;

CREATE OR REPLACE FUNCTION public.paca_validate_application_policy_rules(p_rules JSONB)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, public
AS $paca_validate_application_policy_rules$
DECLARE
    item JSONB;
    item_text TEXT;
    action_count INTEGER;
    tool_count INTEGER;
    distinct_count INTEGER;
BEGIN
    IF jsonb_typeof(p_rules) IS DISTINCT FROM 'object'
       OR (p_rules - ARRAY[
            'schema_version', 'allowed_actions', 'allowed_resource_kinds',
            'allowed_environments', 'allowed_tools'
       ]) <> '{}'::jsonb
       OR p_rules ->> 'schema_version' IS DISTINCT FROM '1'
       OR jsonb_typeof(p_rules -> 'allowed_actions') IS DISTINCT FROM 'array'
       OR jsonb_typeof(p_rules -> 'allowed_resource_kinds') IS DISTINCT FROM 'array'
       OR jsonb_typeof(p_rules -> 'allowed_environments') IS DISTINCT FROM 'array'
       OR jsonb_typeof(p_rules -> 'allowed_tools') IS DISTINCT FROM 'array' THEN
        RETURN FALSE;
    END IF;

    action_count := jsonb_array_length(p_rules -> 'allowed_actions');
    tool_count := jsonb_array_length(p_rules -> 'allowed_tools');
    IF action_count < 1 OR action_count > 5
       OR jsonb_array_length(p_rules -> 'allowed_resource_kinds') < 1
       OR jsonb_array_length(p_rules -> 'allowed_resource_kinds') > 3
       OR jsonb_array_length(p_rules -> 'allowed_environments') < 1
       OR jsonb_array_length(p_rules -> 'allowed_environments') > 10
       OR tool_count > 100 THEN
        RETURN FALSE;
    END IF;

    FOR item IN SELECT value FROM jsonb_array_elements(p_rules -> 'allowed_actions') LOOP
        IF jsonb_typeof(item) <> 'string' THEN
            RETURN FALSE;
        END IF;
        item_text := item #>> '{}';
        IF item_text NOT IN (
            'document.read', 'document.update', 'file.read', 'file.create', 'tool.invoke'
        ) THEN
            RETURN FALSE;
        END IF;
    END LOOP;

    SELECT count(DISTINCT value #>> '{}') INTO distinct_count
    FROM jsonb_array_elements(p_rules -> 'allowed_actions');
    IF distinct_count <> action_count THEN
        RETURN FALSE;
    END IF;

    FOR item IN SELECT value FROM jsonb_array_elements(p_rules -> 'allowed_resource_kinds') LOOP
        IF jsonb_typeof(item) <> 'string'
           OR item #>> '{}' NOT IN ('document', 'file', 'tool') THEN
            RETURN FALSE;
        END IF;
    END LOOP;
    SELECT count(DISTINCT value #>> '{}') INTO distinct_count
    FROM jsonb_array_elements(p_rules -> 'allowed_resource_kinds');
    IF distinct_count <> jsonb_array_length(p_rules -> 'allowed_resource_kinds') THEN
        RETURN FALSE;
    END IF;

    FOR item IN SELECT value FROM jsonb_array_elements(p_rules -> 'allowed_environments') LOOP
        IF jsonb_typeof(item) <> 'string' THEN
            RETURN FALSE;
        END IF;
        item_text := item #>> '{}';
        IF item_text !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' THEN
            RETURN FALSE;
        END IF;
    END LOOP;
    SELECT count(DISTINCT value #>> '{}') INTO distinct_count
    FROM jsonb_array_elements(p_rules -> 'allowed_environments');
    IF distinct_count <> jsonb_array_length(p_rules -> 'allowed_environments') THEN
        RETURN FALSE;
    END IF;

    FOR item IN SELECT value FROM jsonb_array_elements(p_rules -> 'allowed_tools') LOOP
        IF jsonb_typeof(item) <> 'string' THEN
            RETURN FALSE;
        END IF;
        item_text := item #>> '{}';
        IF item_text !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
            RETURN FALSE;
        END IF;
    END LOOP;
    SELECT count(DISTINCT value #>> '{}') INTO distinct_count
    FROM jsonb_array_elements(p_rules -> 'allowed_tools');
    IF distinct_count <> tool_count THEN
        RETURN FALSE;
    END IF;

    IF ('tool.invoke' = ANY(
        ARRAY(SELECT jsonb_array_elements_text(p_rules -> 'allowed_actions'))
    ) AND tool_count = 0) OR (
        NOT ('tool.invoke' = ANY(
            ARRAY(SELECT jsonb_array_elements_text(p_rules -> 'allowed_actions'))
        )) AND tool_count <> 0
    ) THEN
        RETURN FALSE;
    END IF;

    RETURN TRUE;
END;
$paca_validate_application_policy_rules$;
REVOKE ALL ON FUNCTION public.paca_validate_application_policy_rules(JSONB)
    FROM PUBLIC, paca_runtime;

CREATE TABLE IF NOT EXISTS public.ai_policies (
    tenant_id TEXT NOT NULL,
    policy_id UUID NOT NULL,
    name TEXT NOT NULL CHECK (name = btrim(name) AND length(name) BETWEEN 1 AND 160),
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 2000),
    created_by TEXT NOT NULL CHECK (created_by = btrim(created_by) AND length(created_by) BETWEEN 1 AND 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, policy_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS ai_policies_tenant_name_idx
    ON public.ai_policies (tenant_id, lower(name));

CREATE TABLE IF NOT EXISTS public.ai_policy_versions (
    tenant_id TEXT NOT NULL,
    policy_id UUID NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    rules JSONB NOT NULL CHECK (public.paca_validate_application_policy_rules(rules)),
    rules_sha256 CHAR(64) NOT NULL CHECK (rules_sha256 ~ '^[0-9a-f]{64}$'),
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'approved', 'rejected')),
    created_by TEXT NOT NULL CHECK (created_by = btrim(created_by) AND length(created_by) BETWEEN 1 AND 256),
    reviewed_by TEXT,
    review_rationale TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    reviewed_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, policy_id, version),
    FOREIGN KEY (tenant_id, policy_id)
        REFERENCES public.ai_policies (tenant_id, policy_id),
    CHECK (
        (status = 'draft' AND reviewed_by IS NULL AND review_rationale IS NULL AND reviewed_at IS NULL)
        OR
        (status IN ('approved', 'rejected')
         AND reviewed_by IS NOT NULL AND review_rationale IS NOT NULL AND reviewed_at IS NOT NULL)
    )
);
CREATE INDEX IF NOT EXISTS ai_policy_versions_tenant_policy_idx
    ON public.ai_policy_versions (tenant_id, policy_id, version DESC);

CREATE TABLE IF NOT EXISTS public.ai_policy_version_history (
    history_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    policy_id UUID NOT NULL,
    version INTEGER NOT NULL,
    actor_subject TEXT NOT NULL CHECK (length(actor_subject) BETWEEN 1 AND 256),
    event_type TEXT NOT NULL CHECK (event_type IN ('created', 'approved', 'rejected')),
    rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 1 AND 1000),
    previous_state JSONB,
    new_state JSONB NOT NULL CHECK (jsonb_typeof(new_state) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, policy_id, version)
        REFERENCES public.ai_policy_versions (tenant_id, policy_id, version)
);
CREATE INDEX IF NOT EXISTS ai_policy_version_history_idx
    ON public.ai_policy_version_history (tenant_id, policy_id, version, occurred_at DESC, history_id DESC);

CREATE TABLE IF NOT EXISTS public.ai_application_policy_assignments (
    tenant_id TEXT NOT NULL,
    application_id UUID NOT NULL,
    policy_id UUID NOT NULL,
    policy_version INTEGER NOT NULL,
    rules_sha256 CHAR(64) NOT NULL CHECK (rules_sha256 ~ '^[0-9a-f]{64}$'),
    assignment_version INTEGER NOT NULL DEFAULT 1 CHECK (assignment_version > 0),
    assigned_by TEXT NOT NULL CHECK (assigned_by = btrim(assigned_by) AND length(assigned_by) BETWEEN 1 AND 256),
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, application_id),
    FOREIGN KEY (tenant_id, application_id)
        REFERENCES public.ai_applications (tenant_id, application_id),
    FOREIGN KEY (tenant_id, policy_id, policy_version)
        REFERENCES public.ai_policy_versions (tenant_id, policy_id, version)
);
CREATE INDEX IF NOT EXISTS ai_application_policy_assignments_policy_idx
    ON public.ai_application_policy_assignments (tenant_id, policy_id, policy_version);

CREATE TABLE IF NOT EXISTS public.ai_application_policy_assignment_history (
    history_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    application_id UUID NOT NULL,
    actor_subject TEXT NOT NULL CHECK (length(actor_subject) BETWEEN 1 AND 256),
    event_type TEXT NOT NULL CHECK (event_type IN ('assigned', 'reassigned')),
    expected_previous_version INTEGER NOT NULL CHECK (expected_previous_version >= 0),
    rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 12 AND 1000),
    previous_state JSONB,
    new_state JSONB NOT NULL CHECK (jsonb_typeof(new_state) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, application_id)
        REFERENCES public.ai_applications (tenant_id, application_id)
);
CREATE INDEX IF NOT EXISTS ai_application_policy_assignment_history_idx
    ON public.ai_application_policy_assignment_history
       (tenant_id, application_id, occurred_at DESC, history_id DESC);

ALTER TABLE public.ai_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_policies_tenant_isolation ON public.ai_policies;
CREATE POLICY ai_policies_tenant_isolation ON public.ai_policies
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

ALTER TABLE public.ai_policy_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_policy_versions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_policy_versions_tenant_isolation ON public.ai_policy_versions;
CREATE POLICY ai_policy_versions_tenant_isolation ON public.ai_policy_versions
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

ALTER TABLE public.ai_policy_version_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_policy_version_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_policy_version_history_tenant_isolation ON public.ai_policy_version_history;
CREATE POLICY ai_policy_version_history_tenant_isolation ON public.ai_policy_version_history
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

ALTER TABLE public.ai_application_policy_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_application_policy_assignments FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_application_policy_assignments_tenant_isolation
    ON public.ai_application_policy_assignments;
CREATE POLICY ai_application_policy_assignments_tenant_isolation
    ON public.ai_application_policy_assignments
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

ALTER TABLE public.ai_application_policy_assignment_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_application_policy_assignment_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_application_policy_assignment_history_tenant_isolation
    ON public.ai_application_policy_assignment_history;
CREATE POLICY ai_application_policy_assignment_history_tenant_isolation
    ON public.ai_application_policy_assignment_history
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_reject_ai_policy_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_ai_policy_history_guard$
BEGIN
    RAISE EXCEPTION 'AI policy history is append-only';
END;
$paca_ai_policy_history_guard$;
DROP TRIGGER IF EXISTS ai_policy_version_history_no_mutation
    ON public.ai_policy_version_history;
CREATE TRIGGER ai_policy_version_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_policy_version_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_policy_history_mutation();
DROP TRIGGER IF EXISTS ai_application_policy_assignment_history_no_mutation
    ON public.ai_application_policy_assignment_history;
CREATE TRIGGER ai_application_policy_assignment_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_application_policy_assignment_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_policy_history_mutation();

CREATE OR REPLACE FUNCTION public.paca_guard_ai_policy_version_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_ai_policy_version_guard$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.policy_id IS DISTINCT FROM OLD.policy_id
       OR NEW.version IS DISTINCT FROM OLD.version
       OR NEW.rules IS DISTINCT FROM OLD.rules
       OR NEW.rules_sha256 IS DISTINCT FROM OLD.rules_sha256
       OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR OLD.status <> 'draft'
       OR NEW.status NOT IN ('approved', 'rejected') THEN
        RAISE EXCEPTION 'AI policy version content is immutable; create a new version'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$paca_guard_ai_policy_version_update$;
DROP TRIGGER IF EXISTS ai_policy_versions_immutable_content ON public.ai_policy_versions;
CREATE TRIGGER ai_policy_versions_immutable_content
    BEFORE UPDATE ON public.ai_policy_versions
    FOR EACH ROW EXECUTE FUNCTION public.paca_guard_ai_policy_version_update();

CREATE OR REPLACE FUNCTION public.paca_create_ai_policy(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_policy_id UUID,
    p_name TEXT,
    p_description TEXT,
    p_rules JSONB
)
RETURNS SETOF public.ai_policy_versions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_create_ai_policy$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    policy_version_row public.ai_policy_versions%ROWTYPE;
    rules_hash TEXT;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'AI policy creation identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_policy_id IS NULL
       OR p_name IS NULL OR p_name <> btrim(p_name) OR length(p_name) NOT BETWEEN 1 AND 160
       OR p_description IS NULL OR length(p_description) NOT BETWEEN 1 AND 2000
       OR NOT public.paca_validate_application_policy_rules(p_rules) THEN
        RAISE EXCEPTION 'invalid AI policy definition' USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.ai_policies (tenant_id, policy_id, name, description, created_by)
    VALUES (p_tenant_id, p_policy_id, p_name, p_description, p_actor_subject);

    rules_hash := encode(digest(convert_to(p_rules::text, 'UTF8'), 'sha256'), 'hex');
    INSERT INTO public.ai_policy_versions (
        tenant_id, policy_id, version, rules, rules_sha256, status, created_by
    ) VALUES (
        p_tenant_id, p_policy_id, 1, p_rules, rules_hash, 'draft', p_actor_subject
    )
    RETURNING * INTO policy_version_row;

    INSERT INTO public.ai_policy_version_history (
        tenant_id, policy_id, version, actor_subject, event_type, rationale,
        previous_state, new_state
    ) VALUES (
        p_tenant_id, p_policy_id, 1, p_actor_subject, 'created',
        'Initial immutable policy version created as draft', NULL, to_jsonb(policy_version_row)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_policy_created',
        'ai_policy.create', p_policy_id::text, 'policy_draft_created',
        jsonb_build_object('policy_id', p_policy_id, 'version', 1, 'rules_sha256', rules_hash)
    );

    RETURN NEXT policy_version_row;
    RETURN;
END;
$paca_create_ai_policy$;

CREATE OR REPLACE FUNCTION public.paca_create_ai_policy_version(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_policy_id UUID,
    p_rules JSONB
)
RETURNS SETOF public.ai_policy_versions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_create_ai_policy_version$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    policy_row public.ai_policies%ROWTYPE;
    policy_version_row public.ai_policy_versions%ROWTYPE;
    next_version INTEGER;
    rules_hash TEXT;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'AI policy version creation identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_policy_id IS NULL OR NOT public.paca_validate_application_policy_rules(p_rules) THEN
        RAISE EXCEPTION 'invalid AI policy version rules' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO policy_row
    FROM public.ai_policies
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    SELECT COALESCE(MAX(version), 0) + 1 INTO next_version
    FROM public.ai_policy_versions
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id;

    rules_hash := encode(digest(convert_to(p_rules::text, 'UTF8'), 'sha256'), 'hex');
    INSERT INTO public.ai_policy_versions (
        tenant_id, policy_id, version, rules, rules_sha256, status, created_by
    ) VALUES (
        p_tenant_id, p_policy_id, next_version, p_rules, rules_hash, 'draft', p_actor_subject
    )
    RETURNING * INTO policy_version_row;

    INSERT INTO public.ai_policy_version_history (
        tenant_id, policy_id, version, actor_subject, event_type, rationale,
        previous_state, new_state
    ) VALUES (
        p_tenant_id, p_policy_id, next_version, p_actor_subject, 'created',
        'New immutable policy version created as draft', NULL, to_jsonb(policy_version_row)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_policy_version_created',
        'ai_policy.version.create', p_policy_id::text, 'policy_draft_created',
        jsonb_build_object('policy_id', p_policy_id, 'version', next_version,
                           'rules_sha256', rules_hash)
    );

    RETURN NEXT policy_version_row;
    RETURN;
END;
$paca_create_ai_policy_version$;

CREATE OR REPLACE FUNCTION public.paca_review_ai_policy_version(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_policy_id UUID,
    p_policy_version INTEGER,
    p_new_status TEXT,
    p_rationale TEXT
)
RETURNS SETOF public.ai_policy_versions
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_review_ai_policy_version$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    current_row public.ai_policy_versions%ROWTYPE;
    updated_row public.ai_policy_versions%ROWTYPE;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'AI policy review identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_policy_id IS NULL OR p_policy_version IS NULL OR p_policy_version < 1
       OR p_new_status IS NULL OR p_new_status NOT IN ('approved', 'rejected')
       OR p_rationale IS NULL OR length(btrim(p_rationale)) < 12 OR length(p_rationale) > 1000 THEN
        RAISE EXCEPTION 'invalid AI policy review fields' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO current_row
    FROM public.ai_policy_versions
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id AND version = p_policy_version
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF current_row.status <> 'draft' THEN
        RAISE EXCEPTION 'only draft AI policy versions may be reviewed' USING ERRCODE = '22023';
    END IF;
    IF p_new_status = 'approved' AND p_actor_subject = current_row.created_by THEN
        RAISE EXCEPTION 'AI policy version cannot be approved by its author' USING ERRCODE = '22023';
    END IF;

    UPDATE public.ai_policy_versions
    SET status = p_new_status,
        reviewed_by = p_actor_subject,
        review_rationale = btrim(p_rationale),
        reviewed_at = now()
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id AND version = p_policy_version
    RETURNING * INTO updated_row;

    INSERT INTO public.ai_policy_version_history (
        tenant_id, policy_id, version, actor_subject, event_type, rationale,
        previous_state, new_state
    ) VALUES (
        p_tenant_id, p_policy_id, p_policy_version, p_actor_subject, p_new_status,
        btrim(p_rationale), to_jsonb(current_row), to_jsonb(updated_row)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_policy_version_reviewed',
        'ai_policy.version.review', p_policy_id::text, p_new_status,
        jsonb_build_object('policy_id', p_policy_id, 'version', p_policy_version,
                           'rules_sha256', updated_row.rules_sha256)
    );

    RETURN NEXT updated_row;
    RETURN;
END;
$paca_review_ai_policy_version$;

CREATE OR REPLACE FUNCTION public.paca_assign_ai_policy(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_application_id UUID,
    p_policy_id UUID,
    p_policy_version INTEGER,
    p_expected_assignment_version INTEGER,
    p_rationale TEXT
)
RETURNS SETOF public.ai_application_policy_assignments
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_assign_ai_policy$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    application_row public.ai_applications%ROWTYPE;
    policy_row public.ai_policy_versions%ROWTYPE;
    current_assignment public.ai_application_policy_assignments%ROWTYPE;
    updated_assignment public.ai_application_policy_assignments%ROWTYPE;
    revoked_permit RECORD;
    previous_snapshot JSONB;
    next_assignment_version INTEGER;
    history_event TEXT;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'AI policy assignment identity context mismatch' USING ERRCODE = '42501';
    END IF;
    IF p_application_id IS NULL OR p_policy_id IS NULL
       OR p_policy_version IS NULL OR p_policy_version < 1
       OR p_expected_assignment_version IS NULL OR p_expected_assignment_version < 0
       OR p_rationale IS NULL OR length(btrim(p_rationale)) < 12 OR length(p_rationale) > 1000 THEN
        RAISE EXCEPTION 'invalid AI policy assignment fields' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO application_row
    FROM public.ai_applications
    WHERE tenant_id = p_tenant_id AND application_id = p_application_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF application_row.status = 'revoked' THEN
        RAISE EXCEPTION 'revoked AI applications cannot receive policy assignments'
            USING ERRCODE = '22023';
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.authz_executions AS execution
        WHERE execution.tenant_id = p_tenant_id
          AND execution.workload_application_id = p_application_id
          AND execution.status = 'executing'
    ) THEN
        RAISE EXCEPTION 'AI application has an execution in progress'
            USING ERRCODE = '55006';
    END IF;

    SELECT * INTO policy_row
    FROM public.ai_policy_versions
    WHERE tenant_id = p_tenant_id
      AND policy_id = p_policy_id
      AND version = p_policy_version
    FOR SHARE;
    IF NOT FOUND OR policy_row.status <> 'approved' THEN
        RAISE EXCEPTION 'only approved AI policy versions may be assigned'
            USING ERRCODE = '22023';
    END IF;

    SELECT * INTO current_assignment
    FROM public.ai_application_policy_assignments
    WHERE tenant_id = p_tenant_id AND application_id = p_application_id
    FOR UPDATE;

    IF NOT FOUND THEN
        IF p_expected_assignment_version <> 0 THEN
            RAISE EXCEPTION 'AI policy assignment version conflict' USING ERRCODE = '40001';
        END IF;
        next_assignment_version := 1;
        history_event := 'assigned';
        previous_snapshot := NULL;
    ELSE
        IF current_assignment.assignment_version <> p_expected_assignment_version THEN
            RAISE EXCEPTION 'AI policy assignment version conflict' USING ERRCODE = '40001';
        END IF;
        IF current_assignment.policy_id = p_policy_id
           AND current_assignment.policy_version = p_policy_version
           AND current_assignment.rules_sha256 = policy_row.rules_sha256 THEN
            RAISE EXCEPTION 'AI policy version is already assigned' USING ERRCODE = '22023';
        END IF;
        next_assignment_version := current_assignment.assignment_version + 1;
        history_event := 'reassigned';
        previous_snapshot := to_jsonb(current_assignment);
    END IF;

    INSERT INTO public.ai_application_policy_assignments (
        tenant_id, application_id, policy_id, policy_version, rules_sha256,
        assignment_version, assigned_by
    ) VALUES (
        p_tenant_id, p_application_id, p_policy_id, p_policy_version, policy_row.rules_sha256,
        next_assignment_version, p_actor_subject
    )
    ON CONFLICT (tenant_id, application_id)
    DO UPDATE SET
        policy_id = EXCLUDED.policy_id,
        policy_version = EXCLUDED.policy_version,
        rules_sha256 = EXCLUDED.rules_sha256,
        assignment_version = EXCLUDED.assignment_version,
        assigned_by = EXCLUDED.assigned_by,
        assigned_at = now()
    RETURNING * INTO updated_assignment;

    FOR revoked_permit IN
        UPDATE public.authz_permits
        SET status = 'revoked', updated_at = now()
        WHERE tenant_id = p_tenant_id
          AND workload_application_id = p_application_id
          AND status = 'issued'
        RETURNING permit_id, principal_id, action, resource_id, policy_revision,
                  arguments_digest, context_digest
    LOOP
        INSERT INTO public.audit_events (
            request_id, tenant_id, principal_id, event_type, action, resource_id,
            permit_id, reason_code, policy_revision, arguments_digest, context_digest,
            details
        ) VALUES (
            p_request_id, p_tenant_id, revoked_permit.principal_id,
            'permit_revoked', revoked_permit.action, revoked_permit.resource_id,
            revoked_permit.permit_id, 'application_policy_reassigned',
            revoked_permit.policy_revision, revoked_permit.arguments_digest,
            revoked_permit.context_digest,
            jsonb_build_object('application_id', p_application_id,
                               'policy_id', p_policy_id, 'policy_version', p_policy_version)
        );
    END LOOP;

    INSERT INTO public.ai_application_policy_assignment_history (
        tenant_id, application_id, actor_subject, event_type,
        expected_previous_version, rationale, previous_state, new_state
    ) VALUES (
        p_tenant_id, p_application_id, p_actor_subject, history_event,
        p_expected_assignment_version, btrim(p_rationale),
        previous_snapshot, to_jsonb(updated_assignment)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_application_policy_assigned',
        'ai_policy.assign', p_application_id::text, history_event,
        jsonb_build_object('application_id', p_application_id,
                           'policy_id', p_policy_id,
                           'policy_version', p_policy_version,
                           'rules_sha256', policy_row.rules_sha256,
                           'assignment_version', next_assignment_version)
    );

    RETURN NEXT updated_assignment;
    RETURN;
END;
$paca_assign_ai_policy$;

-- Migration owner must remain the owner of the helper and SECURITY DEFINER functions.
ALTER FUNCTION public.paca_validate_application_policy_rules(jsonb) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_ai_policy_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_guard_ai_policy_version_update() OWNER TO CURRENT_USER;
ALTER TABLE public.ai_policies OWNER TO CURRENT_USER;
ALTER TABLE public.ai_policy_versions OWNER TO CURRENT_USER;
ALTER TABLE public.ai_policy_version_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_policy_version_history_history_id_seq OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_policy_assignments OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_policy_assignment_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_application_policy_assignment_history_history_id_seq OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_create_ai_policy(text, text, text, uuid, text, text, jsonb)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_create_ai_policy_version(text, text, text, uuid, jsonb)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_review_ai_policy_version(text, text, text, uuid, integer, text, text)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_assign_ai_policy(text, text, text, uuid, uuid, integer, integer, text)
    OWNER TO CURRENT_USER;

REVOKE ALL ON TABLE public.ai_policies, public.ai_policy_versions,
    public.ai_policy_version_history, public.ai_application_policy_assignments,
    public.ai_application_policy_assignment_history FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE public.ai_policy_version_history_history_id_seq,
    public.ai_application_policy_assignment_history_history_id_seq FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_validate_application_policy_rules(jsonb)
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_policy_history_mutation()
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_guard_ai_policy_version_update()
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_create_ai_policy(text, text, text, uuid, text, text, jsonb)
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_create_ai_policy_version(text, text, text, uuid, jsonb)
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_review_ai_policy_version(text, text, text, uuid, integer, text, text)
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_assign_ai_policy(text, text, text, uuid, uuid, integer, integer, text)
    FROM PUBLIC, paca_runtime;

COMMIT;
