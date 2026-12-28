-- Tenant-scoped policy inheritance for the PACA++ Enterprise AI Security prototype.
-- Apply after enterprise_policy.sql and before runtime_grants.sql.
-- Precedence: application policy (existing binding), department, environment, tenant.
-- A configured more-specific binding is authoritative: an inactive policy fails closed
-- and does not fall through to a less-specific scope.
BEGIN;
DO $paca_migration_guard$
BEGIN
    IF current_user = 'paca_runtime' THEN
        RAISE EXCEPTION 'policy_inheritance.sql must run as a trusted database administrator';
    END IF;
END
$paca_migration_guard$;

CREATE TABLE IF NOT EXISTS public.ai_policy_scope_assignments (
    tenant_id TEXT NOT NULL,
    assignment_id UUID NOT NULL,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('tenant', 'department', 'environment')),
    scope_value TEXT NOT NULL CHECK (scope_value <> '' AND length(scope_value) <= 128),
    policy_id UUID NOT NULL,
    created_by TEXT NOT NULL CHECK (created_by <> '' AND length(created_by) <= 256),
    updated_by TEXT NOT NULL CHECK (updated_by <> '' AND length(updated_by) <= 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, assignment_id),
    UNIQUE (tenant_id, scope_type, scope_value),
    FOREIGN KEY (tenant_id, policy_id)
        REFERENCES public.ai_application_policies (tenant_id, policy_id),
    CHECK (
        (scope_type = 'tenant' AND scope_value = '*')
        OR (scope_type <> 'tenant' AND scope_value <> '*')
    )
);

CREATE INDEX IF NOT EXISTS ai_policy_scope_assignments_policy_idx
    ON public.ai_policy_scope_assignments (tenant_id, policy_id);

ALTER TABLE public.ai_policy_scope_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_policy_scope_assignments FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_policy_scope_assignments_tenant_isolation
    ON public.ai_policy_scope_assignments;
CREATE POLICY ai_policy_scope_assignments_tenant_isolation
    ON public.ai_policy_scope_assignments
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_set_ai_policy_scope_assignment(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_assignment_id UUID,
    p_scope_type TEXT,
    p_scope_value TEXT,
    p_policy_id UUID
)
RETURNS SETOF public.ai_policy_scope_assignments
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_set_ai_policy_scope_assignment$
DECLARE
    policy_application_id UUID;
    result_row public.ai_policy_scope_assignments%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'policy assignment identity context mismatch' USING ERRCODE = '42501';
    END IF;
    -- The execution resolver takes this lock in shared mode. This exclusive lock
    -- prevents a newly inserted or changed more-specific assignment from appearing
    -- after a permit's policy snapshot but before its execution claim commits.
    PERFORM pg_advisory_xact_lock(
        hashtextextended('paca-policy-scope:' || p_tenant_id, 0)
    );
    IF p_assignment_id IS NULL OR p_policy_id IS NULL
       OR p_scope_type IS NULL OR p_scope_type NOT IN ('tenant', 'department', 'environment')
       OR p_scope_value IS NULL OR p_scope_value <> btrim(p_scope_value)
       OR length(p_scope_value) NOT BETWEEN 1 AND 128
       OR (p_scope_type = 'tenant' AND p_scope_value <> '*')
       OR (p_scope_type <> 'tenant' AND p_scope_value = '*') THEN
        RAISE EXCEPTION 'invalid policy scope assignment' USING ERRCODE = '22023';
    END IF;

    SELECT application_id INTO policy_application_id
    FROM public.ai_application_policies
    WHERE tenant_id = p_tenant_id AND policy_id = p_policy_id
    FOR SHARE;
    IF NOT FOUND OR NOT EXISTS (
        SELECT 1
        FROM public.ai_application_policy_versions v
        JOIN public.ai_applications a
          ON a.tenant_id = v.tenant_id
         AND a.application_id = policy_application_id
        WHERE v.tenant_id = p_tenant_id
          AND v.policy_id = p_policy_id
          AND v.status = 'active'
          AND a.status = 'approved'
    ) THEN
        RAISE EXCEPTION 'only a policy with an active version and approved source application can be assigned'
            USING ERRCODE = '22023';
    END IF;

    IF p_scope_type = 'department' AND NOT EXISTS (
        SELECT 1 FROM public.ai_applications
        WHERE tenant_id = p_tenant_id AND department_id = p_scope_value
    ) THEN
        RAISE EXCEPTION 'department scope does not exist in this tenant' USING ERRCODE = 'P0002';
    END IF;
    IF p_scope_type = 'environment' AND NOT EXISTS (
        SELECT 1 FROM public.ai_applications
        WHERE tenant_id = p_tenant_id AND environment = p_scope_value
    ) THEN
        RAISE EXCEPTION 'environment scope does not exist in this tenant' USING ERRCODE = 'P0002';
    END IF;

    INSERT INTO public.ai_policy_scope_assignments (
        tenant_id, assignment_id, scope_type, scope_value, policy_id,
        created_by, updated_by
    ) VALUES (
        p_tenant_id, p_assignment_id, p_scope_type, p_scope_value, p_policy_id,
        p_actor_subject, p_actor_subject
    )
    ON CONFLICT (tenant_id, scope_type, scope_value)
    DO UPDATE SET
        policy_id = EXCLUDED.policy_id,
        updated_by = EXCLUDED.updated_by,
        updated_at = now()
    RETURNING * INTO result_row;

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'enterprise_policy_scope_assigned',
        'policy.scope.assign', result_row.assignment_id::text, 'scope_policy_assigned',
        jsonb_build_object(
            'scope_type', result_row.scope_type,
            'scope_value', result_row.scope_value,
            'policy_id', result_row.policy_id
        )
    );
    RETURN NEXT result_row;
END;
$paca_set_ai_policy_scope_assignment$;

CREATE OR REPLACE FUNCTION public.paca_remove_ai_policy_scope_assignment(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_scope_type TEXT,
    p_scope_value TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_remove_ai_policy_scope_assignment$
DECLARE
    removed_row public.ai_policy_scope_assignments%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'policy assignment removal identity context mismatch' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(
        hashtextextended('paca-policy-scope:' || p_tenant_id, 0)
    );
    IF p_scope_type IS NULL OR p_scope_type NOT IN ('tenant', 'department', 'environment')
       OR p_scope_value IS NULL OR p_scope_value <> btrim(p_scope_value)
       OR length(p_scope_value) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'invalid policy scope assignment' USING ERRCODE = '22023';
    END IF;
    DELETE FROM public.ai_policy_scope_assignments
    WHERE tenant_id = p_tenant_id AND scope_type = p_scope_type
      AND scope_value = p_scope_value
    RETURNING * INTO removed_row;
    IF NOT FOUND THEN RETURN FALSE; END IF;

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'enterprise_policy_scope_removed',
        'policy.scope.remove', removed_row.assignment_id::text, 'scope_policy_removed',
        jsonb_build_object(
            'scope_type', removed_row.scope_type,
            'scope_value', removed_row.scope_value,
            'policy_id', removed_row.policy_id
        )
    );
    RETURN TRUE;
END;
$paca_remove_ai_policy_scope_assignment$;

-- Replace the direct-only lock with a deterministic inheritance resolver.
-- Existing per-application policies retain highest precedence.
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
    target_application public.ai_applications%ROWTYPE;
    selected_assignment public.ai_policy_scope_assignments%ROWTYPE;
    active_version public.ai_application_policy_versions%ROWTYPE;
    direct_policy_id UUID;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'active policy lock identity context mismatch' USING ERRCODE = '42501';
    END IF;
    -- Hold a shared tenant scope lock through the caller's permit/execution
    -- transaction. Assignment insertion/removal takes the exclusive counterpart.
    PERFORM pg_advisory_xact_lock_shared(
        hashtextextended('paca-policy-scope:' || p_tenant_id, 0)
    );
    IF p_application_id IS NULL THEN
        RAISE EXCEPTION 'active policy lock requires an application ID' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO target_application
    FROM public.ai_applications
    WHERE tenant_id = p_tenant_id AND application_id = p_application_id
    FOR SHARE;
    IF NOT FOUND OR target_application.status IS DISTINCT FROM 'approved' THEN
        RETURN;
    END IF;

    -- A direct binding is authoritative, including when it has no active version.
    SELECT policy_id INTO direct_policy_id
    FROM public.ai_application_policies
    WHERE tenant_id = p_tenant_id AND application_id = p_application_id
    FOR SHARE;
    IF FOUND THEN
        SELECT v.* INTO active_version
        FROM public.ai_application_policies p
        JOIN public.ai_application_policy_versions v
          ON v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
        JOIN public.ai_applications source_application
          ON source_application.tenant_id = p.tenant_id
         AND source_application.application_id = p.application_id
        WHERE p.tenant_id = p_tenant_id
          AND p.policy_id = direct_policy_id
          AND source_application.status = 'approved'
          AND v.status = 'active'
        FOR SHARE OF p, v, source_application;
        IF FOUND THEN RETURN NEXT active_version; END IF;
        RETURN;
    END IF;

    SELECT * INTO selected_assignment
    FROM public.ai_policy_scope_assignments
    WHERE tenant_id = p_tenant_id
      AND (
        (scope_type = 'department' AND target_application.department_id IS NOT NULL
             AND scope_value = target_application.department_id)
        OR (scope_type = 'environment' AND scope_value = target_application.environment)
        OR (scope_type = 'tenant' AND scope_value = '*')
      )
    ORDER BY CASE scope_type WHEN 'department' THEN 1 WHEN 'environment' THEN 2 ELSE 3 END
    LIMIT 1
    FOR SHARE;
    IF NOT FOUND THEN RETURN; END IF;

    SELECT v.* INTO active_version
    FROM public.ai_application_policies p
    JOIN public.ai_application_policy_versions v
      ON v.tenant_id = p.tenant_id AND v.policy_id = p.policy_id
    JOIN public.ai_applications source_application
      ON source_application.tenant_id = p.tenant_id
     AND source_application.application_id = p.application_id
    WHERE p.tenant_id = p_tenant_id
      AND p.policy_id = selected_assignment.policy_id
      AND source_application.status = 'approved'
      AND v.status = 'active'
    FOR SHARE OF p, v, source_application;
    IF FOUND THEN RETURN NEXT active_version; END IF;
    RETURN;
END;
$paca_lock_active_application_policy$;

REVOKE ALL ON TABLE public.ai_policy_scope_assignments FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_set_ai_policy_scope_assignment(
    text, text, text, uuid, text, text, uuid
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_remove_ai_policy_scope_assignment(
    text, text, text, text, text
) FROM PUBLIC, paca_runtime;
COMMIT;
