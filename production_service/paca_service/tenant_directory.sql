-- Tenant-managed directory roster used to validate governance owners/assignees.
-- This is a PACA-local roster of trusted OIDC subject identifiers, not an IdP sync service.
-- Enforcement is explicitly enabled per tenant after the roster has been populated.
BEGIN;
DO $paca_migration_guard$
BEGIN
    IF current_user = 'paca_runtime' THEN
        RAISE EXCEPTION 'tenant_directory.sql must run as a trusted database administrator';
    END IF;
END
$paca_migration_guard$;

CREATE TABLE IF NOT EXISTS public.ai_tenant_directory_members (
    tenant_id TEXT NOT NULL,
    subject TEXT NOT NULL CHECK (subject = btrim(subject) AND length(subject) BETWEEN 1 AND 256),
    display_name TEXT NOT NULL CHECK (display_name = btrim(display_name) AND length(display_name) BETWEEN 1 AND 160),
    department_id TEXT CHECK (department_id IS NULL OR (department_id = btrim(department_id) AND length(department_id) BETWEEN 1 AND 128)),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    created_by TEXT NOT NULL CHECK (created_by = btrim(created_by) AND length(created_by) BETWEEN 1 AND 256),
    updated_by TEXT NOT NULL CHECK (updated_by = btrim(updated_by) AND length(updated_by) BETWEEN 1 AND 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, subject)
);
CREATE INDEX IF NOT EXISTS ai_tenant_directory_department_status_idx
    ON public.ai_tenant_directory_members (tenant_id, department_id, status);

CREATE TABLE IF NOT EXISTS public.ai_tenant_directory_settings (
    tenant_id TEXT PRIMARY KEY,
    enforcement_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by TEXT NOT NULL CHECK (updated_by = btrim(updated_by) AND length(updated_by) BETWEEN 1 AND 256),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.ai_tenant_directory_history (
    history_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    actor_subject TEXT NOT NULL CHECK (actor_subject = btrim(actor_subject) AND length(actor_subject) BETWEEN 1 AND 256),
    event_type TEXT NOT NULL CHECK (event_type IN ('member_upserted', 'enforcement_changed')),
    rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 1 AND 500),
    snapshot JSONB NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ai_tenant_directory_history_idx
    ON public.ai_tenant_directory_history (tenant_id, subject, history_id DESC);

ALTER TABLE public.ai_tenant_directory_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_tenant_directory_members FORCE ROW LEVEL SECURITY;
ALTER TABLE public.ai_tenant_directory_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_tenant_directory_settings FORCE ROW LEVEL SECURITY;
ALTER TABLE public.ai_tenant_directory_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_tenant_directory_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_tenant_directory_members_tenant_isolation ON public.ai_tenant_directory_members;
CREATE POLICY ai_tenant_directory_members_tenant_isolation ON public.ai_tenant_directory_members
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());
DROP POLICY IF EXISTS ai_tenant_directory_settings_tenant_isolation ON public.ai_tenant_directory_settings;
CREATE POLICY ai_tenant_directory_settings_tenant_isolation ON public.ai_tenant_directory_settings
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());
DROP POLICY IF EXISTS ai_tenant_directory_history_tenant_isolation ON public.ai_tenant_directory_history;
CREATE POLICY ai_tenant_directory_history_tenant_isolation ON public.ai_tenant_directory_history
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_reject_ai_tenant_directory_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_directory_history_guard$
BEGIN
    RAISE EXCEPTION 'ai_tenant_directory_history is append-only' USING ERRCODE = '42501';
END;
$paca_directory_history_guard$;
DROP TRIGGER IF EXISTS ai_tenant_directory_history_no_mutation ON public.ai_tenant_directory_history;
CREATE TRIGGER ai_tenant_directory_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_tenant_directory_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_tenant_directory_history_mutation();

CREATE OR REPLACE FUNCTION public.paca_upsert_ai_tenant_directory_member(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_subject TEXT,
    p_display_name TEXT,
    p_department_id TEXT,
    p_status TEXT
)
RETURNS SETOF public.ai_tenant_directory_members
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_upsert_ai_tenant_directory_member$
DECLARE
    member_row public.ai_tenant_directory_members%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'tenant directory identity context mismatch' USING ERRCODE = '42501';
    END IF;
    -- Serialize roster mutations with assignment writes for this tenant. Without
    -- this shared lock, a member could be deactivated concurrently with a new
    -- risk/task/incident assignment after the EXISTS checks below.
    PERFORM pg_advisory_xact_lock(
        hashtextextended('paca-tenant-directory:' || p_tenant_id, 0)
    );
    IF p_subject IS NULL OR p_subject <> btrim(p_subject) OR length(p_subject) NOT BETWEEN 1 AND 256
       OR p_display_name IS NULL OR p_display_name <> btrim(p_display_name)
          OR length(p_display_name) NOT BETWEEN 1 AND 160
       OR (p_department_id IS NOT NULL AND
           (p_department_id <> btrim(p_department_id) OR length(p_department_id) NOT BETWEEN 1 AND 128))
       OR p_status IS NULL OR p_status NOT IN ('active', 'inactive') THEN
        RAISE EXCEPTION 'invalid tenant directory member fields' USING ERRCODE = '22023';
    END IF;

    IF p_status = 'inactive' AND COALESCE((
        SELECT enforcement_enabled
        FROM public.ai_tenant_directory_settings
        WHERE tenant_id = p_tenant_id
    ), FALSE) AND (
        EXISTS (
            SELECT 1 FROM public.ai_risks
            WHERE tenant_id = p_tenant_id AND owner_subject = p_subject
              AND status NOT IN ('accepted', 'closed')
        )
        OR EXISTS (
            SELECT 1 FROM public.ai_risk_mitigations
            WHERE tenant_id = p_tenant_id AND owner_subject = p_subject
              AND status IN ('open', 'in_progress')
        )
        OR EXISTS (
            SELECT 1 FROM public.security_incidents
            WHERE tenant_id = p_tenant_id AND assigned_to = p_subject
              AND status NOT IN ('resolved', 'closed')
        )
    ) THEN
        RAISE EXCEPTION 'directory member has active risk, mitigation or incident assignments; reassign them before deactivation'
            USING ERRCODE = '23514';
    END IF;

    INSERT INTO public.ai_tenant_directory_members (
        tenant_id, subject, display_name, department_id, status, created_by, updated_by
    ) VALUES (
        p_tenant_id, p_subject, p_display_name, p_department_id, p_status, p_actor_subject, p_actor_subject
    )
    ON CONFLICT (tenant_id, subject)
    DO UPDATE SET
        display_name = EXCLUDED.display_name,
        department_id = EXCLUDED.department_id,
        status = EXCLUDED.status,
        updated_by = EXCLUDED.updated_by,
        updated_at = now()
    RETURNING * INTO member_row;

    INSERT INTO public.ai_tenant_directory_history (
        tenant_id, subject, actor_subject, event_type, rationale, snapshot
    ) VALUES (
        p_tenant_id, p_subject, p_actor_subject, 'member_upserted',
        'Tenant directory member created or updated',
        to_jsonb(member_row)
    );
    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'tenant_directory_member_upserted',
        'directory.member.upsert', p_subject, 'directory_member_updated',
        jsonb_build_object('subject', p_subject, 'status', p_status, 'department_id', p_department_id)
    );
    RETURN NEXT member_row;
END;
$paca_upsert_ai_tenant_directory_member$;

CREATE OR REPLACE FUNCTION public.paca_set_ai_tenant_directory_enforcement(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_enabled BOOLEAN
)
RETURNS SETOF public.ai_tenant_directory_settings
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_set_ai_tenant_directory_enforcement$
DECLARE
    settings_row public.ai_tenant_directory_settings%ROWTYPE;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'tenant directory settings identity context mismatch' USING ERRCODE = '42501';
    END IF;
    -- Share the same transaction lock as roster upserts and assignment triggers.
    PERFORM pg_advisory_xact_lock(
        hashtextextended('paca-tenant-directory:' || p_tenant_id, 0)
    );
    IF p_enabled IS NULL THEN
        RAISE EXCEPTION 'directory enforcement state is required' USING ERRCODE = '22023';
    END IF;
    IF p_enabled AND NOT EXISTS (
        SELECT 1 FROM public.ai_tenant_directory_members
        WHERE tenant_id = p_tenant_id AND status = 'active'
    ) THEN
        RAISE EXCEPTION 'directory enforcement requires at least one active member' USING ERRCODE = '22023';
    END IF;
    IF p_enabled AND (
        EXISTS (
            SELECT 1
            FROM public.ai_risks r
            LEFT JOIN public.ai_tenant_directory_members m
              ON m.tenant_id = r.tenant_id
             AND m.subject = r.owner_subject
             AND m.status = 'active'
            WHERE r.tenant_id = p_tenant_id
              AND r.status NOT IN ('accepted', 'closed')
              AND r.owner_subject IS NOT NULL
              AND m.subject IS NULL
        )
        OR EXISTS (
            SELECT 1
            FROM public.ai_risk_mitigations mtn
            LEFT JOIN public.ai_tenant_directory_members m
              ON m.tenant_id = mtn.tenant_id
             AND m.subject = mtn.owner_subject
             AND m.status = 'active'
            WHERE mtn.tenant_id = p_tenant_id
              AND mtn.status IN ('open', 'in_progress')
              AND mtn.owner_subject IS NOT NULL
              AND m.subject IS NULL
        )
        OR EXISTS (
            SELECT 1
            FROM public.security_incidents i
            LEFT JOIN public.ai_tenant_directory_members m
              ON m.tenant_id = i.tenant_id
             AND m.subject = i.assigned_to
             AND m.status = 'active'
            WHERE i.tenant_id = p_tenant_id
              AND i.status NOT IN ('resolved', 'closed')
              AND i.assigned_to IS NOT NULL
              AND m.subject IS NULL
        )
    ) THEN
        RAISE EXCEPTION 'active risk, mitigation or incident assignments must belong to active directory members before enforcement is enabled'
            USING ERRCODE = '23514';
    END IF;

    INSERT INTO public.ai_tenant_directory_settings (
        tenant_id, enforcement_enabled, updated_by
    ) VALUES (p_tenant_id, p_enabled, p_actor_subject)
    ON CONFLICT (tenant_id)
    DO UPDATE SET
        enforcement_enabled = EXCLUDED.enforcement_enabled,
        updated_by = EXCLUDED.updated_by,
        updated_at = now()
    RETURNING * INTO settings_row;

    INSERT INTO public.ai_tenant_directory_history (
        tenant_id, subject, actor_subject, event_type, rationale, snapshot
    ) VALUES (
        p_tenant_id, '*', p_actor_subject, 'enforcement_changed',
        'Tenant directory enforcement setting changed',
        to_jsonb(settings_row)
    );
    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'tenant_directory_enforcement_changed',
        'directory.enforcement.set', p_tenant_id,
        CASE WHEN p_enabled THEN 'directory_enforcement_enabled' ELSE 'directory_enforcement_disabled' END,
        jsonb_build_object('enabled', p_enabled)
    );
    RETURN NEXT settings_row;
END;
$paca_set_ai_tenant_directory_enforcement$;

CREATE OR REPLACE FUNCTION public.paca_require_active_directory_member()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_require_active_directory_member$
DECLARE
    enforcement_enabled BOOLEAN;
    member_subject TEXT;
BEGIN
    IF TG_TABLE_NAME NOT IN ('ai_risks', 'ai_risk_mitigations', 'security_incidents') THEN
        RAISE EXCEPTION 'directory validation trigger attached to unsupported table'
            USING ERRCODE = '22023';
    END IF;
    -- This is the same lock used by directory administration. It makes checking
    -- an active member and writing an assignment atomic against roster changes.
    PERFORM pg_advisory_xact_lock(
        hashtextextended('paca-tenant-directory:' || NEW.tenant_id, 0)
    );
    SELECT settings.enforcement_enabled INTO enforcement_enabled
    FROM public.ai_tenant_directory_settings settings
    WHERE settings.tenant_id = NEW.tenant_id;
    IF NOT COALESCE(enforcement_enabled, FALSE) THEN RETURN NEW; END IF;

    IF TG_TABLE_NAME = 'ai_risks' THEN
        member_subject := NEW.owner_subject;
        IF TG_OP = 'UPDATE'
           AND OLD.owner_subject IS NOT DISTINCT FROM NEW.owner_subject
           AND NEW.status IN ('accepted', 'closed') THEN
            RETURN NEW;
        END IF;
    ELSIF TG_TABLE_NAME = 'ai_risk_mitigations' THEN
        member_subject := NEW.owner_subject;
        IF TG_OP = 'UPDATE'
           AND OLD.owner_subject IS NOT DISTINCT FROM NEW.owner_subject
           AND NEW.status NOT IN ('open', 'in_progress') THEN
            RETURN NEW;
        END IF;
    ELSIF TG_TABLE_NAME = 'security_incidents' THEN
        member_subject := NEW.assigned_to;
        IF TG_OP = 'UPDATE'
           AND OLD.assigned_to IS NOT DISTINCT FROM NEW.assigned_to
           AND NEW.status IN ('resolved', 'closed') THEN
            RETURN NEW;
        END IF;
    ELSE
        RAISE EXCEPTION 'directory validation trigger attached to unsupported table'
            USING ERRCODE = '22023';
    END IF;

    IF member_subject IS NULL THEN RETURN NEW; END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.ai_tenant_directory_members member
        WHERE member.tenant_id = NEW.tenant_id
          AND member.subject = member_subject
          AND member.status = 'active'
    ) THEN
        RAISE EXCEPTION 'owner or assignee must be an active tenant directory member'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$paca_require_active_directory_member$;

DROP TRIGGER IF EXISTS ai_risks_directory_owner_guard ON public.ai_risks;
CREATE TRIGGER ai_risks_directory_owner_guard
    BEFORE INSERT OR UPDATE ON public.ai_risks
    FOR EACH ROW EXECUTE FUNCTION public.paca_require_active_directory_member();
DROP TRIGGER IF EXISTS ai_risk_mitigations_directory_owner_guard ON public.ai_risk_mitigations;
CREATE TRIGGER ai_risk_mitigations_directory_owner_guard
    BEFORE INSERT OR UPDATE ON public.ai_risk_mitigations
    FOR EACH ROW EXECUTE FUNCTION public.paca_require_active_directory_member();
DROP TRIGGER IF EXISTS security_incidents_directory_assignee_guard ON public.security_incidents;
CREATE TRIGGER security_incidents_directory_assignee_guard
    BEFORE INSERT OR UPDATE ON public.security_incidents
    FOR EACH ROW EXECUTE FUNCTION public.paca_require_active_directory_member();

REVOKE ALL ON TABLE public.ai_tenant_directory_members,
    public.ai_tenant_directory_settings, public.ai_tenant_directory_history
FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_tenant_directory_history_mutation()
FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_require_active_directory_member()
FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_upsert_ai_tenant_directory_member(
    text, text, text, text, text, text, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_set_ai_tenant_directory_enforcement(
    text, text, text, boolean
) FROM PUBLIC, paca_runtime;
COMMIT;
