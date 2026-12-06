-- Apply after security_monitoring.sql and before runtime_grants.sql.
-- Incident containment and AI application suspension share one PostgreSQL transaction.
BEGIN;

CREATE TABLE IF NOT EXISTS public.security_incidents (
    tenant_id TEXT NOT NULL,
    incident_id UUID NOT NULL,
    application_id UUID NOT NULL,
    alert_id UUID,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 4000),
    assigned_to TEXT CHECK (assigned_to IS NULL OR length(assigned_to) BETWEEN 1 AND 256),
    containment_action TEXT CHECK (containment_action IS NULL OR containment_action IN (
        'application_suspended', 'application_not_approved',
        'application_already_suspended', 'application_already_revoked'
    )),
    resolution_summary TEXT CHECK (
        resolution_summary IS NULL OR length(resolution_summary) BETWEEN 12 AND 2000
    ),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    created_by TEXT NOT NULL CHECK (length(created_by) BETWEEN 1 AND 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, incident_id),
    FOREIGN KEY (tenant_id, application_id)
        REFERENCES public.ai_applications (tenant_id, application_id),
    FOREIGN KEY (tenant_id, alert_id)
        REFERENCES public.security_alerts (tenant_id, alert_id),
    CHECK (status <> 'contained' OR containment_action IS NOT NULL),
    CHECK (status NOT IN ('resolved', 'closed') OR resolution_summary IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS security_incidents_tenant_status_idx
    ON public.security_incidents (tenant_id, status, updated_at DESC);
CREATE INDEX IF NOT EXISTS security_incidents_tenant_application_idx
    ON public.security_incidents (tenant_id, application_id, created_at DESC);

ALTER TABLE public.security_incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_incidents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS security_incidents_tenant_isolation ON public.security_incidents;
CREATE POLICY security_incidents_tenant_isolation ON public.security_incidents
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE TABLE IF NOT EXISTS public.security_incident_history (
    history_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    incident_id UUID NOT NULL,
    actor_subject TEXT NOT NULL CHECK (length(actor_subject) BETWEEN 1 AND 256),
    event_type TEXT NOT NULL CHECK (event_type IN (
        'created', 'assigned', 'investigating', 'contained', 'resolved', 'closed'
    )),
    rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 1 AND 1000),
    previous_state JSONB,
    new_state JSONB NOT NULL CHECK (jsonb_typeof(new_state) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, incident_id)
        REFERENCES public.security_incidents (tenant_id, incident_id)
);
CREATE INDEX IF NOT EXISTS security_incident_history_tenant_incident_idx
    ON public.security_incident_history (tenant_id, incident_id, occurred_at DESC, history_id DESC);
ALTER TABLE public.security_incident_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_incident_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS security_incident_history_tenant_isolation ON public.security_incident_history;
CREATE POLICY security_incident_history_tenant_isolation ON public.security_incident_history
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_reject_security_incident_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_security_incident_history_guard$
BEGIN
    RAISE EXCEPTION 'security_incident_history is append-only';
END;
$paca_security_incident_history_guard$;
DROP TRIGGER IF EXISTS security_incident_history_no_mutation ON public.security_incident_history;
CREATE TRIGGER security_incident_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.security_incident_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_security_incident_history_mutation();

CREATE OR REPLACE FUNCTION public.paca_create_security_incident(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_incident_id UUID,
    p_application_id UUID,
    p_alert_id UUID,
    p_severity TEXT,
    p_title TEXT,
    p_description TEXT,
    p_assigned_to TEXT
)
RETURNS SETOF public.security_incidents
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_create_security_incident$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    created_row public.security_incidents%ROWTYPE;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'security incident creation identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_incident_id IS NULL OR p_application_id IS NULL
       OR p_severity IS NULL OR p_severity NOT IN ('low', 'medium', 'high', 'critical')
       OR p_title IS NULL OR length(btrim(p_title)) < 1 OR length(p_title) > 200
       OR p_description IS NULL OR length(btrim(p_description)) < 1 OR length(p_description) > 4000
       OR p_actor_subject IS NULL OR length(p_actor_subject) < 1 OR length(p_actor_subject) > 256
       OR (p_assigned_to IS NOT NULL AND (
            length(btrim(p_assigned_to)) < 1 OR length(p_assigned_to) > 256
       )) THEN
        RAISE EXCEPTION 'invalid security incident fields' USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.security_incidents (
        tenant_id, incident_id, application_id, alert_id, severity, status,
        title, description, assigned_to, created_by
    ) VALUES (
        p_tenant_id, p_incident_id, p_application_id, p_alert_id, p_severity, 'open',
        btrim(p_title), btrim(p_description), p_assigned_to, p_actor_subject
    )
    RETURNING * INTO created_row;

    INSERT INTO public.security_incident_history (
        tenant_id, incident_id, actor_subject, event_type, rationale,
        previous_state, new_state
    ) VALUES (
        p_tenant_id, p_incident_id, p_actor_subject, 'created',
        'Incident registered from the authenticated governance workflow.',
        NULL, to_jsonb(created_row)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'security_incident_created',
        'security_incident.create', p_incident_id::text, 'incident_registered',
        jsonb_build_object(
            'incident_id', p_incident_id,
            'application_id', p_application_id,
            'alert_id', p_alert_id,
            'severity', p_severity
        )
    );

    RETURN NEXT created_row;
    RETURN;
END;
$paca_create_security_incident$;

CREATE OR REPLACE FUNCTION public.paca_update_security_incident(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_incident_id UUID,
    p_expected_version INTEGER,
    p_new_status TEXT,
    p_assigned_to TEXT,
    p_resolution_summary TEXT,
    p_rationale TEXT
)
RETURNS SETOF public.security_incidents
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_update_security_incident$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    current_row public.security_incidents%ROWTYPE;
    updated_row public.security_incidents%ROWTYPE;
    history_event TEXT;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'security incident update identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_incident_id IS NULL OR p_expected_version IS NULL OR p_expected_version < 1
       OR p_new_status IS NULL OR p_new_status NOT IN ('investigating', 'resolved', 'closed')
       OR p_rationale IS NULL OR length(btrim(p_rationale)) < 12
       OR length(p_rationale) > 1000
       OR (p_assigned_to IS NOT NULL AND (
            length(btrim(p_assigned_to)) < 1 OR length(p_assigned_to) > 256
       ))
       OR (p_new_status IN ('resolved', 'closed') AND (
            p_resolution_summary IS NULL
            OR length(btrim(p_resolution_summary)) < 12
            OR length(p_resolution_summary) > 2000
       )) THEN
        RAISE EXCEPTION 'invalid security incident update fields' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO current_row
    FROM public.security_incidents
    WHERE tenant_id = p_tenant_id AND incident_id = p_incident_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF current_row.version <> p_expected_version THEN
        RAISE EXCEPTION 'security incident version conflict' USING ERRCODE = '40001';
    END IF;
    IF current_row.status = 'closed' THEN
        RAISE EXCEPTION 'closed security incidents are terminal' USING ERRCODE = '22023';
    END IF;
    IF NOT (
        (current_row.status = 'open' AND p_new_status = 'investigating')
        OR (current_row.status = 'contained' AND p_new_status = 'resolved')
        OR (current_row.status = 'resolved' AND p_new_status = 'closed')
        OR (current_row.status = p_new_status
            AND p_assigned_to IS DISTINCT FROM current_row.assigned_to)
    ) THEN
        RAISE EXCEPTION 'security incident transition not permitted: % -> %',
            current_row.status, p_new_status
            USING ERRCODE = '22023';
    END IF;

    history_event := CASE
        WHEN current_row.status = p_new_status THEN 'assigned'
        ELSE p_new_status
    END;

    UPDATE public.security_incidents
    SET status = p_new_status,
        assigned_to = p_assigned_to,
        resolution_summary = CASE
            WHEN p_new_status IN ('resolved', 'closed') THEN btrim(p_resolution_summary)
            ELSE resolution_summary
        END,
        version = version + 1,
        updated_at = now()
    WHERE tenant_id = p_tenant_id AND incident_id = p_incident_id
    RETURNING * INTO updated_row;

    INSERT INTO public.security_incident_history (
        tenant_id, incident_id, actor_subject, event_type, rationale,
        previous_state, new_state
    ) VALUES (
        p_tenant_id, p_incident_id, p_actor_subject, history_event,
        btrim(p_rationale), to_jsonb(current_row), to_jsonb(updated_row)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'security_incident_updated',
        'security_incident.update', p_incident_id::text, history_event,
        jsonb_build_object(
            'incident_id', p_incident_id,
            'status', p_new_status,
            'assigned_to', p_assigned_to,
            'version', updated_row.version
        )
    );

    RETURN NEXT updated_row;
    RETURN;
END;
$paca_update_security_incident$;

CREATE OR REPLACE FUNCTION public.paca_contain_security_incident(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_incident_id UUID,
    p_expected_version INTEGER,
    p_rationale TEXT
)
RETURNS SETOF public.security_incidents
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_contain_security_incident$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    incident_row public.security_incidents%ROWTYPE;
    previous_incident public.security_incidents%ROWTYPE;
    application_row public.ai_applications%ROWTYPE;
    updated_incident public.security_incidents%ROWTYPE;
    containment_result TEXT;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'security incident containment identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_incident_id IS NULL OR p_expected_version IS NULL OR p_expected_version < 1
       OR p_rationale IS NULL OR length(btrim(p_rationale)) < 12
       OR length(p_rationale) > 1000 THEN
        RAISE EXCEPTION 'invalid security incident containment fields'
            USING ERRCODE = '22023';
    END IF;

    SELECT * INTO incident_row
    FROM public.security_incidents
    WHERE tenant_id = p_tenant_id AND incident_id = p_incident_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF incident_row.version <> p_expected_version THEN
        RAISE EXCEPTION 'security incident version conflict' USING ERRCODE = '40001';
    END IF;
    IF incident_row.status NOT IN ('open', 'investigating') THEN
        RAISE EXCEPTION 'security incident is not eligible for containment'
            USING ERRCODE = '22023';
    END IF;

    SELECT * INTO application_row
    FROM public.ai_applications
    WHERE tenant_id = p_tenant_id
      AND application_id = incident_row.application_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'incident application no longer exists'
            USING ERRCODE = '23503';
    END IF;

    IF application_row.status = 'approved' THEN
        -- This calls the existing serialized reviewer transition. It revokes
        -- outstanding permits and refuses containment while an adapter effect
        -- is executing. Any failure aborts the entire incident transaction.
        PERFORM 1
        FROM public.paca_review_ai_application(
            p_tenant_id, p_actor_subject, incident_row.application_id,
            'suspended', btrim(p_rationale), '{}'::jsonb
        );
        IF NOT FOUND THEN
            RAISE EXCEPTION 'approved incident application could not be suspended'
                USING ERRCODE = '55000';
        END IF;
        containment_result := 'application_suspended';
        INSERT INTO public.audit_events (
            request_id, tenant_id, principal_id, event_type, action, resource_id,
            reason_code, details
        ) VALUES (
            p_request_id, p_tenant_id, p_actor_subject, 'ai_application_status_changed',
            'ai_application.review', incident_row.application_id::text,
            'incident_containment',
            jsonb_build_object(
                'application_id', incident_row.application_id,
                'previous_status', 'approved',
                'new_status', 'suspended',
                'incident_id', p_incident_id
            )
        );
    ELSIF application_row.status = 'pending' THEN
        containment_result := 'application_not_approved';
    ELSIF application_row.status = 'suspended' THEN
        containment_result := 'application_already_suspended';
    ELSIF application_row.status = 'revoked' THEN
        containment_result := 'application_already_revoked';
    ELSE
        RAISE EXCEPTION 'unsupported application status for containment'
            USING ERRCODE = '22023';
    END IF;

    previous_incident := incident_row;
    UPDATE public.security_incidents
    SET status = 'contained',
        containment_action = containment_result,
        version = version + 1,
        updated_at = now()
    WHERE tenant_id = p_tenant_id AND incident_id = p_incident_id
    RETURNING * INTO updated_incident;

    INSERT INTO public.security_incident_history (
        tenant_id, incident_id, actor_subject, event_type, rationale,
        previous_state, new_state
    ) VALUES (
        p_tenant_id, p_incident_id, p_actor_subject, 'contained',
        btrim(p_rationale), to_jsonb(previous_incident), to_jsonb(updated_incident)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'security_incident_contained',
        'security_incident.contain', p_incident_id::text, containment_result,
        jsonb_build_object(
            'incident_id', p_incident_id,
            'application_id', incident_row.application_id,
            'containment_action', containment_result,
            'incident_version', updated_incident.version
        )
    );

    RETURN NEXT updated_incident;
    RETURN;
END;
$paca_contain_security_incident$;

-- The containment function calls the existing SECURITY DEFINER reviewer transition.
-- Require the same migration owner so the nested call retains owner privileges.
DO $incident_owner_guard$
DECLARE
    reviewer_owner NAME;
BEGIN
    SELECT pg_get_userbyid(proowner)
      INTO reviewer_owner
    FROM pg_proc
    WHERE oid = 'public.paca_review_ai_application(text,text,uuid,text,text,jsonb)'::regprocedure;
    IF reviewer_owner IS DISTINCT FROM current_user THEN
        RAISE EXCEPTION 'incident migration must run as the paca_review_ai_application owner';
    END IF;
END;
$incident_owner_guard$;

-- Trusted migration administrator owns the tables, sequence and SECURITY DEFINER functions.
ALTER TABLE public.security_incidents OWNER TO CURRENT_USER;
ALTER TABLE public.security_incident_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.security_incident_history_history_id_seq OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_security_incident_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_create_security_incident(
    text, text, text, uuid, uuid, uuid, text, text, text, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_update_security_incident(
    text, text, text, uuid, integer, text, text, text, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_contain_security_incident(
    text, text, text, uuid, integer, text
) OWNER TO CURRENT_USER;

REVOKE ALL ON TABLE public.security_incidents, public.security_incident_history FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE public.security_incident_history_history_id_seq FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_security_incident_history_mutation() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_create_security_incident(
    text, text, text, uuid, uuid, uuid, text, text, text, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_update_security_incident(
    text, text, text, uuid, integer, text, text, text, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_contain_security_incident(
    text, text, text, uuid, integer, text
) FROM PUBLIC, paca_runtime;

COMMIT;
