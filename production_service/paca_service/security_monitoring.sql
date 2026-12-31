-- Apply after schema.sql and before runtime_grants.sql as the trusted migration administrator.
-- This additive migration creates the first persisted monitoring/alert capability.
BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE INDEX IF NOT EXISTS audit_events_tenant_time_event_idx
    ON public.audit_events (tenant_id, occurred_at DESC, event_id DESC);
CREATE INDEX IF NOT EXISTS audit_events_tenant_type_time_idx
    ON public.audit_events (tenant_id, event_type, occurred_at DESC);

-- An earlier prototype used a different alert contract. Preserve the empty
-- relation and its dependencies by OID. Never reinterpret an existing alert.
DO $upgrade_alerts$
DECLARE
    columns_found text[];
    column_name text;
BEGIN
    IF to_regclass('public.security_alerts') IS NULL THEN
        RETURN;
    END IF;
    LOCK TABLE public.security_alerts IN ACCESS EXCLUSIVE MODE;
    SELECT array_agg(attname::text ORDER BY attnum) INTO columns_found
    FROM pg_catalog.pg_attribute
    WHERE attrelid = 'public.security_alerts'::regclass
      AND attnum > 0 AND NOT attisdropped;
    IF ARRAY['rule_id','fingerprint','principal_id','version','event_count',
             'evidence_event_ids']::text[] <@ columns_found THEN
        RETURN;
    END IF;
    IF columns_found IS DISTINCT FROM ARRAY[
        'alert_id','tenant_id','alert_type','severity','status',
        'workload_subject','evidence','created_at','updated_at'
    ]::text[] OR to_regclass('public.security_alerts_legacy') IS NOT NULL
       OR to_regclass('public.security_alert_history') IS NOT NULL
       OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.security_alerts'::regclass AND relkind = 'r'
             AND NOT relispartition AND relowner = current_user::regrole
       ) THEN
        RAISE EXCEPTION 'Unexpected alert schema or archive conflict. Review required';
    END IF;
    -- Refuse a filtered count if the migration administrator is subject to RLS.
    PERFORM set_config('row_security','off',true);
    IF EXISTS (SELECT 1 FROM public.security_alerts) THEN
        RAISE EXCEPTION 'Existing security alerts require a reviewed data migration';
    END IF;
    PERFORM set_config('row_security','on',true);
    ALTER TABLE public.security_alerts RENAME TO security_alerts_legacy;
    ALTER TABLE public.security_alerts_legacy ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.security_alerts_legacy FORCE ROW LEVEL SECURITY;
    REVOKE ALL ON TABLE public.security_alerts_legacy FROM PUBLIC, paca_runtime;
    FOREACH column_name IN ARRAY columns_found LOOP
        EXECUTE format(
            'REVOKE ALL (%I) ON TABLE public.security_alerts_legacy FROM PUBLIC, paca_runtime',
            column_name
        );
    END LOOP;
    IF has_table_privilege('paca_runtime','public.security_alerts_legacy',
            'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR has_any_column_privilege('paca_runtime','public.security_alerts_legacy',
            'SELECT,INSERT,UPDATE,REFERENCES') THEN
        RAISE EXCEPTION 'Legacy alert access remains';
    END IF;
END
$upgrade_alerts$;

CREATE TABLE IF NOT EXISTS public.security_alerts (
    tenant_id TEXT NOT NULL,
    alert_id UUID NOT NULL,
    rule_id TEXT NOT NULL CHECK (rule_id = 'repeated_authorization_denials_v1'),
    fingerprint CHAR(64) NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    severity TEXT NOT NULL CHECK (severity IN ('medium', 'high', 'critical')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'acknowledged', 'resolved')),
    title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 1000),
    principal_id TEXT NOT NULL CHECK (length(principal_id) BETWEEN 1 AND 256),
    source_event_type TEXT NOT NULL
        CHECK (source_event_type IN ('authorization_denied', 'workload_authorization_denied')),
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    event_count INTEGER NOT NULL CHECK (event_count >= 3),
    evidence_event_ids BIGINT[] NOT NULL CHECK (cardinality(evidence_event_ids) BETWEEN 1 AND 100),
    acknowledged_by TEXT,
    resolved_by TEXT,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, alert_id),
    CHECK (first_seen_at <= last_seen_at),
    CHECK ((status = 'open' AND acknowledged_by IS NULL AND resolved_by IS NULL)
        OR (status = 'acknowledged' AND acknowledged_by IS NOT NULL AND resolved_by IS NULL)
        OR (status = 'resolved' AND resolved_by IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS security_alerts_active_fingerprint_idx
    ON public.security_alerts (tenant_id, fingerprint)
    WHERE status IN ('open', 'acknowledged');
CREATE INDEX IF NOT EXISTS security_alerts_tenant_status_idx
    ON public.security_alerts (tenant_id, status, updated_at DESC);

ALTER TABLE public.security_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_alerts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS security_alerts_tenant_isolation ON public.security_alerts;
CREATE POLICY security_alerts_tenant_isolation ON public.security_alerts
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE TABLE IF NOT EXISTS public.security_alert_history (
    history_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    alert_id UUID NOT NULL,
    actor_subject TEXT NOT NULL CHECK (length(actor_subject) BETWEEN 1 AND 256),
    event_type TEXT NOT NULL CHECK (event_type IN ('created', 'refreshed', 'acknowledged', 'resolved')),
    rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 1 AND 1000),
    snapshot JSONB NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, alert_id)
        REFERENCES public.security_alerts (tenant_id, alert_id)
);
CREATE INDEX IF NOT EXISTS security_alert_history_tenant_alert_idx
    ON public.security_alert_history (tenant_id, alert_id, occurred_at DESC, history_id DESC);
ALTER TABLE public.security_alert_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_alert_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS security_alert_history_tenant_isolation ON public.security_alert_history;
CREATE POLICY security_alert_history_tenant_isolation ON public.security_alert_history
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_reject_security_alert_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_security_alert_history_guard$
BEGIN
    RAISE EXCEPTION 'security_alert_history is append-only';
END;
$paca_security_alert_history_guard$;
DROP TRIGGER IF EXISTS security_alert_history_no_mutation ON public.security_alert_history;
CREATE TRIGGER security_alert_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.security_alert_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_security_alert_history_mutation();

CREATE OR REPLACE FUNCTION public.paca_evaluate_security_alerts(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_threshold INTEGER,
    p_window_seconds INTEGER
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_evaluate_security_alerts$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    detection RECORD;
    alert_result RECORD;
    alert_snapshot JSONB;
    alert_severity TEXT;
    fingerprint_value TEXT;
    changed_count INTEGER := 0;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'security alert evaluation identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_threshold IS NULL OR p_threshold < 3 OR p_threshold > 100
       OR p_window_seconds IS NULL OR p_window_seconds < 60 OR p_window_seconds > 3600 THEN
        RAISE EXCEPTION 'alert threshold/window outside permitted bounds'
            USING ERRCODE = '22023';
    END IF;

    FOR detection IN
        SELECT
            event.principal_id,
            event.event_type,
            min(event.occurred_at) AS first_seen_at,
            max(event.occurred_at) AS last_seen_at,
            count(*)::INTEGER AS event_count,
            (array_agg(event.event_id ORDER BY event.occurred_at DESC, event.event_id DESC))[1:100]
                AS evidence_event_ids
        FROM public.audit_events AS event
        WHERE event.tenant_id = p_tenant_id
          AND event.principal_id IS NOT NULL
          AND event.event_type IN ('authorization_denied', 'workload_authorization_denied')
          AND event.occurred_at >= now() - make_interval(secs => p_window_seconds)
        GROUP BY event.principal_id, event.event_type
        HAVING count(*) >= p_threshold
    LOOP
        fingerprint_value := encode(
            digest(convert_to(
                p_tenant_id || ':' || detection.principal_id || ':' || detection.event_type,
                'UTF8'
            ), 'sha256'),
            'hex'
        );
        alert_severity := CASE
            WHEN detection.event_count >= 20 THEN 'critical'
            WHEN detection.event_count >= 10 THEN 'high'
            ELSE 'medium'
        END;

        INSERT INTO public.security_alerts (
            tenant_id, alert_id, rule_id, fingerprint, severity, status, title,
            description, principal_id, source_event_type, first_seen_at, last_seen_at,
            event_count, evidence_event_ids
        ) VALUES (
            p_tenant_id, gen_random_uuid(), 'repeated_authorization_denials_v1',
            fingerprint_value, alert_severity, 'open',
            'Repeated authorization denials',
            'Repeated authorization denials exceeded the configured event threshold.',
            detection.principal_id, detection.event_type, detection.first_seen_at,
            detection.last_seen_at, detection.event_count, detection.evidence_event_ids
        )
        ON CONFLICT (tenant_id, fingerprint)
            WHERE status IN ('open', 'acknowledged')
        DO UPDATE SET
            severity = EXCLUDED.severity,
            first_seen_at = LEAST(security_alerts.first_seen_at, EXCLUDED.first_seen_at),
            last_seen_at = EXCLUDED.last_seen_at,
            event_count = EXCLUDED.event_count,
            evidence_event_ids = EXCLUDED.evidence_event_ids,
            version = security_alerts.version + 1,
            updated_at = now()
        WHERE security_alerts.last_seen_at IS DISTINCT FROM EXCLUDED.last_seen_at
           OR security_alerts.event_count IS DISTINCT FROM EXCLUDED.event_count
           OR security_alerts.evidence_event_ids IS DISTINCT FROM EXCLUDED.evidence_event_ids
        RETURNING alert_id, (xmax = 0) AS inserted
        INTO alert_result;

        IF FOUND THEN
            SELECT to_jsonb(alert_row) INTO alert_snapshot
            FROM public.security_alerts AS alert_row
            WHERE alert_row.tenant_id = p_tenant_id
              AND alert_row.alert_id = alert_result.alert_id;

            INSERT INTO public.security_alert_history (
                tenant_id, alert_id, actor_subject, event_type, rationale, snapshot
            ) VALUES (
                p_tenant_id, alert_result.alert_id, p_actor_subject,
                CASE WHEN alert_result.inserted THEN 'created' ELSE 'refreshed' END,
                'Repeated-denial detection rule evaluated against recent audit events.',
                alert_snapshot
            );

            INSERT INTO public.audit_events (
                request_id, tenant_id, principal_id, event_type, action, resource_id,
                reason_code, details
            ) VALUES (
                p_request_id, p_tenant_id, p_actor_subject,
                CASE WHEN alert_result.inserted THEN 'security_alert_created'
                     ELSE 'security_alert_refreshed' END,
                'security_alert.evaluate', alert_result.alert_id::text,
                'repeated_authorization_denials',
                jsonb_build_object(
                    'alert_id', alert_result.alert_id,
                    'source_event_type', detection.event_type,
                    'event_count', detection.event_count,
                    'threshold', p_threshold,
                    'window_seconds', p_window_seconds,
                    'severity', alert_severity
                )
            );
            changed_count := changed_count + 1;
        END IF;
    END LOOP;
    RETURN changed_count;
END;
$paca_evaluate_security_alerts$;

CREATE OR REPLACE FUNCTION public.paca_update_security_alert(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_alert_id UUID,
    p_expected_version INTEGER,
    p_new_status TEXT,
    p_rationale TEXT
)
RETURNS SETOF public.security_alerts
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_update_security_alert$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    current_row public.security_alerts%ROWTYPE;
    updated_row public.security_alerts%ROWTYPE;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'security alert update identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_alert_id IS NULL OR p_expected_version IS NULL OR p_expected_version < 1
       OR p_new_status IS NULL OR p_new_status NOT IN ('acknowledged', 'resolved')
       OR p_rationale IS NULL OR length(btrim(p_rationale)) < 12
       OR length(p_rationale) > 1000 THEN
        RAISE EXCEPTION 'invalid security alert update fields' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO current_row
    FROM public.security_alerts
    WHERE tenant_id = p_tenant_id AND alert_id = p_alert_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF current_row.version <> p_expected_version THEN
        RAISE EXCEPTION 'security alert version conflict' USING ERRCODE = '40001';
    END IF;
    IF NOT (
        (current_row.status = 'open' AND p_new_status IN ('acknowledged', 'resolved'))
        OR (current_row.status = 'acknowledged' AND p_new_status = 'resolved')
    ) THEN
        RAISE EXCEPTION 'security alert transition not permitted' USING ERRCODE = '22023';
    END IF;

    UPDATE public.security_alerts
    SET status = p_new_status,
        acknowledged_by = CASE WHEN p_new_status = 'acknowledged'
            THEN p_actor_subject ELSE acknowledged_by END,
        resolved_by = CASE WHEN p_new_status = 'resolved'
            THEN p_actor_subject ELSE NULL END,
        version = version + 1,
        updated_at = now()
    WHERE tenant_id = p_tenant_id AND alert_id = p_alert_id
    RETURNING * INTO updated_row;

    INSERT INTO public.security_alert_history (
        tenant_id, alert_id, actor_subject, event_type, rationale, snapshot
    ) VALUES (
        p_tenant_id, p_alert_id, p_actor_subject, p_new_status,
        btrim(p_rationale), to_jsonb(updated_row)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id,
        reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'security_alert_status_changed',
        'security_alert.update', p_alert_id::text, p_new_status,
        jsonb_build_object('alert_id', p_alert_id, 'status', p_new_status,
                           'version', updated_row.version)
    );

    RETURN NEXT updated_row;
    RETURN;
END;
$paca_update_security_alert$;

-- Keep all alert objects administrator-owned; runtime_grants.sql grants only
-- SELECT on the records and EXECUTE on the signed-context write functions.
ALTER TABLE public.security_alerts OWNER TO CURRENT_USER;
ALTER TABLE public.security_alert_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.security_alert_history_history_id_seq OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_security_alert_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_evaluate_security_alerts(text, text, text, integer, integer)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_update_security_alert(text, text, text, uuid, integer, text, text)
    OWNER TO CURRENT_USER;

REVOKE ALL ON TABLE public.security_alerts, public.security_alert_history FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE public.security_alert_history_history_id_seq FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_security_alert_history_mutation() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_evaluate_security_alerts(text, text, text, integer, integer)
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_update_security_alert(text, text, text, uuid, integer, text, text)
    FROM PUBLIC, paca_runtime;

-- A compact, durable, latest-success receipt. Unlike process logs it survives
-- worker replacement and is shared by every gateway instance using this DB.
CREATE TABLE IF NOT EXISTS paca_private.monitor_receipts (
    tenant_id TEXT PRIMARY KEY CHECK (length(tenant_id) BETWEEN 1 AND 256),
    last_success_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE paca_private.monitor_receipts OWNER TO CURRENT_USER;
REVOKE ALL ON TABLE paca_private.monitor_receipts FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_record_monitor_success(p_tenant TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_monitor_success$
BEGIN
    IF p_tenant IS NULL
       OR public.paca_current_tenant_id() IS DISTINCT FROM p_tenant
       OR current_setting('paca.ctx_principal_id', true)
          IS DISTINCT FROM 'service:internal-alert-monitor'
    THEN
        RETURN FALSE;
    END IF;
    INSERT INTO paca_private.monitor_receipts (tenant_id, last_success_at)
    VALUES (p_tenant, clock_timestamp())
    ON CONFLICT (tenant_id) DO UPDATE
      SET last_success_at = GREATEST(monitor_receipts.last_success_at, EXCLUDED.last_success_at);
    RETURN TRUE;
END;
$paca_monitor_success$;

CREATE OR REPLACE FUNCTION public.paca_monitor_receipt(p_tenant TEXT)
RETURNS TIMESTAMPTZ
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_monitor_receipt$
    SELECT last_success_at
    FROM paca_private.monitor_receipts
    WHERE tenant_id = p_tenant
      AND public.paca_current_tenant_id() = p_tenant
$paca_monitor_receipt$;

ALTER FUNCTION public.paca_record_monitor_success(text) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_monitor_receipt(text) OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.paca_record_monitor_success(text),
    public.paca_monitor_receipt(text) FROM PUBLIC, paca_runtime;

COMMIT;
