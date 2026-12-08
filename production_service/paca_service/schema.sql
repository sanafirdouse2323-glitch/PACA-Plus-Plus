-- Apply the schema upgrade as one transaction. A failed DDL/data migration must
-- roll back rather than leave a partially renamed or partially secured registry.
BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- The HMAC key is provisioned by the database administrator. The runtime role
-- has no schema/table access; SECURITY DEFINER verification functions read it.
CREATE SCHEMA IF NOT EXISTS paca_private;
REVOKE ALL ON SCHEMA paca_private FROM PUBLIC, paca_runtime;
CREATE TABLE IF NOT EXISTS paca_private.tenant_context_keys (
    key_id TEXT PRIMARY KEY,
    key_material BYTEA NOT NULL CHECK (octet_length(key_material) = 32),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- CREATE SCHEMA/TABLE IF NOT EXISTS does not repair ownership on an existing
-- database. Restore both objects to the trusted migration administrator so a
-- legacy runtime owner cannot read, replace, or drop the signing-key store.
ALTER SCHEMA paca_private OWNER TO CURRENT_USER;
ALTER TABLE paca_private.tenant_context_keys OWNER TO CURRENT_USER;
REVOKE ALL ON SCHEMA paca_private FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE paca_private.tenant_context_keys FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_constant_time_equal(
    p_expected BYTEA,
    p_supplied BYTEA
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_compare$
DECLARE
    v_index INTEGER;
    v_difference INTEGER := 0;
BEGIN
    IF p_expected IS NULL OR p_supplied IS NULL
       OR octet_length(p_expected) <> 32 OR octet_length(p_supplied) <> 32 THEN
        RETURN FALSE;
    END IF;
    -- Always inspect all 32 bytes; do not exit on the first mismatch.
    FOR v_index IN 0..31 LOOP
        v_difference := v_difference
            | (get_byte(p_expected, v_index) # get_byte(p_supplied, v_index));
    END LOOP;
    RETURN v_difference = 0;
END;
$paca_compare$;
REVOKE ALL ON FUNCTION public.paca_constant_time_equal(bytea, bytea) FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_context_is_valid()
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_context$
DECLARE
    v_tenant TEXT := nullif(current_setting('paca.ctx_tenant_id', true), '');
    v_principal TEXT := nullif(current_setting('paca.ctx_principal_id', true), '');
    v_pid TEXT := nullif(current_setting('paca.ctx_backend_pid', true), '');
    v_xid TEXT := nullif(current_setting('paca.ctx_transaction_id', true), '');
    v_issued_text TEXT := nullif(current_setting('paca.ctx_issued_at', true), '');
    v_expires_text TEXT := nullif(current_setting('paca.ctx_expires_at', true), '');
    v_key_id TEXT := nullif(current_setting('paca.ctx_key_id', true), '');
    v_signature TEXT := nullif(current_setting('paca.ctx_signature', true), '');
    v_issued BIGINT;
    v_expires BIGINT;
    v_now BIGINT;
    v_secret BYTEA;
    v_message TEXT;
BEGIN
    IF v_tenant IS NULL OR v_principal IS NULL OR v_pid IS NULL OR v_xid IS NULL
       OR v_issued_text IS NULL OR v_expires_text IS NULL OR v_key_id IS NULL
       OR v_signature IS NULL THEN
        RETURN FALSE;
    END IF;
    IF v_tenant = '' OR v_principal = '' OR length(v_tenant) > 512 OR length(v_principal) > 512
       OR position(chr(10) IN v_tenant) > 0 OR position(chr(13) IN v_tenant) > 0
       OR position(chr(10) IN v_principal) > 0 OR position(chr(13) IN v_principal) > 0
       OR v_signature !~ '^[0-9a-f]{64}$'
       OR v_key_id !~ '^[A-Za-z0-9._-]{1,32}$'
       OR v_xid !~ '^[0-9]+$' OR v_pid !~ '^[0-9]+$'
       OR v_issued_text !~ '^[0-9]+$' OR v_expires_text !~ '^[0-9]+$' THEN
        RETURN FALSE;
    END IF;

    v_issued := v_issued_text::BIGINT;
    v_expires := v_expires_text::BIGINT;
    v_now := floor(extract(epoch FROM statement_timestamp()))::BIGINT;
    IF v_issued < v_now - 60 OR v_issued > v_now + 5
       OR v_expires <= v_now OR v_expires <= v_issued
       OR v_expires > v_issued + 60 THEN
        RETURN FALSE;
    END IF;
    IF v_pid::INTEGER <> pg_backend_pid()
       OR v_xid <> pg_current_xact_id()::TEXT THEN
        RETURN FALSE;
    END IF;

    SELECT key_material INTO v_secret
    FROM paca_private.tenant_context_keys
    WHERE key_id = v_key_id AND enabled;
    IF v_secret IS NULL THEN
        RETURN FALSE;
    END IF;

    v_message := 'paca-tenant-context-v1' || chr(10) || v_tenant || chr(10)
        || v_principal || chr(10) || v_pid || chr(10) || v_xid || chr(10)
        || v_issued_text || chr(10) || v_expires_text || chr(10) || v_key_id;

    RETURN public.paca_constant_time_equal(
        public.hmac(convert_to(v_message, 'UTF8'), v_secret, 'sha256'),
        decode(v_signature, 'hex')
    );
EXCEPTION
    WHEN OTHERS THEN
        -- Invalid/malformed context is a deny, never a permissive fallback.
        RETURN FALSE;
END;
$paca_context$;

REVOKE ALL ON FUNCTION public.paca_context_is_valid() FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_current_tenant_id()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_tenant$
    SELECT CASE
        WHEN public.paca_context_is_valid()
        THEN nullif(current_setting('paca.ctx_tenant_id', true), '')
        ELSE NULL
    END
$paca_tenant$;

REVOKE ALL ON FUNCTION public.paca_current_tenant_id() FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_set_tenant_context(
    p_tenant_id TEXT,
    p_principal_id TEXT,
    p_backend_pid INTEGER,
    p_transaction_id TEXT,
    p_issued_at BIGINT,
    p_expires_at BIGINT,
    p_key_id TEXT,
    p_signature TEXT
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_set_context$
BEGIN
    PERFORM set_config('paca.ctx_tenant_id', coalesce(p_tenant_id, ''), TRUE);
    PERFORM set_config('paca.ctx_principal_id', coalesce(p_principal_id, ''), TRUE);
    PERFORM set_config('paca.ctx_backend_pid', coalesce(p_backend_pid::TEXT, ''), TRUE);
    PERFORM set_config('paca.ctx_transaction_id', coalesce(p_transaction_id, ''), TRUE);
    PERFORM set_config('paca.ctx_issued_at', coalesce(p_issued_at::TEXT, ''), TRUE);
    PERFORM set_config('paca.ctx_expires_at', coalesce(p_expires_at::TEXT, ''), TRUE);
    PERFORM set_config('paca.ctx_key_id', coalesce(p_key_id, ''), TRUE);
    PERFORM set_config('paca.ctx_signature', coalesce(p_signature, ''), TRUE);
    IF NOT public.paca_context_is_valid() THEN
        RAISE EXCEPTION 'invalid signed tenant context' USING ERRCODE = '42501';
    END IF;
END;
$paca_set_context$;

REVOKE ALL ON FUNCTION public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text) FROM PUBLIC, paca_runtime;

CREATE TABLE IF NOT EXISTS protected_resources (
    tenant_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'inactive', 'deleted')),
    attributes JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(attributes) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, resource_id)
);

CREATE TABLE IF NOT EXISTS authz_permits (
    permit_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    arguments_digest CHAR(64) NOT NULL,
    context_digest CHAR(64) NOT NULL,
    policy_revision TEXT NOT NULL,
    decision_id TEXT,
    status TEXT NOT NULL CHECK (status IN ('issued', 'executing', 'succeeded', 'failed', 'unknown', 'expired', 'revoked')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT authz_permits_tenant_principal_unique
        UNIQUE (permit_id, tenant_id, principal_id),
    FOREIGN KEY (tenant_id, resource_id)
        REFERENCES protected_resources (tenant_id, resource_id)
);

ALTER TABLE protected_resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE protected_resources FORCE ROW LEVEL SECURITY;
DO $paca_reset_resource_policies$
DECLARE
    existing_policy record;
BEGIN
    FOR existing_policy IN
        SELECT polname FROM pg_policy
        WHERE polrelid = 'public.protected_resources'::regclass
    LOOP
        EXECUTE format(
            'DROP POLICY %I ON public.protected_resources',
            existing_policy.polname
        );
    END LOOP;
END
$paca_reset_resource_policies$;
CREATE POLICY protected_resources_tenant_isolation ON protected_resources
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE INDEX IF NOT EXISTS authz_permits_owner_idx
    ON authz_permits (tenant_id, principal_id, created_at DESC);
CREATE INDEX IF NOT EXISTS authz_permits_expiry_idx
    ON authz_permits (status, expires_at);

CREATE TABLE IF NOT EXISTS authz_executions (
    execution_id UUID PRIMARY KEY,
    permit_id UUID NOT NULL UNIQUE,
    tenant_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    workload_subject TEXT,
    idempotency_key VARCHAR(128) NOT NULL,
    request_digest CHAR(64) NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('executing', 'succeeded', 'failed', 'unknown')),
    result_json JSONB,
    error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    UNIQUE (tenant_id, principal_id, idempotency_key),
    CONSTRAINT authz_executions_permit_identity_fkey
        FOREIGN KEY (permit_id, tenant_id, principal_id)
        REFERENCES authz_permits (permit_id, tenant_id, principal_id)
);

-- Bind execution records to the workload identity that was checked by the gateway.
-- Legacy rows remain NULL and are not disclosed through registry-enforced status reads.
ALTER TABLE public.authz_executions
    ADD COLUMN IF NOT EXISTS workload_subject TEXT;
DO $paca_execution_workload_constraint$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.authz_executions'::regclass
          AND conname = 'authz_executions_workload_subject_valid'
    ) THEN
        ALTER TABLE public.authz_executions
            ADD CONSTRAINT authz_executions_workload_subject_valid
            CHECK (
                workload_subject IS NULL
                OR (workload_subject <> '' AND length(workload_subject) <= 256)
            );
    END IF;
END
$paca_execution_workload_constraint$;

CREATE INDEX IF NOT EXISTS authz_executions_workload_identity_idx
    ON public.authz_executions (tenant_id, principal_id, workload_subject, created_at DESC)
    WHERE workload_subject IS NOT NULL;

-- Upgrade older schemas from a permit_id-only relationship to a tenant/principal-bound one.
-- The unique permit_id primary key means the composite key cannot collide with another permit.
DO $paca$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.authz_permits'::regclass
          AND conname = 'authz_permits_tenant_principal_unique'
    ) THEN
        ALTER TABLE public.authz_permits
            ADD CONSTRAINT authz_permits_tenant_principal_unique
            UNIQUE (permit_id, tenant_id, principal_id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.authz_executions'::regclass
          AND conname = 'authz_executions_permit_identity_fkey'
    ) THEN
        -- Add the stronger relationship before dropping the legacy FK. If legacy
        -- data is inconsistent, this fails without removing the existing guard.
        ALTER TABLE public.authz_executions
            ADD CONSTRAINT authz_executions_permit_identity_fkey
            FOREIGN KEY (permit_id, tenant_id, principal_id)
            REFERENCES public.authz_permits (permit_id, tenant_id, principal_id);
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.authz_executions'::regclass
          AND conname = 'authz_executions_permit_id_fkey'
    ) THEN
        ALTER TABLE public.authz_executions
            DROP CONSTRAINT authz_executions_permit_id_fkey;
    END IF;
END
$paca$;

ALTER TABLE public.authz_permits ENABLE ROW LEVEL SECURITY;
DO $paca_reset_permit_policies$
DECLARE
    existing_policy record;
BEGIN
    FOR existing_policy IN
        SELECT polname FROM pg_policy
        WHERE polrelid = 'public.authz_permits'::regclass
    LOOP
        EXECUTE format(
            'DROP POLICY %I ON public.authz_permits',
            existing_policy.polname
        );
    END LOOP;
END
$paca_reset_permit_policies$;
CREATE POLICY authz_permits_tenant_isolation ON public.authz_permits
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

ALTER TABLE public.authz_executions ENABLE ROW LEVEL SECURITY;
DO $paca_reset_execution_policies$
DECLARE
    existing_policy record;
BEGIN
    FOR existing_policy IN
        SELECT polname FROM pg_policy
        WHERE polrelid = 'public.authz_executions'::regclass
    LOOP
        EXECUTE format(
            'DROP POLICY %I ON public.authz_executions',
            existing_policy.polname
        );
    END LOOP;
END
$paca_reset_execution_policies$;
CREATE POLICY authz_executions_tenant_isolation ON public.authz_executions
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE INDEX IF NOT EXISTS authz_executions_recovery_idx
    ON authz_executions (status, started_at);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    request_id TEXT,
    tenant_id TEXT,
    principal_id TEXT,
    event_type TEXT NOT NULL,
    action TEXT,
    resource_id TEXT,
    permit_id UUID,
    execution_id UUID,
    reason_code TEXT,
    policy_revision TEXT,
    decision_id TEXT,
    arguments_digest CHAR(64),
    context_digest CHAR(64),
    details JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object')
);

CREATE INDEX IF NOT EXISTS audit_events_time_idx ON audit_events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_subject_idx
    ON audit_events (tenant_id, principal_id, occurred_at DESC);

-- Audit rows are tenant-scoped too. Legacy/system rows with a NULL tenant are not
-- visible to the application runtime role through this policy.
ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;
DO $paca_reset_audit_policies$
DECLARE
    existing_policy record;
BEGIN
    FOR existing_policy IN
        SELECT polname FROM pg_policy
        WHERE polrelid = 'public.audit_events'::regclass
    LOOP
        EXECUTE format(
            'DROP POLICY %I ON public.audit_events',
            existing_policy.polname
        );
    END LOOP;
END
$paca_reset_audit_policies$;
CREATE POLICY audit_events_tenant_isolation ON public.audit_events
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION paca_reject_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$;

-- Remove every non-internal trigger from authorization tables. These tables
-- have a single canonical application trigger: the append-only audit guard
-- recreated below. Preserve PostgreSQL's internal FK/constraint triggers.
DO $paca_reset_application_triggers$
DECLARE
    existing_trigger record;
BEGIN
    FOR existing_trigger IN
        SELECT ns.nspname, cls.relname, trg.tgname
        FROM pg_trigger AS trg
        JOIN pg_class AS cls ON cls.oid = trg.tgrelid
        JOIN pg_namespace AS ns ON ns.oid = cls.relnamespace
        WHERE trg.tgrelid IN (
            'public.protected_resources'::regclass,
            'public.authz_permits'::regclass,
            'public.authz_executions'::regclass,
            'public.audit_events'::regclass
        )
          AND NOT trg.tgisinternal
    LOOP
        EXECUTE format(
            'DROP TRIGGER %I ON %I.%I',
            existing_trigger.tgname,
            existing_trigger.nspname,
            existing_trigger.relname
        );
    END LOOP;
END
$paca_reset_application_triggers$;

DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events;
CREATE TRIGGER audit_events_no_update
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION paca_reject_audit_mutation();


-- Preserve the older enterprise inventory schema before creating the new
-- UUID-backed gateway registry. The legacy schema uses TEXT application IDs
-- and different review columns; CREATE TABLE IF NOT EXISTS alone would leave
-- those incompatible tables in place and make the new gateway fail at runtime.
-- Renaming preserves every legacy row, constraint, index and inbound FK.
DO $paca_preserve_legacy_ai_registry$
DECLARE
    v_application_id_type text;
    v_review_application_id_type text;
BEGIN
    IF to_regclass('public.ai_applications') IS NOT NULL THEN
        SELECT udt_name INTO v_application_id_type
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'ai_applications'
          AND column_name = 'application_id';

        IF v_application_id_type = 'text' THEN
            IF to_regclass('public.ai_applications_legacy') IS NOT NULL THEN
                RAISE EXCEPTION
                    'both legacy and active ai_applications tables exist; manual migration review required';
            END IF;
            ALTER TABLE public.ai_applications RENAME TO ai_applications_legacy;

            IF EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conrelid = 'public.ai_applications_legacy'::regclass
                  AND conname = 'ai_applications_pkey'
            ) THEN
                ALTER TABLE public.ai_applications_legacy
                    RENAME CONSTRAINT ai_applications_pkey TO ai_applications_legacy_pkey;
            END IF;
            IF EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conrelid = 'public.ai_applications_legacy'::regclass
                  AND conname = 'ai_applications_tenant_id_workload_subject_key'
            ) THEN
                ALTER TABLE public.ai_applications_legacy
                    RENAME CONSTRAINT ai_applications_tenant_id_workload_subject_key
                    TO ai_applications_legacy_tenant_workload_key;
            END IF;
            IF to_regclass('public.ai_applications_workload_idx') IS NOT NULL THEN
                ALTER INDEX public.ai_applications_workload_idx
                    RENAME TO ai_applications_legacy_workload_idx;
            END IF;
        END IF;
    END IF;

    IF to_regclass('public.ai_application_reviews') IS NOT NULL THEN
        SELECT udt_name INTO v_review_application_id_type
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = 'ai_application_reviews'
          AND column_name = 'application_id';

        IF v_review_application_id_type = 'text' OR EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = 'ai_application_reviews'
              AND column_name = 'reviewer_id'
        ) THEN
            IF to_regclass('public.ai_application_reviews_legacy') IS NOT NULL THEN
                RAISE EXCEPTION
                    'both legacy and active ai_application_reviews tables exist; manual migration review required';
            END IF;
            ALTER TABLE public.ai_application_reviews
                RENAME TO ai_application_reviews_legacy;

            IF EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conrelid = 'public.ai_application_reviews_legacy'::regclass
                  AND conname = 'ai_application_reviews_pkey'
            ) THEN
                ALTER TABLE public.ai_application_reviews_legacy
                    RENAME CONSTRAINT ai_application_reviews_pkey
                    TO ai_application_reviews_legacy_pkey;
            END IF;
            IF to_regclass('public.ai_application_reviews_tenant_time_idx') IS NOT NULL THEN
                ALTER INDEX public.ai_application_reviews_tenant_time_idx
                    RENAME TO ai_application_reviews_legacy_tenant_time_idx;
            END IF;
        END IF;
    END IF;
END
$paca_preserve_legacy_ai_registry$;

-- Tenant-scoped AI workload inventory. Registration always starts pending;
-- the runtime role cannot delete applications or rewrite review history.
CREATE TABLE IF NOT EXISTS public.ai_applications (
    tenant_id TEXT NOT NULL,
    application_id UUID NOT NULL,
    workload_subject TEXT NOT NULL CHECK (
        workload_subject <> '' AND length(workload_subject) <= 256
    ),
    name TEXT NOT NULL CHECK (name <> '' AND length(name) <= 200),
    owner_subject TEXT NOT NULL CHECK (
        owner_subject <> '' AND length(owner_subject) <= 256
    ),
    department_id TEXT CHECK (
        department_id IS NULL OR (department_id <> '' AND length(department_id) <= 128)
    ),
    provider TEXT NOT NULL CHECK (provider <> '' AND length(provider) <= 128),
    model TEXT NOT NULL CHECK (model <> '' AND length(model) <= 200),
    purpose TEXT NOT NULL CHECK (purpose <> '' AND length(purpose) <= 2000),
    environment TEXT NOT NULL CHECK (environment <> '' AND length(environment) <= 64),
    data_scopes JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(data_scopes) = 'array'),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'suspended', 'revoked')),
    conditions JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(conditions) = 'object'),
    created_by TEXT NOT NULL CHECK (created_by <> '' AND length(created_by) <= 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, application_id),
    CONSTRAINT ai_applications_tenant_workload_unique UNIQUE (tenant_id, workload_subject)
);

-- Link active and completed executions to the exact registry record whose
-- workload identity was checked. NULL preserves pre-registry historical rows.
ALTER TABLE public.authz_executions
    ADD COLUMN IF NOT EXISTS workload_application_id UUID;

CREATE OR REPLACE FUNCTION public.paca_reject_execution_workload_rebind()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_execution_workload_binding$
BEGIN
    IF OLD.workload_application_id IS DISTINCT FROM NEW.workload_application_id
       OR OLD.workload_subject IS DISTINCT FROM NEW.workload_subject THEN
        RAISE EXCEPTION 'execution workload identity is immutable'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$paca_execution_workload_binding$;
REVOKE ALL ON FUNCTION public.paca_reject_execution_workload_rebind() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS authz_executions_workload_binding_immutable
    ON public.authz_executions;
CREATE TRIGGER authz_executions_workload_binding_immutable
    BEFORE UPDATE OF workload_application_id, workload_subject
    ON public.authz_executions
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_execution_workload_rebind();
DO $paca_execution_application_fk$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.authz_executions'::regclass
          AND conname = 'authz_executions_workload_application_fkey'
    ) THEN
        ALTER TABLE public.authz_executions
            ADD CONSTRAINT authz_executions_workload_application_fkey
            FOREIGN KEY (tenant_id, workload_application_id)
            REFERENCES public.ai_applications (tenant_id, application_id);
    END IF;
END
$paca_execution_application_fk$;

CREATE INDEX IF NOT EXISTS authz_executions_active_workload_application_idx
    ON public.authz_executions (tenant_id, workload_application_id)
    WHERE workload_application_id IS NOT NULL AND status = 'executing';

-- Bind issued permits to the approved workload so suspension/revocation can
-- invalidate outstanding permits in the same transaction as the review.
ALTER TABLE public.authz_permits
    ADD COLUMN IF NOT EXISTS workload_application_id UUID;

CREATE OR REPLACE FUNCTION public.paca_reject_permit_workload_rebind()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_permit_workload_binding$
BEGIN
    IF OLD.workload_application_id IS DISTINCT FROM NEW.workload_application_id THEN
        RAISE EXCEPTION 'permit workload application binding is immutable'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$paca_permit_workload_binding$;
REVOKE ALL ON FUNCTION public.paca_reject_permit_workload_rebind() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS authz_permits_workload_binding_immutable
    ON public.authz_permits;
CREATE TRIGGER authz_permits_workload_binding_immutable
    BEFORE UPDATE OF workload_application_id
    ON public.authz_permits
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_permit_workload_rebind();
DO $paca_permit_application_fk$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.authz_permits'::regclass
          AND conname = 'authz_permits_workload_application_fkey'
    ) THEN
        ALTER TABLE public.authz_permits
            ADD CONSTRAINT authz_permits_workload_application_fkey
            FOREIGN KEY (tenant_id, workload_application_id)
            REFERENCES public.ai_applications (tenant_id, application_id);
    END IF;
END
$paca_permit_application_fk$;
CREATE INDEX IF NOT EXISTS authz_permits_issued_workload_application_idx
    ON public.authz_permits (tenant_id, workload_application_id)
    WHERE workload_application_id IS NOT NULL AND status = 'issued';

CREATE INDEX IF NOT EXISTS ai_applications_tenant_status_idx
    ON public.ai_applications (tenant_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS ai_applications_tenant_owner_idx
    ON public.ai_applications (tenant_id, owner_subject);

ALTER TABLE public.ai_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_applications FORCE ROW LEVEL SECURITY;
DO $paca_reset_ai_application_policies$
DECLARE
    existing_policy record;
BEGIN
    FOR existing_policy IN
        SELECT polname FROM pg_policy
        WHERE polrelid = 'public.ai_applications'::regclass
    LOOP
        EXECUTE format('DROP POLICY %I ON public.ai_applications', existing_policy.polname);
    END LOOP;
END
$paca_reset_ai_application_policies$;
CREATE POLICY ai_applications_tenant_isolation ON public.ai_applications
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

-- Each lifecycle transition is an append-only reviewer record. The transition,
-- review row and audit event are written in the same PostgreSQL transaction.
CREATE TABLE IF NOT EXISTS public.ai_application_reviews (
    review_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    application_id UUID NOT NULL,
    reviewer_subject TEXT NOT NULL CHECK (
        reviewer_subject <> '' AND length(reviewer_subject) <= 256
    ),
    previous_status TEXT CHECK (
        previous_status IS NULL OR previous_status IN ('pending', 'approved', 'suspended', 'revoked')
    ),
    new_status TEXT NOT NULL
        CHECK (new_status IN ('approved', 'suspended', 'revoked')),
    rationale TEXT NOT NULL CHECK (
        length(rationale) BETWEEN 12 AND 1000
    ),
    conditions JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(conditions) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, application_id)
        REFERENCES public.ai_applications (tenant_id, application_id)
);

CREATE INDEX IF NOT EXISTS ai_application_reviews_tenant_history_idx
    ON public.ai_application_reviews (tenant_id, application_id, occurred_at DESC);

ALTER TABLE public.ai_application_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_application_reviews FORCE ROW LEVEL SECURITY;
DO $paca_reset_ai_application_review_policies$
DECLARE
    existing_policy record;
BEGIN
    FOR existing_policy IN
        SELECT polname FROM pg_policy
        WHERE polrelid = 'public.ai_application_reviews'::regclass
    LOOP
        EXECUTE format(
            'DROP POLICY %I ON public.ai_application_reviews',
            existing_policy.polname
        );
    END LOOP;
END
$paca_reset_ai_application_review_policies$;
CREATE POLICY ai_application_reviews_tenant_isolation ON public.ai_application_reviews
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_reject_ai_application_review_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_application_review_guard$
BEGIN
    RAISE EXCEPTION 'ai_application_reviews is append-only';
END;
$paca_application_review_guard$;
REVOKE ALL ON FUNCTION public.paca_reject_ai_application_review_mutation() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_application_reviews_no_mutation
    ON public.ai_application_reviews;
CREATE TRIGGER ai_application_reviews_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_application_reviews
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_application_review_mutation();


-- Direct runtime UPDATEs must not change identity or approval state. Lifecycle
-- transitions are performed only by the SECURITY DEFINER function below, which
-- locks the row, validates the signed tenant context, and appends review history.
CREATE OR REPLACE FUNCTION public.paca_register_ai_application(
    p_tenant_id text,
    p_actor_subject text,
    p_application_id uuid,
    p_workload_subject text,
    p_name text,
    p_owner_subject text,
    p_department_id text,
    p_provider text,
    p_model text,
    p_purpose text,
    p_environment text,
    p_data_scopes jsonb
)
RETURNS SETOF public.ai_applications
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_register_ai_application$
DECLARE
    tenant_context text;
    tenant_principal text;
    created_row public.ai_applications%ROWTYPE;
BEGIN
    -- paca_current_tenant_id validates the HMAC signature, backend PID,
    -- transaction ID, key ID and expiry before the signed principal is read.
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'AI application registration identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_application_id IS NULL
       OR p_actor_subject IS NULL OR p_actor_subject = ''
       OR p_actor_subject <> btrim(p_actor_subject) OR length(p_actor_subject) > 256
       OR p_workload_subject IS NULL OR p_workload_subject = ''
       OR p_workload_subject <> btrim(p_workload_subject)
       OR length(p_workload_subject) > 256
       OR p_name IS NULL OR p_name <> btrim(p_name) OR length(p_name) < 1
       OR length(p_name) > 200
       OR p_owner_subject IS NULL OR p_owner_subject = ''
       OR p_owner_subject <> btrim(p_owner_subject) OR length(p_owner_subject) > 256
       OR (p_department_id IS NOT NULL AND (
            p_department_id = '' OR p_department_id <> btrim(p_department_id)
            OR length(p_department_id) > 128
       ))
       OR p_provider IS NULL OR p_provider <> btrim(p_provider)
       OR length(p_provider) < 1 OR length(p_provider) > 128
       OR p_model IS NULL OR p_model <> btrim(p_model)
       OR length(p_model) < 1 OR length(p_model) > 200
       OR p_purpose IS NULL OR p_purpose <> btrim(p_purpose)
       OR length(p_purpose) < 1 OR length(p_purpose) > 2000
       OR p_environment IS NULL OR p_environment <> btrim(p_environment)
       OR length(p_environment) < 1 OR length(p_environment) > 64 THEN
        RAISE EXCEPTION 'invalid AI application registration fields'
            USING ERRCODE = '22023';
    END IF;
    IF p_data_scopes IS NULL OR jsonb_typeof(p_data_scopes) <> 'array' THEN
        RAISE EXCEPTION 'AI application data_scopes must be a JSON array'
            USING ERRCODE = '22023';
    END IF;
    IF pg_column_size(p_data_scopes) > 16384
       OR jsonb_array_length(p_data_scopes) > 64
       OR EXISTS (
            SELECT 1
            FROM jsonb_array_elements(p_data_scopes) AS item(value)
            WHERE jsonb_typeof(item.value) <> 'string'
               OR length(item.value #>> '{}') < 1
               OR length(item.value #>> '{}') > 128
               OR btrim(item.value #>> '{}') = ''
               OR item.value #>> '{}' <> btrim(item.value #>> '{}')
       )
       OR (
            SELECT count(*)
            FROM jsonb_array_elements_text(p_data_scopes) AS scope(value)
       ) <> (
            SELECT count(DISTINCT scope.value)
            FROM jsonb_array_elements_text(p_data_scopes) AS scope(value)
       ) THEN
        RAISE EXCEPTION 'AI application data_scopes must be a bounded array of unique strings'
            USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.ai_applications (
        tenant_id, application_id, workload_subject, name, owner_subject,
        department_id, provider, model, purpose, environment, data_scopes,
        status, conditions, created_by
    ) VALUES (
        p_tenant_id, p_application_id, p_workload_subject, p_name, p_owner_subject,
        p_department_id, p_provider, p_model, p_purpose, p_environment,
        p_data_scopes, 'pending', '{}'::jsonb, p_actor_subject
    )
    RETURNING * INTO created_row;

    RETURN NEXT created_row;
    RETURN;
END;
$paca_register_ai_application$;
REVOKE ALL ON FUNCTION public.paca_register_ai_application(
    text, text, uuid, text, text, text, text, text, text, text, text, jsonb
) FROM PUBLIC, paca_runtime;

-- Serialize an execution claim with concurrent approval/suspension/revocation.
-- The caller keeps this row lock until the same transaction inserts its claim.
CREATE OR REPLACE FUNCTION public.paca_lock_ai_application_for_execution(
    p_tenant_id text,
    p_application_id uuid
)
RETURNS TABLE (application_id uuid, status text)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_lock_ai_application$
    SELECT application.application_id, application.status
    FROM public.ai_applications AS application
    WHERE p_tenant_id = public.paca_current_tenant_id()
      AND application.tenant_id = p_tenant_id
      AND application.application_id = p_application_id
    FOR SHARE
$paca_lock_ai_application$;
REVOKE ALL ON FUNCTION public.paca_lock_ai_application_for_execution(text, uuid)
    FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_guard_ai_application_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_ai_application_update_guard$
DECLARE
    trusted_owner text;
BEGIN
    SELECT pg_get_userbyid(c.relowner)
    INTO trusted_owner
    FROM pg_class AS c
    WHERE c.oid = 'public.ai_applications'::regclass;

    IF current_user <> trusted_owner THEN
        RAISE EXCEPTION 'AI application updates must use the reviewer transition function'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$paca_ai_application_update_guard$;
REVOKE ALL ON FUNCTION public.paca_guard_ai_application_update() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_applications_no_direct_update ON public.ai_applications;
CREATE TRIGGER ai_applications_no_direct_update
    BEFORE UPDATE ON public.ai_applications
    FOR EACH ROW EXECUTE FUNCTION public.paca_guard_ai_application_update();

-- Runtime inserts can register workloads but cannot pre-approve them or
-- attribute registration to another identity. Bind INSERT to the signed context.
CREATE OR REPLACE FUNCTION public.paca_guard_ai_application_insert()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_ai_application_insert_guard$
DECLARE
    tenant_context text;
    tenant_principal text;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM NEW.tenant_id
       OR tenant_principal IS DISTINCT FROM NEW.created_by THEN
        RAISE EXCEPTION 'AI application registration does not match signed tenant context'
            USING ERRCODE = '42501';
    END IF;
    IF NEW.status <> 'pending' OR NEW.conditions <> '{}'::jsonb THEN
        RAISE EXCEPTION 'AI applications must be registered pending without review conditions'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$paca_ai_application_insert_guard$;
REVOKE ALL ON FUNCTION public.paca_guard_ai_application_insert() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_applications_pending_registration_only ON public.ai_applications;
CREATE TRIGGER ai_applications_pending_registration_only
    BEFORE INSERT ON public.ai_applications
    FOR EACH ROW EXECUTE FUNCTION public.paca_guard_ai_application_insert();

CREATE OR REPLACE FUNCTION public.paca_review_ai_application(
    p_tenant_id text,
    p_reviewer_subject text,
    p_application_id uuid,
    p_new_status text,
    p_rationale text,
    p_conditions jsonb
)
RETURNS SETOF public.ai_applications
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_review_ai_application$
DECLARE
    current_row public.ai_applications%ROWTYPE;
    updated_row public.ai_applications%ROWTYPE;
    tenant_context text;
    tenant_principal text;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'AI application review tenant context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_reviewer_subject IS DISTINCT FROM tenant_principal THEN
        RAISE EXCEPTION 'AI application reviewer does not match signed tenant context principal'
            USING ERRCODE = '42501';
    END IF;
    IF p_reviewer_subject IS NULL OR p_reviewer_subject = ''
       OR length(p_reviewer_subject) > 256 THEN
        RAISE EXCEPTION 'invalid reviewer identity' USING ERRCODE = '22023';
    END IF;
    IF p_new_status IS NULL OR p_new_status NOT IN ('approved', 'suspended', 'revoked') THEN
        RAISE EXCEPTION 'invalid AI application target status' USING ERRCODE = '22023';
    END IF;
    IF p_rationale IS NULL OR length(btrim(p_rationale)) < 12
       OR length(p_rationale) > 1000 THEN
        RAISE EXCEPTION 'review rationale must contain 12 to 1000 characters'
            USING ERRCODE = '22023';
    END IF;
    IF p_conditions IS NULL OR jsonb_typeof(p_conditions) <> 'object'
       OR pg_column_size(p_conditions) > 32000 THEN
        RAISE EXCEPTION 'review conditions must be a bounded JSON object'
            USING ERRCODE = '22023';
    END IF;

    SELECT *
    INTO current_row
    FROM public.ai_applications
    WHERE tenant_id = p_tenant_id
      AND application_id = p_application_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    IF p_new_status = 'approved'
       AND p_reviewer_subject IN (current_row.owner_subject, current_row.created_by) THEN
        RAISE EXCEPTION 'AI application cannot be approved by its owner or registrant'
            USING ERRCODE = '22023';
    END IF;

    -- A claimed execution is already past the authorization boundary. Do not
    -- transition the workload while its adapter effect is still running.
    -- The review serializes on current_row's FOR UPDATE lock with claim's
    -- FOR SHARE lock, so either the claim wins and this sees an active row,
    -- or this transition wins and the claim observes a non-approved status.
    IF p_new_status IN ('suspended', 'revoked')
       AND EXISTS (
            SELECT 1
            FROM public.authz_executions AS execution
            WHERE execution.tenant_id = p_tenant_id
              AND execution.workload_application_id = p_application_id
              AND execution.status = 'executing'
       ) THEN
        RAISE EXCEPTION 'AI application has an execution in progress'
            USING ERRCODE = '55006';
    END IF;

    IF NOT (
        (current_row.status = 'pending' AND p_new_status IN ('approved', 'revoked'))
        OR (current_row.status = 'approved' AND p_new_status IN ('suspended', 'revoked'))
        OR (current_row.status = 'suspended' AND p_new_status IN ('approved', 'revoked'))
    ) THEN
        RAISE EXCEPTION 'AI application transition not permitted: % -> %',
            current_row.status, p_new_status
            USING ERRCODE = '22023';
    END IF;

    UPDATE public.ai_applications
    SET status = p_new_status,
        conditions = p_conditions,
        updated_at = now()
    WHERE tenant_id = p_tenant_id
      AND application_id = p_application_id
    RETURNING * INTO updated_row;

    INSERT INTO public.ai_application_reviews (
        tenant_id, application_id, reviewer_subject, previous_status,
        new_status, rationale, conditions
    ) VALUES (
        p_tenant_id, p_application_id, p_reviewer_subject, current_row.status,
        p_new_status, btrim(p_rationale), p_conditions
    );

    IF p_new_status IN ('suspended', 'revoked') THEN
        UPDATE public.authz_permits
        SET status = 'revoked', updated_at = now()
        WHERE tenant_id = p_tenant_id
          AND workload_application_id = p_application_id
          AND status = 'issued';
    END IF;

    RETURN NEXT updated_row;
    RETURN;
END;
$paca_review_ai_application$;
REVOKE ALL ON FUNCTION public.paca_review_ai_application(
    text, text, uuid, text, text, jsonb
) FROM PUBLIC, paca_runtime;


-- Tenant-scoped AI risk register. Risk changes are made only through signed-context
-- SECURITY DEFINER functions; the runtime receives read-only table access.
CREATE TABLE IF NOT EXISTS public.ai_risks (
    tenant_id TEXT NOT NULL,
    risk_id UUID NOT NULL,
    application_id UUID NOT NULL,
    category TEXT NOT NULL CHECK (category <> '' AND length(category) <= 64),
    title TEXT NOT NULL CHECK (title <> '' AND length(title) <= 200),
    description TEXT NOT NULL CHECK (length(description) BETWEEN 1 AND 4000),
    likelihood SMALLINT NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
    impact SMALLINT NOT NULL CHECK (impact BETWEEN 1 AND 5),
    mitigation_plan TEXT NOT NULL CHECK (length(mitigation_plan) BETWEEN 1 AND 4000),
    owner_subject TEXT NOT NULL CHECK (owner_subject <> '' AND length(owner_subject) <= 256),
    review_due_at TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'mitigating', 'accepted', 'closed')),
    residual_likelihood SMALLINT CHECK (residual_likelihood BETWEEN 1 AND 5),
    residual_impact SMALLINT CHECK (residual_impact BETWEEN 1 AND 5),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    created_by TEXT NOT NULL CHECK (created_by <> '' AND length(created_by) <= 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, risk_id),
    FOREIGN KEY (tenant_id, application_id)
        REFERENCES public.ai_applications (tenant_id, application_id),
    CHECK (
        (residual_likelihood IS NULL AND residual_impact IS NULL)
        OR (residual_likelihood IS NOT NULL AND residual_impact IS NOT NULL)
    ),
    CHECK (status NOT IN ('accepted', 'closed') OR residual_likelihood IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS ai_risks_tenant_application_idx
    ON public.ai_risks (tenant_id, application_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS ai_risks_tenant_status_due_idx
    ON public.ai_risks (tenant_id, status, review_due_at);

ALTER TABLE public.ai_risks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_risks_tenant_isolation ON public.ai_risks;
CREATE POLICY ai_risks_tenant_isolation ON public.ai_risks
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE TABLE IF NOT EXISTS public.ai_risk_history (
    history_id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    risk_id UUID NOT NULL,
    actor_subject TEXT NOT NULL CHECK (actor_subject <> '' AND length(actor_subject) <= 256),
    event_type TEXT NOT NULL CHECK (event_type IN ('created', 'updated', 'status_changed', 'reassessed')),
    rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 1 AND 1000),
    previous_state JSONB,
    new_state JSONB NOT NULL CHECK (jsonb_typeof(new_state) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, risk_id)
        REFERENCES public.ai_risks (tenant_id, risk_id)
);

CREATE INDEX IF NOT EXISTS ai_risk_history_tenant_risk_idx
    ON public.ai_risk_history (tenant_id, risk_id, occurred_at DESC, history_id DESC);

ALTER TABLE public.ai_risk_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_risk_history_tenant_isolation ON public.ai_risk_history;
CREATE POLICY ai_risk_history_tenant_isolation ON public.ai_risk_history
    USING (tenant_id = public.paca_current_tenant_id())
    WITH CHECK (tenant_id = public.paca_current_tenant_id());

CREATE OR REPLACE FUNCTION public.paca_reject_ai_risk_history_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_ai_risk_history_guard$
BEGIN
    RAISE EXCEPTION 'ai_risk_history is append-only';
END;
$paca_ai_risk_history_guard$;
REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_history_mutation() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_risk_history_no_mutation ON public.ai_risk_history;
CREATE TRIGGER ai_risk_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_risk_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_risk_history_mutation();

CREATE OR REPLACE FUNCTION public.paca_create_ai_risk(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_risk_id UUID,
    p_application_id UUID,
    p_category TEXT,
    p_title TEXT,
    p_description TEXT,
    p_likelihood INTEGER,
    p_impact INTEGER,
    p_mitigation_plan TEXT,
    p_owner_subject TEXT,
    p_review_due_at TIMESTAMPTZ
)
RETURNS SETOF public.ai_risks
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_create_ai_risk$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    created_row public.ai_risks%ROWTYPE;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'AI risk creation identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_risk_id IS NULL OR p_application_id IS NULL
       OR p_category IS NULL OR p_category <> btrim(p_category)
       OR length(p_category) < 1 OR length(p_category) > 64
       OR p_title IS NULL OR p_title <> btrim(p_title)
       OR length(p_title) < 1 OR length(p_title) > 200
       OR p_description IS NULL OR length(p_description) < 1 OR length(p_description) > 4000
       OR p_likelihood IS NULL OR p_likelihood NOT BETWEEN 1 AND 5
       OR p_impact IS NULL OR p_impact NOT BETWEEN 1 AND 5
       OR p_mitigation_plan IS NULL OR length(p_mitigation_plan) < 1 OR length(p_mitigation_plan) > 4000
       OR p_owner_subject IS NULL OR p_owner_subject <> btrim(p_owner_subject)
       OR length(p_owner_subject) < 1 OR length(p_owner_subject) > 256
       OR p_actor_subject IS NULL OR p_actor_subject <> btrim(p_actor_subject)
       OR length(p_actor_subject) < 1 OR length(p_actor_subject) > 256 THEN
        RAISE EXCEPTION 'invalid AI risk fields' USING ERRCODE = '22023';
    END IF;

    INSERT INTO public.ai_risks (
        tenant_id, risk_id, application_id, category, title, description,
        likelihood, impact, mitigation_plan, owner_subject, review_due_at, created_by
    ) VALUES (
        p_tenant_id, p_risk_id, p_application_id, p_category, p_title, p_description,
        p_likelihood, p_impact, p_mitigation_plan, p_owner_subject, p_review_due_at, p_actor_subject
    )
    RETURNING * INTO created_row;

    INSERT INTO public.ai_risk_history (
        tenant_id, risk_id, actor_subject, event_type, rationale, previous_state, new_state
    ) VALUES (
        p_tenant_id, p_risk_id, p_actor_subject, 'created',
        'Initial risk registration', NULL, to_jsonb(created_row)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id, reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_risk_created', 'ai_risk.create',
        p_risk_id::text, 'risk_registered',
        jsonb_build_object('risk_id', p_risk_id, 'application_id', p_application_id,
                           'category', p_category, 'version', 1)
    );

    RETURN NEXT created_row;
    RETURN;
END;
$paca_create_ai_risk$;
REVOKE ALL ON FUNCTION public.paca_create_ai_risk(
    TEXT, TEXT, TEXT, UUID, UUID, TEXT, TEXT, TEXT, INTEGER, INTEGER, TEXT, TEXT, TIMESTAMPTZ
) FROM PUBLIC, paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_update_ai_risk(
    p_tenant_id TEXT,
    p_actor_subject TEXT,
    p_request_id TEXT,
    p_risk_id UUID,
    p_expected_version INTEGER,
    p_category TEXT,
    p_title TEXT,
    p_description TEXT,
    p_likelihood INTEGER,
    p_impact INTEGER,
    p_mitigation_plan TEXT,
    p_owner_subject TEXT,
    p_review_due_at TIMESTAMPTZ,
    p_status TEXT,
    p_residual_likelihood INTEGER,
    p_residual_impact INTEGER,
    p_rationale TEXT
)
RETURNS SETOF public.ai_risks
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_update_ai_risk$
DECLARE
    tenant_context TEXT;
    tenant_principal TEXT;
    current_row public.ai_risks%ROWTYPE;
    updated_row public.ai_risks%ROWTYPE;
    history_event TEXT;
BEGIN
    tenant_context := public.paca_current_tenant_id();
    tenant_principal := current_setting('paca.ctx_principal_id', true);
    IF tenant_context IS DISTINCT FROM p_tenant_id
       OR tenant_principal IS DISTINCT FROM p_actor_subject THEN
        RAISE EXCEPTION 'AI risk update identity context mismatch'
            USING ERRCODE = '42501';
    END IF;
    IF p_risk_id IS NULL OR p_expected_version IS NULL OR p_expected_version < 1
       OR p_category IS NULL OR p_category <> btrim(p_category)
       OR length(p_category) < 1 OR length(p_category) > 64
       OR p_title IS NULL OR p_title <> btrim(p_title)
       OR length(p_title) < 1 OR length(p_title) > 200
       OR p_description IS NULL OR length(p_description) < 1 OR length(p_description) > 4000
       OR p_likelihood IS NULL OR p_likelihood NOT BETWEEN 1 AND 5
       OR p_impact IS NULL OR p_impact NOT BETWEEN 1 AND 5
       OR p_mitigation_plan IS NULL OR length(p_mitigation_plan) < 1 OR length(p_mitigation_plan) > 4000
       OR p_owner_subject IS NULL OR p_owner_subject <> btrim(p_owner_subject)
       OR length(p_owner_subject) < 1 OR length(p_owner_subject) > 256
       OR p_status IS NULL OR p_status NOT IN ('open', 'mitigating', 'accepted', 'closed')
       OR (p_residual_likelihood IS NULL) <> (p_residual_impact IS NULL)
       OR (p_residual_likelihood IS NOT NULL AND p_residual_likelihood NOT BETWEEN 1 AND 5)
       OR (p_residual_impact IS NOT NULL AND p_residual_impact NOT BETWEEN 1 AND 5)
       OR (p_status IN ('accepted', 'closed') AND p_residual_likelihood IS NULL)
       OR p_rationale IS NULL OR length(btrim(p_rationale)) < 12 OR length(p_rationale) > 1000 THEN
        RAISE EXCEPTION 'invalid AI risk update fields' USING ERRCODE = '22023';
    END IF;

    SELECT * INTO current_row
    FROM public.ai_risks
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF current_row.version <> p_expected_version THEN
        RAISE EXCEPTION 'AI risk version conflict' USING ERRCODE = '40001';
    END IF;

    IF current_row.status = 'closed' THEN
        RAISE EXCEPTION 'closed AI risks are terminal' USING ERRCODE = '22023';
    END IF;
    IF NOT (
        current_row.status = p_status
        OR (current_row.status = 'open' AND p_status IN ('mitigating', 'accepted', 'closed'))
        OR (current_row.status = 'mitigating' AND p_status IN ('open', 'accepted', 'closed'))
        OR (current_row.status = 'accepted' AND p_status IN ('mitigating', 'closed'))
    ) THEN
        RAISE EXCEPTION 'AI risk status transition not permitted' USING ERRCODE = '22023';
    END IF;

    UPDATE public.ai_risks
    SET category = p_category, title = p_title, description = p_description,
        likelihood = p_likelihood, impact = p_impact, mitigation_plan = p_mitigation_plan,
        owner_subject = p_owner_subject, review_due_at = p_review_due_at,
        status = p_status, residual_likelihood = p_residual_likelihood,
        residual_impact = p_residual_impact, version = version + 1, updated_at = now()
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id
    RETURNING * INTO updated_row;

    history_event := CASE
        WHEN current_row.status <> updated_row.status THEN 'status_changed'
        WHEN current_row.likelihood <> updated_row.likelihood
          OR current_row.impact <> updated_row.impact
          OR current_row.residual_likelihood IS DISTINCT FROM updated_row.residual_likelihood
          OR current_row.residual_impact IS DISTINCT FROM updated_row.residual_impact
            THEN 'reassessed'
        ELSE 'updated'
    END;

    INSERT INTO public.ai_risk_history (
        tenant_id, risk_id, actor_subject, event_type, rationale, previous_state, new_state
    ) VALUES (
        p_tenant_id, p_risk_id, p_actor_subject, history_event, btrim(p_rationale),
        to_jsonb(current_row), to_jsonb(updated_row)
    );

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type, action, resource_id, reason_code, details
    ) VALUES (
        p_request_id, p_tenant_id, p_actor_subject, 'ai_risk_updated', 'ai_risk.update',
        p_risk_id::text, history_event,
        jsonb_build_object('risk_id', p_risk_id, 'application_id', updated_row.application_id,
                           'status', updated_row.status, 'version', updated_row.version)
    );

    RETURN NEXT updated_row;
    RETURN;
END;
$paca_update_ai_risk$;
REVOKE ALL ON FUNCTION public.paca_update_ai_risk(
    TEXT, TEXT, TEXT, UUID, INTEGER, TEXT, TEXT, TEXT, INTEGER, INTEGER, TEXT, TEXT,
    TIMESTAMPTZ, TEXT, INTEGER, INTEGER, TEXT
) FROM PUBLIC, paca_runtime;




-- Tenant-scoped risk mitigation tasks and evidence metadata. Evidence payloads
-- are never uploaded or fetched by PACA; reference is an opaque ticket/commit/run
-- identifier and sha256 is the caller-supplied digest of externally held evidence.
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
    event_type TEXT NOT NULL CHECK (event_type IN ('created', 'updated', 'status_changed', 'evidence_completed')),
    rationale TEXT NOT NULL CHECK (length(rationale) BETWEEN 1 AND 1000),
    previous_state JSONB,
    new_state JSONB NOT NULL CHECK (jsonb_typeof(new_state) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, risk_id, mitigation_id)
        REFERENCES public.ai_risk_mitigations (tenant_id, risk_id, mitigation_id)
);

CREATE INDEX IF NOT EXISTS ai_risk_mitigation_history_lookup_idx
    ON public.ai_risk_mitigation_history (tenant_id, risk_id, mitigation_id, occurred_at DESC, history_id DESC);

ALTER TABLE public.ai_risk_mitigation_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_mitigation_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_risk_mitigation_history_tenant_isolation ON public.ai_risk_mitigation_history;
CREATE POLICY ai_risk_mitigation_history_tenant_isolation ON public.ai_risk_mitigation_history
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
REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_mitigation_history_mutation() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_risk_mitigation_history_no_mutation ON public.ai_risk_mitigation_history;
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
        CHECK (evidence_reference ~ '^[A-Za-z0-9][A-Za-z0-9._#-]{0,255}
-- runtime_grants.sql transaction restores only the reviewed least-privilege
-- access. This closes the interval between the two administrator migrations.
ALTER SCHEMA public OWNER TO CURRENT_USER;
ALTER TABLE public.protected_resources OWNER TO CURRENT_USER;
ALTER TABLE public.authz_permits OWNER TO CURRENT_USER;
ALTER TABLE public.authz_executions OWNER TO CURRENT_USER;
ALTER TABLE public.audit_events OWNER TO CURRENT_USER;
ALTER SEQUENCE public.audit_events_event_id_seq OWNER TO CURRENT_USER;
ALTER TABLE public.ai_applications OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_reviews OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risks OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_history OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_mitigations OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_mitigation_history OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_mitigation_evidence OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_mitigation_evidence_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_risk_history_history_id_seq OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_risk_mitigation_history_history_id_seq OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_risk_mitigation_evidence_history_history_id_seq OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_application_reviews_review_id_seq OWNER TO CURRENT_USER;

REVOKE CREATE ON SCHEMA public FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE
    public.protected_resources,
    public.authz_permits,
    public.authz_executions,
    public.audit_events,
    public.ai_applications,
    public.ai_application_reviews,
    public.ai_risks,
    public.ai_risk_history,
    public.ai_risk_mitigations,
    public.ai_risk_mitigation_history,
    public.ai_risk_mitigation_evidence,
    public.ai_risk_mitigation_evidence_history
FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE
    public.audit_events_event_id_seq,
    public.ai_application_reviews_review_id_seq,
    public.ai_risk_history_history_id_seq,
    public.ai_risk_mitigation_history_history_id_seq,
    public.ai_risk_mitigation_evidence_history_history_id_seq
FROM PUBLIC, paca_runtime;

-- A legacy text registry is retained for administrators, not for the runtime.
DO $paca_quarantine_legacy_registry$
BEGIN
    IF to_regclass('public.ai_applications_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_applications_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_applications_legacy FROM PUBLIC, paca_runtime';
    END IF;
    IF to_regclass('public.ai_application_reviews_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_application_reviews_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_application_reviews_legacy FROM PUBLIC, paca_runtime';
    END IF;
END
$paca_quarantine_legacy_registry$;

-- CREATE OR REPLACE preserves SECURITY DEFINER ownership. Reassign the
-- authorization entry points in this same transaction; older helper functions
-- installed by runtime_grants.sql are included when they already exist.
DO $paca_restore_function_owners$
DECLARE
    target_function regprocedure;
BEGIN
    FOREACH target_function IN ARRAY ARRAY[
        'public.paca_constant_time_equal(bytea, bytea)'::regprocedure,
        'public.paca_context_is_valid()'::regprocedure,
        'public.paca_current_tenant_id()'::regprocedure,
        'public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text)'::regprocedure,
        'public.paca_reject_execution_workload_rebind()'::regprocedure,
        'public.paca_reject_permit_workload_rebind()'::regprocedure,
        'public.paca_reject_audit_mutation()'::regprocedure,
        'public.paca_reject_ai_application_review_mutation()'::regprocedure,
        'public.paca_register_ai_application(text, text, uuid, text, text, text, text, text, text, text, text, jsonb)'::regprocedure,
        'public.paca_lock_ai_application_for_execution(text, uuid)'::regprocedure,
        'public.paca_guard_ai_application_update()'::regprocedure,
        'public.paca_guard_ai_application_insert()'::regprocedure,
        'public.paca_review_ai_application(text, text, uuid, text, text, jsonb)'::regprocedure,
        'public.paca_reject_ai_risk_history_mutation()'::regprocedure,
        'public.paca_create_ai_risk(text, text, text, uuid, uuid, text, text, text, integer, integer, text, text, timestamp with time zone)'::regprocedure,
        'public.paca_update_ai_risk(text, text, text, uuid, integer, text, text, text, integer, integer, text, text, timestamp with time zone, text, integer, integer, text)'::regprocedure,
        'public.paca_reject_ai_risk_mitigation_history_mutation()'::regprocedure,
        'public.paca_reject_ai_risk_mitigation_evidence_history_mutation()'::regprocedure,
        'public.paca_guard_ai_risk_mitigation_evidence()'::regprocedure,
        'public.paca_guard_ai_risk_close()'::regprocedure,
        'public.paca_create_ai_risk_mitigation(text, text, text, uuid, uuid, text, text, text, timestamp with time zone)'::regprocedure,
        'public.paca_update_ai_risk_mitigation(text, text, text, uuid, uuid, integer, text, text, text, timestamp with time zone, text, text)'::regprocedure,
        'public.paca_submit_ai_risk_mitigation_evidence(text, text, text, uuid, uuid, uuid, text, text, text, text)'::regprocedure,
        'public.paca_verify_ai_risk_mitigation_evidence(text, text, text, uuid, uuid, uuid, integer, text, text)'::regprocedure
    ]
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END LOOP;

    target_function := to_regprocedure('public.paca_lock_resource_for_execution(text, text)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;

    target_function := to_regprocedure('public.paca_mark_stale_executions_unknown(integer)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;
END
$paca_restore_function_owners$;

-- The HMAC primitive is enabled for the trusted verifier owner by the grants
-- migration only; the runtime never calls it directly.
REVOKE ALL ON FUNCTION public.hmac(bytea, bytea, text) FROM PUBLIC, paca_runtime;

COMMIT;
),
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}
-- runtime_grants.sql transaction restores only the reviewed least-privilege
-- access. This closes the interval between the two administrator migrations.
ALTER SCHEMA public OWNER TO CURRENT_USER;
ALTER TABLE public.protected_resources OWNER TO CURRENT_USER;
ALTER TABLE public.authz_permits OWNER TO CURRENT_USER;
ALTER TABLE public.authz_executions OWNER TO CURRENT_USER;
ALTER TABLE public.audit_events OWNER TO CURRENT_USER;
ALTER SEQUENCE public.audit_events_event_id_seq OWNER TO CURRENT_USER;
ALTER TABLE public.ai_applications OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_reviews OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risks OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_risk_history_history_id_seq OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_application_reviews_review_id_seq OWNER TO CURRENT_USER;

REVOKE CREATE ON SCHEMA public FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE
    public.protected_resources,
    public.authz_permits,
    public.authz_executions,
    public.audit_events,
    public.ai_applications,
    public.ai_application_reviews
FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE
    public.audit_events_event_id_seq,
    public.ai_application_reviews_review_id_seq
FROM PUBLIC, paca_runtime;

-- A legacy text registry is retained for administrators, not for the runtime.
DO $paca_quarantine_legacy_registry$
BEGIN
    IF to_regclass('public.ai_applications_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_applications_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_applications_legacy FROM PUBLIC, paca_runtime';
    END IF;
    IF to_regclass('public.ai_application_reviews_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_application_reviews_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_application_reviews_legacy FROM PUBLIC, paca_runtime';
    END IF;
END
$paca_quarantine_legacy_registry$;

-- CREATE OR REPLACE preserves SECURITY DEFINER ownership. Reassign the
-- authorization entry points in this same transaction; older helper functions
-- installed by runtime_grants.sql are included when they already exist.
DO $paca_restore_function_owners$
DECLARE
    target_function regprocedure;
BEGIN
    FOREACH target_function IN ARRAY ARRAY[
        'public.paca_constant_time_equal(bytea, bytea)'::regprocedure,
        'public.paca_context_is_valid()'::regprocedure,
        'public.paca_current_tenant_id()'::regprocedure,
        'public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text)'::regprocedure,
        'public.paca_reject_execution_workload_rebind()'::regprocedure,
        'public.paca_reject_permit_workload_rebind()'::regprocedure,
        'public.paca_reject_audit_mutation()'::regprocedure,
        'public.paca_reject_ai_application_review_mutation()'::regprocedure,
        'public.paca_register_ai_application(text, text, uuid, text, text, text, text, text, text, text, text, jsonb)'::regprocedure,
        'public.paca_lock_ai_application_for_execution(text, uuid)'::regprocedure,
        'public.paca_guard_ai_application_update()'::regprocedure,
        'public.paca_guard_ai_application_insert()'::regprocedure,
        'public.paca_review_ai_application(text, text, uuid, text, text, jsonb)'::regprocedure,
        'public.paca_reject_ai_risk_history_mutation()'::regprocedure,
        'public.paca_create_ai_risk(text, text, text, uuid, uuid, text, text, text, integer, integer, text, text, timestamp with time zone)'::regprocedure,
        'public.paca_update_ai_risk(text, text, text, uuid, integer, text, text, text, integer, integer, text, text, timestamp with time zone, text, integer, integer, text)'::regprocedure
    ]
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END LOOP;

    target_function := to_regprocedure('public.paca_lock_resource_for_execution(text, text)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;

    target_function := to_regprocedure('public.paca_mark_stale_executions_unknown(integer)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;
END
$paca_restore_function_owners$;

-- The HMAC primitive is enabled for the trusted verifier owner by the grants
-- migration only; the runtime never calls it directly.
REVOKE ALL ON FUNCTION public.hmac(bytea, bytea, text) FROM PUBLIC, paca_runtime;

COMMIT;
),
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
        (verification_status = 'pending' AND verified_by IS NULL AND verification_rationale IS NULL AND verified_at IS NULL)
        OR
        (verification_status IN ('accepted', 'rejected')
            AND verified_by IS NOT NULL AND verification_rationale IS NOT NULL AND verified_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS ai_risk_mitigation_evidence_lookup_idx
    ON public.ai_risk_mitigation_evidence (tenant_id, risk_id, mitigation_id, verification_status, created_at DESC);

ALTER TABLE public.ai_risk_mitigation_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_risk_mitigation_evidence FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_risk_mitigation_evidence_tenant_isolation ON public.ai_risk_mitigation_evidence;
CREATE POLICY ai_risk_mitigation_evidence_tenant_isolation ON public.ai_risk_mitigation_evidence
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
REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_mitigation_evidence_history_mutation() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_risk_mitigation_evidence_history_no_mutation
    ON public.ai_risk_mitigation_evidence_history;
CREATE TRIGGER ai_risk_mitigation_evidence_history_no_mutation
    BEFORE UPDATE OR DELETE ON public.ai_risk_mitigation_evidence_history
    FOR EACH ROW EXECUTE FUNCTION public.paca_reject_ai_risk_mitigation_evidence_history_mutation();

-- Evidence content and its externally held reference/digest are immutable.
-- Only the single pending -> accepted/rejected verification transition is mutable.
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
       OR NEW.version <> OLD.version + 1 THEN
        RAISE EXCEPTION 'risk mitigation evidence is immutable except for one verification decision';
    END IF;
    RETURN NEW;
END;
$paca_risk_mitigation_evidence_guard$;
REVOKE ALL ON FUNCTION public.paca_guard_ai_risk_mitigation_evidence() FROM PUBLIC, paca_runtime;
DROP TRIGGER IF EXISTS ai_risk_mitigation_evidence_guard ON public.ai_risk_mitigation_evidence;
CREATE TRIGGER ai_risk_mitigation_evidence_guard
    BEFORE UPDATE OR DELETE ON public.ai_risk_mitigation_evidence
    FOR EACH ROW EXECUTE FUNCTION public.paca_guard_ai_risk_mitigation_evidence();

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
    IF p_risk_id IS NULL OR p_mitigation_id IS NULL OR p_expected_version IS NULL OR p_expected_version < 1
       OR p_title IS NULL OR p_title <> btrim(p_title) OR length(p_title) NOT BETWEEN 1 AND 200
       OR p_description IS NULL OR length(p_description) NOT BETWEEN 1 AND 2000
       OR p_owner_subject IS NULL OR p_owner_subject <> btrim(p_owner_subject)
          OR length(p_owner_subject) NOT BETWEEN 1 AND 256
       OR p_status NOT IN ('open', 'in_progress', 'completed', 'cancelled')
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
       OR p_evidence_type NOT IN ('test_run', 'change_ticket', 'policy_review', 'document_reference', 'other')
       OR p_evidence_reference IS NULL OR p_evidence_reference !~ '^[A-Za-z0-9][A-Za-z0-9._#-]{0,255}
-- runtime_grants.sql transaction restores only the reviewed least-privilege
-- access. This closes the interval between the two administrator migrations.
ALTER SCHEMA public OWNER TO CURRENT_USER;
ALTER TABLE public.protected_resources OWNER TO CURRENT_USER;
ALTER TABLE public.authz_permits OWNER TO CURRENT_USER;
ALTER TABLE public.authz_executions OWNER TO CURRENT_USER;
ALTER TABLE public.audit_events OWNER TO CURRENT_USER;
ALTER SEQUENCE public.audit_events_event_id_seq OWNER TO CURRENT_USER;
ALTER TABLE public.ai_applications OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_reviews OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risks OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_risk_history_history_id_seq OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_application_reviews_review_id_seq OWNER TO CURRENT_USER;

REVOKE CREATE ON SCHEMA public FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE
    public.protected_resources,
    public.authz_permits,
    public.authz_executions,
    public.audit_events,
    public.ai_applications,
    public.ai_application_reviews
FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE
    public.audit_events_event_id_seq,
    public.ai_application_reviews_review_id_seq
FROM PUBLIC, paca_runtime;

-- A legacy text registry is retained for administrators, not for the runtime.
DO $paca_quarantine_legacy_registry$
BEGIN
    IF to_regclass('public.ai_applications_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_applications_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_applications_legacy FROM PUBLIC, paca_runtime';
    END IF;
    IF to_regclass('public.ai_application_reviews_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_application_reviews_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_application_reviews_legacy FROM PUBLIC, paca_runtime';
    END IF;
END
$paca_quarantine_legacy_registry$;

-- CREATE OR REPLACE preserves SECURITY DEFINER ownership. Reassign the
-- authorization entry points in this same transaction; older helper functions
-- installed by runtime_grants.sql are included when they already exist.
DO $paca_restore_function_owners$
DECLARE
    target_function regprocedure;
BEGIN
    FOREACH target_function IN ARRAY ARRAY[
        'public.paca_constant_time_equal(bytea, bytea)'::regprocedure,
        'public.paca_context_is_valid()'::regprocedure,
        'public.paca_current_tenant_id()'::regprocedure,
        'public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text)'::regprocedure,
        'public.paca_reject_execution_workload_rebind()'::regprocedure,
        'public.paca_reject_permit_workload_rebind()'::regprocedure,
        'public.paca_reject_audit_mutation()'::regprocedure,
        'public.paca_reject_ai_application_review_mutation()'::regprocedure,
        'public.paca_register_ai_application(text, text, uuid, text, text, text, text, text, text, text, text, jsonb)'::regprocedure,
        'public.paca_lock_ai_application_for_execution(text, uuid)'::regprocedure,
        'public.paca_guard_ai_application_update()'::regprocedure,
        'public.paca_guard_ai_application_insert()'::regprocedure,
        'public.paca_review_ai_application(text, text, uuid, text, text, jsonb)'::regprocedure,
        'public.paca_reject_ai_risk_history_mutation()'::regprocedure,
        'public.paca_create_ai_risk(text, text, text, uuid, uuid, text, text, text, integer, integer, text, text, timestamp with time zone)'::regprocedure,
        'public.paca_update_ai_risk(text, text, text, uuid, integer, text, text, text, integer, integer, text, text, timestamp with time zone, text, integer, integer, text)'::regprocedure
    ]
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END LOOP;

    target_function := to_regprocedure('public.paca_lock_resource_for_execution(text, text)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;

    target_function := to_regprocedure('public.paca_mark_stale_executions_unknown(integer)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;
END
$paca_restore_function_owners$;

-- The HMAC primitive is enabled for the trusted verifier owner by the grants
-- migration only; the runtime never calls it directly.
REVOKE ALL ON FUNCTION public.hmac(bytea, bytea, text) FROM PUBLIC, paca_runtime;

COMMIT;

       OR p_sha256 IS NULL OR p_sha256 !~ '^[0-9a-f]{64}
-- runtime_grants.sql transaction restores only the reviewed least-privilege
-- access. This closes the interval between the two administrator migrations.
ALTER SCHEMA public OWNER TO CURRENT_USER;
ALTER TABLE public.protected_resources OWNER TO CURRENT_USER;
ALTER TABLE public.authz_permits OWNER TO CURRENT_USER;
ALTER TABLE public.authz_executions OWNER TO CURRENT_USER;
ALTER TABLE public.audit_events OWNER TO CURRENT_USER;
ALTER SEQUENCE public.audit_events_event_id_seq OWNER TO CURRENT_USER;
ALTER TABLE public.ai_applications OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_reviews OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risks OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_risk_history_history_id_seq OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_application_reviews_review_id_seq OWNER TO CURRENT_USER;

REVOKE CREATE ON SCHEMA public FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE
    public.protected_resources,
    public.authz_permits,
    public.authz_executions,
    public.audit_events,
    public.ai_applications,
    public.ai_application_reviews
FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE
    public.audit_events_event_id_seq,
    public.ai_application_reviews_review_id_seq
FROM PUBLIC, paca_runtime;

-- A legacy text registry is retained for administrators, not for the runtime.
DO $paca_quarantine_legacy_registry$
BEGIN
    IF to_regclass('public.ai_applications_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_applications_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_applications_legacy FROM PUBLIC, paca_runtime';
    END IF;
    IF to_regclass('public.ai_application_reviews_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_application_reviews_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_application_reviews_legacy FROM PUBLIC, paca_runtime';
    END IF;
END
$paca_quarantine_legacy_registry$;

-- CREATE OR REPLACE preserves SECURITY DEFINER ownership. Reassign the
-- authorization entry points in this same transaction; older helper functions
-- installed by runtime_grants.sql are included when they already exist.
DO $paca_restore_function_owners$
DECLARE
    target_function regprocedure;
BEGIN
    FOREACH target_function IN ARRAY ARRAY[
        'public.paca_constant_time_equal(bytea, bytea)'::regprocedure,
        'public.paca_context_is_valid()'::regprocedure,
        'public.paca_current_tenant_id()'::regprocedure,
        'public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text)'::regprocedure,
        'public.paca_reject_execution_workload_rebind()'::regprocedure,
        'public.paca_reject_permit_workload_rebind()'::regprocedure,
        'public.paca_reject_audit_mutation()'::regprocedure,
        'public.paca_reject_ai_application_review_mutation()'::regprocedure,
        'public.paca_register_ai_application(text, text, uuid, text, text, text, text, text, text, text, text, jsonb)'::regprocedure,
        'public.paca_lock_ai_application_for_execution(text, uuid)'::regprocedure,
        'public.paca_guard_ai_application_update()'::regprocedure,
        'public.paca_guard_ai_application_insert()'::regprocedure,
        'public.paca_review_ai_application(text, text, uuid, text, text, jsonb)'::regprocedure,
        'public.paca_reject_ai_risk_history_mutation()'::regprocedure,
        'public.paca_create_ai_risk(text, text, text, uuid, uuid, text, text, text, integer, integer, text, text, timestamp with time zone)'::regprocedure,
        'public.paca_update_ai_risk(text, text, text, uuid, integer, text, text, text, integer, integer, text, text, timestamp with time zone, text, integer, integer, text)'::regprocedure
    ]
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END LOOP;

    target_function := to_regprocedure('public.paca_lock_resource_for_execution(text, text)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;

    target_function := to_regprocedure('public.paca_mark_stale_executions_unknown(integer)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;
END
$paca_restore_function_owners$;

-- The HMAC primitive is enabled for the trusted verifier owner by the grants
-- migration only; the runtime never calls it directly.
REVOKE ALL ON FUNCTION public.hmac(bytea, bytea, text) FROM PUBLIC, paca_runtime;

COMMIT;

       OR p_description IS NULL OR length(p_description) NOT BETWEEN 1 AND 2000 THEN
        RAISE EXCEPTION 'invalid risk mitigation evidence fields' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO risk_row FROM public.ai_risks
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF risk_row.status NOT IN ('open', 'mitigating') THEN
        RAISE EXCEPTION 'evidence can only be submitted for open or mitigating risks' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO mitigation_row FROM public.ai_risk_mitigations
    WHERE tenant_id = p_tenant_id AND risk_id = p_risk_id AND mitigation_id = p_mitigation_id
    FOR UPDATE;
    IF NOT FOUND THEN RETURN; END IF;
    IF mitigation_row.status NOT IN ('open', 'in_progress') THEN
        RAISE EXCEPTION 'evidence can only be added to active mitigation tasks' USING ERRCODE = '22023';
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
       OR p_decision NOT IN ('accepted', 'rejected')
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
        RAISE EXCEPTION 'risk mitigation evidence has already been reviewed' USING ERRCODE = '22023';
    END IF;
    IF evidence_row.submitted_by = p_actor_subject THEN
        RAISE EXCEPTION 'evidence submitter cannot verify their own evidence' USING ERRCODE = '42501';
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

-- Commit this schema with the application role fenced out. The following
-- runtime_grants.sql transaction restores only the reviewed least-privilege
-- access. This closes the interval between the two administrator migrations.
ALTER SCHEMA public OWNER TO CURRENT_USER;
ALTER TABLE public.protected_resources OWNER TO CURRENT_USER;
ALTER TABLE public.authz_permits OWNER TO CURRENT_USER;
ALTER TABLE public.authz_executions OWNER TO CURRENT_USER;
ALTER TABLE public.audit_events OWNER TO CURRENT_USER;
ALTER SEQUENCE public.audit_events_event_id_seq OWNER TO CURRENT_USER;
ALTER TABLE public.ai_applications OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_reviews OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risks OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_risk_history_history_id_seq OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_application_reviews_review_id_seq OWNER TO CURRENT_USER;

REVOKE CREATE ON SCHEMA public FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE
    public.protected_resources,
    public.authz_permits,
    public.authz_executions,
    public.audit_events,
    public.ai_applications,
    public.ai_application_reviews
FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE
    public.audit_events_event_id_seq,
    public.ai_application_reviews_review_id_seq
FROM PUBLIC, paca_runtime;

-- A legacy text registry is retained for administrators, not for the runtime.
DO $paca_quarantine_legacy_registry$
BEGIN
    IF to_regclass('public.ai_applications_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_applications_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_applications_legacy FROM PUBLIC, paca_runtime';
    END IF;
    IF to_regclass('public.ai_application_reviews_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_application_reviews_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_application_reviews_legacy FROM PUBLIC, paca_runtime';
    END IF;
END
$paca_quarantine_legacy_registry$;

-- CREATE OR REPLACE preserves SECURITY DEFINER ownership. Reassign the
-- authorization entry points in this same transaction; older helper functions
-- installed by runtime_grants.sql are included when they already exist.
DO $paca_restore_function_owners$
DECLARE
    target_function regprocedure;
BEGIN
    FOREACH target_function IN ARRAY ARRAY[
        'public.paca_constant_time_equal(bytea, bytea)'::regprocedure,
        'public.paca_context_is_valid()'::regprocedure,
        'public.paca_current_tenant_id()'::regprocedure,
        'public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text)'::regprocedure,
        'public.paca_reject_execution_workload_rebind()'::regprocedure,
        'public.paca_reject_permit_workload_rebind()'::regprocedure,
        'public.paca_reject_audit_mutation()'::regprocedure,
        'public.paca_reject_ai_application_review_mutation()'::regprocedure,
        'public.paca_register_ai_application(text, text, uuid, text, text, text, text, text, text, text, text, jsonb)'::regprocedure,
        'public.paca_lock_ai_application_for_execution(text, uuid)'::regprocedure,
        'public.paca_guard_ai_application_update()'::regprocedure,
        'public.paca_guard_ai_application_insert()'::regprocedure,
        'public.paca_review_ai_application(text, text, uuid, text, text, jsonb)'::regprocedure,
        'public.paca_reject_ai_risk_history_mutation()'::regprocedure,
        'public.paca_create_ai_risk(text, text, text, uuid, uuid, text, text, text, integer, integer, text, text, timestamp with time zone)'::regprocedure,
        'public.paca_update_ai_risk(text, text, text, uuid, integer, text, text, text, integer, integer, text, text, timestamp with time zone, text, integer, integer, text)'::regprocedure
    ]
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END LOOP;

    target_function := to_regprocedure('public.paca_lock_resource_for_execution(text, text)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;

    target_function := to_regprocedure('public.paca_mark_stale_executions_unknown(integer)');
    IF target_function IS NOT NULL THEN
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, paca_runtime', target_function);
    END IF;
END
$paca_restore_function_owners$;

-- The HMAC primitive is enabled for the trusted verifier owner by the grants
-- migration only; the runtime never calls it directly.
REVOKE ALL ON FUNCTION public.hmac(bytea, bytea, text) FROM PUBLIC, paca_runtime;

COMMIT;
