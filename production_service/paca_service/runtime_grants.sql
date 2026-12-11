-- Run using the trusted database migration administrator, never paca_runtime.
BEGIN;
DO $paca_migration_guard$
BEGIN
    IF current_user = 'paca_runtime' THEN
        RAISE EXCEPTION 'runtime_grants.sql must run as a trusted database administrator';
    END IF;
END
$paca_migration_guard$;

-- CREATE OR REPLACE does not change existing object owners. Reclaim the public
-- application objects before revoking old ACLs or granting runtime access.
ALTER SCHEMA public OWNER TO CURRENT_USER;
ALTER SCHEMA paca_private OWNER TO CURRENT_USER;

-- Keep future functions created by this migration owner non-executable by
-- PUBLIC by default. PostgreSQL applies global defaults before per-schema
-- defaults, so a schema-specific REVOKE cannot cancel a global PUBLIC EXECUTE
-- grant. Revoke the global function default for this migration owner; runtime
-- entry points required below are granted explicitly.
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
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
ALTER TABLE public.security_alerts OWNER TO CURRENT_USER;
ALTER TABLE public.security_alert_history OWNER TO CURRENT_USER;
ALTER SEQUENCE public.security_alert_history_history_id_seq OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_security_alert_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_evaluate_security_alerts(text, text, text, integer, integer)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_update_security_alert(text, text, text, uuid, integer, text, text)
    OWNER TO CURRENT_USER;
ALTER TABLE public.security_incidents OWNER TO CURRENT_USER;
ALTER TABLE public.security_incident_history OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_policies OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_policy_versions OWNER TO CURRENT_USER;
ALTER TABLE public.ai_application_policy_history OWNER TO CURRENT_USER;
ALTER TABLE public.ai_policy_scope_assignments OWNER TO CURRENT_USER;
ALTER TABLE public.ai_tenant_directory_members OWNER TO CURRENT_USER;
ALTER TABLE public.ai_tenant_directory_settings OWNER TO CURRENT_USER;
ALTER TABLE public.ai_tenant_directory_history OWNER TO CURRENT_USER;
ALTER TABLE public.ai_risk_mitigation_evidence_blobs OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_ai_risk_mitigation_evidence_blob_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_store_ai_risk_mitigation_evidence_blob(
    text, text, text, uuid, uuid, uuid, text, text, integer, text, bytea, bytea
) OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_tenant_directory_history_history_id_seq OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_ai_tenant_directory_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_require_active_directory_member() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_upsert_ai_tenant_directory_member(
    text, text, text, text, text, text, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_set_ai_tenant_directory_enforcement(
    text, text, text, boolean
) OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_application_policy_history_history_id_seq OWNER TO CURRENT_USER;
ALTER SEQUENCE public.security_incident_history_history_id_seq OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_security_incident_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_create_security_incident(
    text, text, text, uuid, uuid, uuid, text, text, text, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_update_security_incident(
    text, text, text, uuid, integer, text, text, text, text
) OWNER TO CURRENT_USER;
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

ALTER FUNCTION public.paca_contain_security_incident(
    text, text, text, uuid, integer, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_ai_risk_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_lock_active_ai_application_policy(
    text, text, uuid
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_ai_application_policy_version_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_ai_application_policy_history_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_create_ai_application_policy(
    text, text, text, uuid, uuid, uuid, text, jsonb, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_create_ai_application_policy_version(
    text, text, text, uuid, uuid, jsonb, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_mark_ai_application_policy_tested(
    text, text, text, uuid, integer, text, jsonb
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_review_ai_application_policy_version(
    text, text, text, uuid, integer, text, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_activate_ai_application_policy_version(
    text, text, text, uuid, integer, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_deactivate_ai_application_policy(
    text, text, text, uuid, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_set_ai_policy_scope_assignment(
    text, text, text, uuid, text, text, uuid
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_remove_ai_policy_scope_assignment(
    text, text, text, text, text
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_create_ai_risk(
    text, text, text, uuid, uuid, text, text, text, integer, integer, text, text, timestamptz
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_update_ai_risk(
    text, text, text, uuid, integer, text, text, text, integer, integer, text, text,
    timestamptz, text, integer, integer, text
) OWNER TO CURRENT_USER;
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
ALTER FUNCTION public.paca_reject_execution_workload_rebind() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_permit_workload_rebind() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_register_ai_application(
    text, text, uuid, text, text, text, text, text, text, text, text, jsonb
) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_lock_ai_application_for_execution(text, uuid)
    OWNER TO CURRENT_USER;
ALTER SEQUENCE public.ai_application_reviews_review_id_seq OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_constant_time_equal(bytea, bytea) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_audit_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_reject_ai_application_review_mutation() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_guard_ai_application_update() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_guard_ai_application_insert() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_review_ai_application(text, text, uuid, text, text, jsonb)
    OWNER TO CURRENT_USER;

-- Runtime can invoke the verifier/setter but cannot read the private HMAC key.
REVOKE ALL ON SCHEMA paca_private FROM PUBLIC;
REVOKE ALL ON SCHEMA paca_private FROM paca_runtime;
REVOKE ALL ON TABLE paca_private.tenant_context_keys FROM PUBLIC;
REVOKE ALL ON TABLE paca_private.tenant_context_keys FROM paca_runtime;
REVOKE ALL ON FUNCTION public.paca_constant_time_equal(bytea, bytea) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_context_is_valid() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_current_tenant_id() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text) FROM PUBLIC, paca_runtime;

GRANT EXECUTE ON FUNCTION public.paca_context_is_valid() TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_current_tenant_id() TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text) TO paca_runtime;

-- Apply as the schema owner / migration administrator after schema.sql.
REVOKE CREATE ON SCHEMA public FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE public.protected_resources, public.authz_permits,
    public.authz_executions, public.audit_events FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE public.audit_events_event_id_seq FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE public.ai_applications, public.ai_application_reviews FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE public.ai_application_reviews_review_id_seq FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE public.ai_risks, public.ai_risk_history FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE
    public.ai_risk_mitigations,
    public.ai_risk_mitigation_history,
    public.ai_risk_mitigation_evidence,
    public.ai_risk_mitigation_evidence_history
FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE
    public.ai_risk_history_history_id_seq,
    public.ai_risk_mitigation_history_history_id_seq,
    public.ai_risk_mitigation_evidence_history_history_id_seq
FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE public.security_alerts, public.security_alert_history FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE public.security_alert_history_history_id_seq FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_security_alert_history_mutation() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_evaluate_security_alerts(text, text, text, integer, integer)
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_update_security_alert(text, text, text, uuid, integer, text, text)
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE public.security_incidents, public.security_incident_history FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE public.ai_application_policies,
    public.ai_application_policy_versions,
    public.ai_application_policy_history FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE public.ai_application_policy_history_history_id_seq
    FROM PUBLIC, paca_runtime;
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
REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_history_mutation() FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE public.ai_policy_scope_assignments FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE public.ai_tenant_directory_members,
    public.ai_tenant_directory_settings, public.ai_tenant_directory_history
FROM PUBLIC, paca_runtime;
REVOKE ALL ON SEQUENCE public.ai_tenant_directory_history_history_id_seq FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_tenant_directory_history_mutation() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_require_active_directory_member() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_upsert_ai_tenant_directory_member(
    text, text, text, text, text, text, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_set_ai_tenant_directory_enforcement(
    text, text, text, boolean
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON TABLE public.ai_risk_mitigation_evidence_blobs FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_mitigation_evidence_blob_mutation()
    FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_store_ai_risk_mitigation_evidence_blob(
    text, text, text, uuid, uuid, uuid, text, text, integer, text, bytea, bytea
) FROM PUBLIC, paca_runtime;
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
REVOKE ALL ON FUNCTION public.paca_set_ai_policy_scope_assignment(
    text, text, text, uuid, text, text, uuid
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_remove_ai_policy_scope_assignment(
    text, text, text, text, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_create_ai_risk(
    text, text, text, uuid, uuid, text, text, text, integer, integer, text, text, timestamptz
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_update_ai_risk(
    text, text, text, uuid, integer, text, text, text, integer, integer, text, text,
    timestamptz, text, integer, integer, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_mitigation_history_mutation() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_risk_mitigation_evidence_history_mutation() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_guard_ai_risk_mitigation_evidence() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_guard_ai_risk_close() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_create_ai_risk_mitigation(
    text, text, text, uuid, uuid, text, text, text, timestamptz
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_update_ai_risk_mitigation(
    text, text, text, uuid, uuid, integer, text, text, text, timestamptz, text, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_submit_ai_risk_mitigation_evidence(
    text, text, text, uuid, uuid, uuid, text, text, text, text
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_verify_ai_risk_mitigation_evidence(
    text, text, text, uuid, uuid, uuid, integer, text, text
) FROM PUBLIC, paca_runtime;

-- Older text-ID governance tables are preserved as read-only migration
-- archives. Reclaim ownership and revoke all former runtime access explicitly.
DO $paca_secure_legacy_registry$
BEGIN
    IF to_regclass('public.ai_applications_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_applications_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_applications_legacy FROM PUBLIC, paca_runtime';
    END IF;
    IF to_regclass('public.ai_application_reviews_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_application_reviews_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_application_reviews_legacy FROM PUBLIC, paca_runtime';
    END IF;
    IF to_regclass('public.ai_risks_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_risks_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_risks_legacy FROM PUBLIC, paca_runtime';
    END IF;
    IF to_regclass('public.ai_risk_history_legacy') IS NOT NULL THEN
        ALTER TABLE public.ai_risk_history_legacy OWNER TO CURRENT_USER;
        EXECUTE 'REVOKE ALL ON TABLE public.ai_risk_history_legacy FROM PUBLIC, paca_runtime';
    END IF;
END
$paca_secure_legacy_registry$;

-- Pre-gateway operational relations remain available for administrator review.
-- Preserve their names and rows, but remove stale PUBLIC/runtime access.
DO $paca_quarantine_legacy_operational_tables$
DECLARE
    target_relation text;
    target_column record;
    target_sequence record;
BEGIN
    FOREACH target_relation IN ARRAY ARRAY[
        'ai_applications_legacy',
        'ai_application_reviews_legacy',
                        'ai_risks_legacy',
                        'ai_risk_history_legacy',
        'incidents',
        'policy_assignments',
        'policy_versions'
    ]
    LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_class AS relation
            JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
            WHERE ns.nspname = 'public'
              AND relation.relname = target_relation
              AND relation.relkind IN ('r', 'p')
        ) THEN
            EXECUTE format(
                'ALTER TABLE public.%I OWNER TO CURRENT_USER',
                target_relation
            );
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_class AS relation
            JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
            WHERE ns.nspname = 'public'
              AND relation.relname = target_relation
              AND relation.relkind IN ('r', 'p', 'v', 'm', 'f')
        ) THEN
            EXECUTE format(
                'REVOKE ALL ON TABLE public.%I FROM PUBLIC, paca_runtime',
                target_relation
            );

            -- Table-level REVOKE does not clear explicit per-column ACLs.
            FOR target_column IN
                SELECT attribute.attname
                FROM pg_class AS relation
                JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
                JOIN pg_attribute AS attribute ON attribute.attrelid = relation.oid
                WHERE ns.nspname = 'public'
                  AND relation.relname = target_relation
                  AND attribute.attnum > 0
                  AND NOT attribute.attisdropped
            LOOP
                EXECUTE format(
                    'REVOKE ALL (%I) ON TABLE public.%I FROM PUBLIC, paca_runtime',
                    target_column.attname,
                    target_relation
                );
            END LOOP;
        END IF;
    END LOOP;

    -- Include both OWNED BY sequences and sequences referenced by a legacy
    -- column DEFAULT. A default dependency can exist without an ownership link.
    -- If a sequence is shared with a non-legacy relation, stop and require an
    -- operator-led dependency review rather than breaking another consumer.
    FOR target_sequence IN
        SELECT sequence_ns.nspname, sequence_relation.relname
        FROM pg_class AS sequence_relation
        JOIN pg_namespace AS sequence_ns
          ON sequence_ns.oid = sequence_relation.relnamespace
        WHERE sequence_relation.relkind = 'S'
          AND (
              EXISTS (
                  SELECT 1
                  FROM pg_depend AS ownership_dependency
                  JOIN pg_class AS owning_relation
                    ON owning_relation.oid = ownership_dependency.refobjid
                  JOIN pg_namespace AS owning_ns
                    ON owning_ns.oid = owning_relation.relnamespace
                  WHERE ownership_dependency.classid = 'pg_class'::regclass
                    AND ownership_dependency.objid = sequence_relation.oid
                    AND ownership_dependency.refclassid = 'pg_class'::regclass
                    AND ownership_dependency.deptype IN ('a', 'i')
                    AND owning_ns.nspname = 'public'
                    AND owning_relation.relname IN (
                        'ai_applications_legacy',
                        'ai_application_reviews_legacy',
                        'ai_risks_legacy',
                        'ai_risk_history_legacy',
                        'incidents',
                        'policy_assignments',
                        'policy_versions'
                    )
              )
              OR EXISTS (
                  SELECT 1
                  FROM pg_depend AS default_dependency
                  JOIN pg_attrdef AS column_default
                    ON default_dependency.classid = 'pg_attrdef'::regclass
                   AND default_dependency.objid = column_default.oid
                  JOIN pg_class AS default_relation
                    ON default_relation.oid = column_default.adrelid
                  JOIN pg_namespace AS default_ns
                    ON default_ns.oid = default_relation.relnamespace
                  WHERE default_dependency.refclassid = 'pg_class'::regclass
                    AND default_dependency.refobjid = sequence_relation.oid
                    AND default_ns.nspname = 'public'
                    AND default_relation.relname IN (
                        'ai_applications_legacy',
                        'ai_application_reviews_legacy',
                        'ai_risks_legacy',
                        'ai_risk_history_legacy',
                        'incidents',
                        'policy_assignments',
                        'policy_versions'
                    )
              )
          )
    LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_depend AS default_dependency
            JOIN pg_attrdef AS column_default
              ON default_dependency.classid = 'pg_attrdef'::regclass
             AND default_dependency.objid = column_default.oid
            JOIN pg_class AS dependent_relation
              ON dependent_relation.oid = column_default.adrelid
            JOIN pg_namespace AS dependent_ns
              ON dependent_ns.oid = dependent_relation.relnamespace
            WHERE default_dependency.refclassid = 'pg_class'::regclass
              AND default_dependency.refobjid = to_regclass(
                  format('%I.%I', target_sequence.nspname, target_sequence.relname)
              )
              AND NOT (
                  dependent_ns.nspname = 'public'
                  AND dependent_relation.relname IN (
                      'ai_applications_legacy',
                      'ai_application_reviews_legacy',
                        'ai_risks_legacy',
                        'ai_risk_history_legacy',
                      'incidents',
                      'policy_assignments',
                      'policy_versions'
                  )
              )
        ) THEN
            RAISE EXCEPTION
                'legacy_sequence_shared_default_dependency_requires_review:%',
                format('%I.%I', target_sequence.nspname, target_sequence.relname);
        END IF;

        IF EXISTS (
            SELECT 1
            FROM pg_depend AS ownership_dependency
            JOIN pg_class AS owning_relation
              ON owning_relation.oid = ownership_dependency.refobjid
            JOIN pg_namespace AS owning_ns
              ON owning_ns.oid = owning_relation.relnamespace
            WHERE ownership_dependency.classid = 'pg_class'::regclass
              AND ownership_dependency.objid = to_regclass(
                  format('%I.%I', target_sequence.nspname, target_sequence.relname)
              )
              AND ownership_dependency.refclassid = 'pg_class'::regclass
              AND ownership_dependency.deptype IN ('a', 'i')
              AND NOT (
                  owning_ns.nspname = 'public'
                  AND owning_relation.relname IN (
                      'ai_applications_legacy',
                      'ai_application_reviews_legacy',
                        'ai_risks_legacy',
                        'ai_risk_history_legacy',
                      'incidents',
                      'policy_assignments',
                      'policy_versions'
                  )
              )
        ) THEN
            RAISE EXCEPTION
                'legacy_sequence_shared_ownership_requires_review:%',
                format('%I.%I', target_sequence.nspname, target_sequence.relname);
        END IF;

        EXECUTE format(
            'ALTER SEQUENCE %I.%I OWNER TO CURRENT_USER',
            target_sequence.nspname,
            target_sequence.relname
        );
        EXECUTE format(
            'REVOKE ALL ON SEQUENCE %I.%I FROM PUBLIC, paca_runtime',
            target_sequence.nspname,
            target_sequence.relname
        );
    END LOOP;
END
$paca_quarantine_legacy_operational_tables$;
REVOKE ALL ON FUNCTION public.paca_reject_audit_mutation() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_ai_application_review_mutation() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_execution_workload_rebind() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_reject_permit_workload_rebind() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_guard_ai_application_update() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_guard_ai_application_insert() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_review_ai_application(
    text, text, uuid, text, text, jsonb
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_register_ai_application(
    text, text, uuid, text, text, text, text, text, text, text, text, jsonb
) FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_lock_ai_application_for_execution(text, uuid)
    FROM PUBLIC, paca_runtime;

-- Lock trusted resource rows for the duration of an execution-claim transaction
-- without granting the API UPDATE privilege on the resource table.
CREATE OR REPLACE FUNCTION public.paca_lock_resource_for_execution(
    p_tenant_id text,
    p_resource_id text
)
RETURNS TABLE (
    tenant_id text,
    resource_id text,
    owner_id text,
    kind text,
    status text,
    attributes jsonb
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_lock$
    SELECT pr.tenant_id, pr.resource_id, pr.owner_id, pr.kind, pr.status, pr.attributes
    FROM public.protected_resources AS pr
    WHERE p_tenant_id = public.paca_current_tenant_id()
      AND pr.tenant_id = p_tenant_id
      AND pr.resource_id = p_resource_id
    FOR SHARE
$paca_lock$;

REVOKE ALL ON FUNCTION public.paca_lock_resource_for_execution(text, text) FROM PUBLIC, paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_lock_resource_for_execution(text, text) TO paca_runtime;

-- Stale-execution recovery is a cross-tenant administrative operation.
-- Keep it bounded and SECURITY DEFINER, but do not grant EXECUTE to paca_runtime;
-- ordinary application-role queries remain subject to tenant RLS policies.
CREATE OR REPLACE FUNCTION public.paca_mark_stale_executions_unknown(
    p_stale_after_seconds integer
)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_recovery$
DECLARE
    stale_row record;
    changed_count integer := 0;
BEGIN
    IF p_stale_after_seconds IS NULL
       OR p_stale_after_seconds < 1
       OR p_stale_after_seconds > 86400 THEN
        RAISE EXCEPTION 'stale threshold must be between 1 and 86400 seconds'
            USING ERRCODE = '22023';
    END IF;

    FOR stale_row IN
        UPDATE public.authz_executions AS e
        SET status = 'unknown',
            error_code = 'stale_execution_recovered',
            finished_at = now()
        WHERE e.status = 'executing'
          AND e.started_at < now() - make_interval(secs => p_stale_after_seconds)
        RETURNING e.execution_id, e.permit_id, e.tenant_id, e.principal_id
    LOOP
        UPDATE public.authz_permits AS p
        SET status = 'unknown', updated_at = now()
        WHERE p.permit_id = stale_row.permit_id
          AND p.tenant_id = stale_row.tenant_id
          AND p.principal_id = stale_row.principal_id;

        INSERT INTO public.audit_events (
            tenant_id, principal_id, event_type, permit_id, execution_id, reason_code
        ) VALUES (
            stale_row.tenant_id, stale_row.principal_id, 'execution_unknown',
            stale_row.permit_id, stale_row.execution_id, 'stale_execution_recovered'
        );
        changed_count := changed_count + 1;
    END LOOP;
    RETURN changed_count;
END;
$paca_recovery$;

-- CREATE OR REPLACE preserves the existing function owner. On an upgraded
-- database, explicitly move every SECURITY DEFINER entry point to the trusted
-- migration administrator so a legacy runtime-owned function cannot retain
-- owner privileges after its EXECUTE grant is revoked.
DO $paca_function_owners$
DECLARE
    target_function regprocedure;
BEGIN
    FOREACH target_function IN ARRAY ARRAY[
        'public.paca_context_is_valid()'::regprocedure,
        'public.paca_current_tenant_id()'::regprocedure,
        'public.paca_set_tenant_context(text, text, integer, text, bigint, bigint, text, text)'::regprocedure,
        'public.paca_lock_resource_for_execution(text, text)'::regprocedure,
        'public.paca_mark_stale_executions_unknown(integer)'::regprocedure
    ]
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', target_function, current_user);
    END LOOP;
END
$paca_function_owners$;

-- pgcrypto grants extension routines to PUBLIC by default. The tenant-context
-- verifier is SECURITY DEFINER and runs as this trusted owner, so keep only its
-- required HMAC primitive available to the migration/function owner. The API
-- runtime receives EXECUTE only on the verifier/setter entry points above.
REVOKE ALL ON FUNCTION public.hmac(bytea, bytea, text) FROM PUBLIC, paca_runtime;
GRANT EXECUTE ON FUNCTION public.hmac(bytea, bytea, text) TO CURRENT_USER;

REVOKE ALL ON FUNCTION public.paca_mark_stale_executions_unknown(integer) FROM PUBLIC, paca_runtime;
-- Global stale-execution recovery is intentionally owner/admin-only.

GRANT USAGE ON SCHEMA public TO paca_runtime;
-- Resource records are provisioned by a trusted administrative process.
-- The API runtime may read records but must not create or alter authorization facts.
GRANT SELECT ON protected_resources TO paca_runtime;
GRANT SELECT, INSERT, UPDATE ON authz_permits TO paca_runtime;
GRANT SELECT, INSERT, UPDATE ON authz_executions TO paca_runtime;
GRANT SELECT, INSERT ON audit_events TO paca_runtime;
GRANT USAGE, SELECT ON SEQUENCE audit_events_event_id_seq TO paca_runtime;
-- Registration is an insert-only operation for the runtime role. The
-- SECURITY DEFINER transition function owns all lifecycle updates and review inserts.
GRANT SELECT ON public.ai_applications, public.ai_application_reviews TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_register_ai_application(
    text, text, uuid, text, text, text, text, text, text, text, text, jsonb
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_lock_ai_application_for_execution(text, uuid)
    TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_review_ai_application(
    text, text, uuid, text, text, jsonb
) TO paca_runtime;
-- AI risk records are tenant-readable but all writes and history append operations
-- are mediated by signed-context SECURITY DEFINER functions.
GRANT SELECT ON public.ai_risks, public.ai_risk_history TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_create_ai_risk(
    text, text, text, uuid, uuid, text, text, text, integer, integer, text, text, timestamptz
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_update_ai_risk(
    text, text, text, uuid, integer, text, text, text, integer, integer, text, text,
    timestamptz, text, integer, integer, text
) TO paca_runtime;
-- Mitigation/evidence rows are tenant-readable. All mutations are routed
-- through signed-context SECURITY DEFINER transitions below.
GRANT SELECT ON public.ai_risk_mitigations, public.ai_risk_mitigation_history,
    public.ai_risk_mitigation_evidence, public.ai_risk_mitigation_evidence_history
TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_create_ai_risk_mitigation(
    text, text, text, uuid, uuid, text, text, text, timestamptz
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_update_ai_risk_mitigation(
    text, text, text, uuid, uuid, integer, text, text, text, timestamptz, text, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_submit_ai_risk_mitigation_evidence(
    text, text, text, uuid, uuid, uuid, text, text, text, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_verify_ai_risk_mitigation_evidence(
    text, text, text, uuid, uuid, uuid, integer, text, text
) TO paca_runtime;
-- Monitoring reads are tenant-scoped; alert evaluation and state transitions are
-- mediated by signed-context functions rather than direct table writes.
GRANT SELECT ON public.security_alerts, public.security_alert_history TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_evaluate_security_alerts(
    text, text, text, integer, integer
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_update_security_alert(
    text, text, text, uuid, integer, text, text
) TO paca_runtime;
-- Incident records are tenant-readable; all writes, lifecycle changes and
-- application containment are serialized through signed-context functions.
GRANT SELECT ON public.security_incidents, public.security_incident_history TO paca_runtime;
GRANT SELECT ON public.ai_application_policies,
    public.ai_application_policy_versions,
    public.ai_application_policy_history TO paca_runtime;
GRANT SELECT ON public.ai_policy_scope_assignments TO paca_runtime;
GRANT SELECT ON public.ai_tenant_directory_members,
    public.ai_tenant_directory_settings, public.ai_tenant_directory_history TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_upsert_ai_tenant_directory_member(
    text, text, text, text, text, text, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_set_ai_tenant_directory_enforcement(
    text, text, text, boolean
) TO paca_runtime;
GRANT SELECT ON public.ai_risk_mitigation_evidence_blobs TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_store_ai_risk_mitigation_evidence_blob(
    text, text, text, uuid, uuid, uuid, text, text, integer, text, bytea, bytea
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_lock_active_ai_application_policy(
    text, text, uuid
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_create_ai_application_policy(
    text, text, text, uuid, uuid, uuid, text, jsonb, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_create_ai_application_policy_version(
    text, text, text, uuid, uuid, jsonb, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_mark_ai_application_policy_tested(
    text, text, text, uuid, integer, text, jsonb
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_review_ai_application_policy_version(
    text, text, text, uuid, integer, text, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_activate_ai_application_policy_version(
    text, text, text, uuid, integer, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_deactivate_ai_application_policy(
    text, text, text, uuid, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_set_ai_policy_scope_assignment(
    text, text, text, uuid, text, text, uuid
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_remove_ai_policy_scope_assignment(
    text, text, text, text, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_create_security_incident(
    text, text, text, uuid, uuid, uuid, text, text, text, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_update_security_incident(
    text, text, text, uuid, integer, text, text, text, text
) TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_contain_security_incident(
    text, text, text, uuid, integer, text
) TO paca_runtime;
COMMIT;
