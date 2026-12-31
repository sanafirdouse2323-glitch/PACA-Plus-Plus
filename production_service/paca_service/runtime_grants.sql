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

-- The latest monitor receipt is read/write only via signed-context functions.
ALTER TABLE paca_private.monitor_receipts OWNER TO CURRENT_USER;
REVOKE ALL ON TABLE paca_private.monitor_receipts FROM PUBLIC, paca_runtime;
ALTER FUNCTION public.paca_record_monitor_success(text) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_monitor_receipt(text) OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.paca_record_monitor_success(text),
    public.paca_monitor_receipt(text) FROM PUBLIC, paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_record_monitor_success(text),
    public.paca_monitor_receipt(text) TO paca_runtime;

-- The runtime may admit a verified proof and consult a cutoff only under
-- its signed identity context. It cannot inspect, edit or truncate either table.
ALTER TABLE paca_private.dpop_replay_receipts OWNER TO CURRENT_USER;
ALTER TABLE paca_private.subject_token_cutoffs OWNER TO CURRENT_USER;
REVOKE ALL ON TABLE paca_private.dpop_replay_receipts,
    paca_private.subject_token_cutoffs FROM PUBLIC, paca_runtime;
ALTER FUNCTION public.paca_consume_dpop_proof(text, text, bytea, bigint)
    OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_token_is_active(text, text, bigint)
    OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.paca_consume_dpop_proof(text, text, bytea, bigint),
    public.paca_token_is_active(text, text, bigint) FROM PUBLIC, paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_consume_dpop_proof(text, text, bytea, bigint),
    public.paca_token_is_active(text, text, bigint) TO paca_runtime;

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

-- State guards are independent of the Python store. The runtime can create a
-- one-time execution claim, but only SECURITY DEFINER transitions may finish it.
-- Trusted database administrators retain the ability to perform controlled
-- maintenance; ordinary runtime sessions cannot rewrite execution identity or
-- move records backwards.
CREATE OR REPLACE FUNCTION public.paca_guard_authz_permit_state()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $paca_permit_state_guard$
DECLARE
    linked_execution_status text;
BEGIN
    -- The runtime may create a permit only for the tenant/principal in
    -- the signed transaction context. The table RLS policy alone is tenant-scoped.
    IF TG_OP = 'INSERT' THEN
        IF NEW.status IS DISTINCT FROM 'issued' THEN
            RAISE EXCEPTION 'new authorization permits must start issued'
                USING ERRCODE = '22023';
        END IF;
        IF public.paca_current_tenant_id() IS DISTINCT FROM NEW.tenant_id
           OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM NEW.principal_id THEN
            RAISE EXCEPTION 'permit identity does not match signed tenant context'
                USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;

    -- The trusted database owner performs the explicit cross-tenant recovery
    -- sweep; application SECURITY DEFINER transitions retain runtime session_user.
    IF session_user = (
        SELECT pg_get_userbyid(c.relowner)
        FROM pg_catalog.pg_class AS c
        WHERE c.oid = 'public.authz_permits'::regclass
    ) THEN
        RETURN NEW;
    END IF;

    IF public.paca_current_tenant_id() IS DISTINCT FROM NEW.tenant_id THEN
        RAISE EXCEPTION 'permit transition tenant does not match signed tenant context'
            USING ERRCODE = '42501';
    END IF;

    -- Direct runtime updates have no UPDATE grant. Runtime-callable definer
    -- transitions validate the signed principal at their entry point. A
    -- trusted governance definer such as paca_review_ai_application also
    -- validates the signed reviewer, then revokes permits belonging to a
    -- different workload principal in the same tenant. Do not compare that
    -- permit's principal to the human reviewer here.
    IF current_user IS DISTINCT FROM (
        SELECT pg_get_userbyid(c.relowner)
        FROM pg_catalog.pg_class AS c
        WHERE c.oid = 'public.authz_permits'::regclass
    ) AND current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM NEW.principal_id THEN
        RAISE EXCEPTION 'permit transition principal does not match signed tenant context'
            USING ERRCODE = '42501';
    END IF;

    IF ROW(
        NEW.permit_id, NEW.tenant_id, NEW.principal_id, NEW.action,
        NEW.resource_id, NEW.arguments_digest, NEW.context_digest,
        NEW.policy_revision, NEW.decision_id, NEW.expires_at,
        NEW.created_at, NEW.workload_application_id
    ) IS DISTINCT FROM ROW(
        OLD.permit_id, OLD.tenant_id, OLD.principal_id, OLD.action,
        OLD.resource_id, OLD.arguments_digest, OLD.context_digest,
        OLD.policy_revision, OLD.decision_id, OLD.expires_at,
        OLD.created_at, OLD.workload_application_id
    ) THEN
        RAISE EXCEPTION 'authorization permit identity and decision fields are immutable'
            USING ERRCODE = '42501';
    END IF;

    IF OLD.status = NEW.status THEN
        RAISE EXCEPTION 'authorization permit state must make a valid forward transition'
            USING ERRCODE = '22023';
    END IF;

    IF OLD.status = 'issued' AND NEW.status IN ('executing', 'revoked', 'expired') THEN
        IF NEW.status = 'executing' THEN
            SELECT e.status INTO linked_execution_status
            FROM public.authz_executions AS e
            WHERE e.permit_id = OLD.permit_id
              AND e.tenant_id = OLD.tenant_id
              AND e.principal_id = OLD.principal_id;
            IF linked_execution_status IS DISTINCT FROM 'executing' THEN
                RAISE EXCEPTION 'permit cannot enter executing without its matching execution claim'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF EXISTS (
            SELECT 1 FROM public.authz_executions AS e
            WHERE e.permit_id = OLD.permit_id
        ) THEN
            RAISE EXCEPTION 'a permit with an execution record cannot be revoked or expired from issued'
                USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.status = 'executing' AND NEW.status IN ('succeeded', 'failed', 'unknown') THEN
        SELECT e.status INTO linked_execution_status
        FROM public.authz_executions AS e
        WHERE e.permit_id = OLD.permit_id
          AND e.tenant_id = OLD.tenant_id
          AND e.principal_id = OLD.principal_id;
        IF linked_execution_status IS DISTINCT FROM NEW.status THEN
            RAISE EXCEPTION 'permit terminal state must match its execution record'
                USING ERRCODE = '23514';
        END IF;
    ELSE
        RAISE EXCEPTION 'authorization permit transition not permitted: % -> %',
            OLD.status, NEW.status
            USING ERRCODE = '22023';
    END IF;

    NEW.updated_at := now();
    RETURN NEW;
END;
$paca_permit_state_guard$;

CREATE OR REPLACE FUNCTION public.paca_guard_authz_execution_state()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_execution_state_guard$
DECLARE
    permit_status text;
    permit_workload_application_id uuid;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status IS DISTINCT FROM 'executing'
           OR NEW.result_json IS NOT NULL
           OR NEW.error_code IS NOT NULL
           OR NEW.finished_at IS NOT NULL THEN
            RAISE EXCEPTION 'new execution claims must start in a clean executing state'
                USING ERRCODE = '22023';
        END IF;
        IF public.paca_current_tenant_id() IS DISTINCT FROM NEW.tenant_id
           OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM NEW.principal_id THEN
            RAISE EXCEPTION 'execution identity does not match signed tenant context'
                USING ERRCODE = '42501';
        END IF;

        SELECT p.status, p.workload_application_id
        INTO permit_status, permit_workload_application_id
        FROM public.authz_permits AS p
        WHERE p.permit_id = NEW.permit_id
          AND p.tenant_id = NEW.tenant_id
          AND p.principal_id = NEW.principal_id
        FOR UPDATE;
        IF NOT FOUND OR permit_status IS DISTINCT FROM 'issued' THEN
            RAISE EXCEPTION 'execution claim requires a matching issued permit'
                USING ERRCODE = '23514';
        END IF;
        IF permit_workload_application_id IS DISTINCT FROM NEW.workload_application_id THEN
            RAISE EXCEPTION 'execution workload binding does not match its permit'
                USING ERRCODE = '23514';
        END IF;
        IF (NEW.workload_application_id IS NULL) IS DISTINCT FROM (NEW.workload_subject IS NULL) THEN
            RAISE EXCEPTION 'workload subject and application binding must both be present or absent'
                USING ERRCODE = '23514';
        END IF;
        IF NEW.workload_application_id IS NOT NULL AND NOT EXISTS (
            SELECT 1
            FROM public.ai_applications AS application
            WHERE application.tenant_id = NEW.tenant_id
              AND application.application_id = NEW.workload_application_id
              AND application.workload_subject = NEW.workload_subject
        ) THEN
            RAISE EXCEPTION 'execution workload subject does not match its registered application'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    -- The owning database login may perform explicit maintenance. A
    -- SECURITY DEFINER routine invoked by paca_runtime retains paca_runtime
    -- as session_user and therefore does not receive this maintenance bypass.
    IF session_user = (
        SELECT pg_get_userbyid(c.relowner)
        FROM pg_catalog.pg_class AS c
        WHERE c.oid = 'public.authz_executions'::regclass
    ) THEN
        RETURN NEW;
    END IF;

    IF ROW(
        NEW.execution_id, NEW.permit_id, NEW.tenant_id, NEW.principal_id,
        NEW.workload_subject, NEW.workload_application_id, NEW.idempotency_key,
        NEW.request_digest, NEW.created_at, NEW.started_at
    ) IS DISTINCT FROM ROW(
        OLD.execution_id, OLD.permit_id, OLD.tenant_id, OLD.principal_id,
        OLD.workload_subject, OLD.workload_application_id, OLD.idempotency_key,
        OLD.request_digest, OLD.created_at, OLD.started_at
    ) THEN
        RAISE EXCEPTION 'execution identity, request binding and start time are immutable'
            USING ERRCODE = '42501';
    END IF;

    IF OLD.status IS DISTINCT FROM 'executing'
       OR NEW.status NOT IN ('succeeded', 'failed', 'unknown') THEN
        RAISE EXCEPTION 'execution state transition not permitted: % -> %',
            OLD.status, NEW.status
            USING ERRCODE = '22023';
    END IF;

    IF NEW.status = 'succeeded' AND (
        NEW.result_json IS NULL
        OR jsonb_typeof(NEW.result_json) IS DISTINCT FROM 'object'
        OR NEW.error_code IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'successful executions require an object result and no error code'
            USING ERRCODE = '22023';
    ELSIF NEW.status = 'failed' AND (
        NEW.result_json IS NULL
        OR jsonb_typeof(NEW.result_json) IS DISTINCT FROM 'object'
        OR NEW.error_code IS NULL
        OR btrim(NEW.error_code) = ''
    ) THEN
        RAISE EXCEPTION 'failed executions require an object result and an error code'
            USING ERRCODE = '22023';
    ELSIF NEW.status = 'unknown' AND (
        NEW.result_json IS NOT NULL
        OR NEW.error_code IS NULL
        OR btrim(NEW.error_code) = ''
    ) THEN
        RAISE EXCEPTION 'unknown executions cannot publish a result and require an error code'
            USING ERRCODE = '22023';
    END IF;

    NEW.finished_at := now();
    RETURN NEW;
END;
$paca_execution_state_guard$;

DROP TRIGGER IF EXISTS authz_permits_state_guard ON public.authz_permits;
CREATE TRIGGER authz_permits_state_guard
    BEFORE INSERT OR UPDATE ON public.authz_permits
    FOR EACH ROW EXECUTE FUNCTION public.paca_guard_authz_permit_state();

DROP TRIGGER IF EXISTS authz_executions_state_guard ON public.authz_executions;
CREATE TRIGGER authz_executions_state_guard
    BEFORE INSERT OR UPDATE ON public.authz_executions
    FOR EACH ROW EXECUTE FUNCTION public.paca_guard_authz_execution_state();

CREATE OR REPLACE FUNCTION public.paca_lock_authz_permit_for_execution(
    p_permit_id uuid,
    p_tenant_id text,
    p_principal_id text
)
RETURNS SETOF public.authz_permits
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_lock_authz_permit$
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_principal_id THEN
        RAISE EXCEPTION 'permit lock identity does not match signed tenant context'
            USING ERRCODE = '42501';
    END IF;

    RETURN QUERY
    SELECT permit_row.*
    FROM public.authz_permits AS permit_row
    WHERE permit_row.permit_id = p_permit_id
      AND permit_row.tenant_id = p_tenant_id
      AND permit_row.principal_id = p_principal_id
    FOR UPDATE OF permit_row;
END;
$paca_lock_authz_permit$;

ALTER FUNCTION public.paca_lock_authz_permit_for_execution(uuid, text, text)
    OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.paca_lock_authz_permit_for_execution(uuid, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.paca_lock_authz_permit_for_execution(uuid, text, text)
    TO paca_runtime;

CREATE OR REPLACE FUNCTION public.paca_transition_authz_permit(
    p_permit_id uuid,
    p_tenant_id text,
    p_principal_id text,
    p_new_status text
)
RETURNS TABLE (
    action text,
    resource_id text,
    policy_revision text,
    arguments_digest character(64),
    context_digest character(64)
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_transition_permit$
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_principal_id THEN
        RAISE EXCEPTION 'permit transition identity does not match signed tenant context'
            USING ERRCODE = '42501';
    END IF;
    IF p_new_status NOT IN ('executing', 'revoked', 'expired') THEN
        RAISE EXCEPTION 'unsupported permit transition target'
            USING ERRCODE = '22023';
    END IF;

    RETURN QUERY
    UPDATE public.authz_permits AS p
    SET status = p_new_status
    WHERE p.permit_id = p_permit_id
      AND p.tenant_id = p_tenant_id
      AND p.principal_id = p_principal_id
      AND p.status = 'issued'
    RETURNING p.action, p.resource_id, p.policy_revision,
              p.arguments_digest, p.context_digest;
END;
$paca_transition_permit$;

CREATE OR REPLACE FUNCTION public.paca_finish_authz_execution(
    p_execution_id uuid,
    p_tenant_id text,
    p_principal_id text,
    p_outcome text,
    p_result jsonb,
    p_error_code text,
    p_request_id text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $paca_finish_execution$
DECLARE
    execution_row record;
BEGIN
    IF public.paca_current_tenant_id() IS DISTINCT FROM p_tenant_id
       OR current_setting('paca.ctx_principal_id', true) IS DISTINCT FROM p_principal_id THEN
        RAISE EXCEPTION 'execution finalisation identity does not match signed tenant context'
            USING ERRCODE = '42501';
    END IF;
    IF p_outcome NOT IN ('succeeded', 'failed', 'unknown') THEN
        RAISE EXCEPTION 'invalid execution outcome'
            USING ERRCODE = '22023';
    END IF;
    IF p_outcome = 'succeeded' AND (
        p_result IS NULL OR jsonb_typeof(p_result) IS DISTINCT FROM 'object'
        OR p_error_code IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'invalid successful execution result'
            USING ERRCODE = '22023';
    ELSIF p_outcome = 'failed' AND (
        p_result IS NULL OR jsonb_typeof(p_result) IS DISTINCT FROM 'object'
        OR p_error_code IS NULL OR btrim(p_error_code) = ''
    ) THEN
        RAISE EXCEPTION 'invalid failed execution result'
            USING ERRCODE = '22023';
    ELSIF p_outcome = 'unknown' AND (
        p_result IS NOT NULL OR p_error_code IS NULL OR btrim(p_error_code) = ''
    ) THEN
        RAISE EXCEPTION 'invalid unknown execution result'
            USING ERRCODE = '22023';
    END IF;

    SELECT e.permit_id, e.tenant_id, e.principal_id
    INTO execution_row
    FROM public.authz_executions AS e
    WHERE e.execution_id = p_execution_id
      AND e.tenant_id = p_tenant_id
      AND e.principal_id = p_principal_id
      AND e.status = 'executing'
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'execution is not in an executable finalisation state'
            USING ERRCODE = '55000';
    END IF;

    UPDATE public.authz_executions
    SET status = p_outcome,
        result_json = p_result,
        error_code = p_error_code
    WHERE execution_id = p_execution_id
      AND tenant_id = p_tenant_id
      AND principal_id = p_principal_id
      AND status = 'executing';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'execution state changed before finalisation'
            USING ERRCODE = '55000';
    END IF;

    UPDATE public.authz_permits
    SET status = p_outcome
    WHERE permit_id = execution_row.permit_id
      AND tenant_id = p_tenant_id
      AND principal_id = p_principal_id
      AND status = 'executing';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'permit state changed before execution finalisation'
            USING ERRCODE = '55000';
    END IF;

    INSERT INTO public.audit_events (
        request_id, tenant_id, principal_id, event_type,
        permit_id, execution_id, reason_code
    ) VALUES (
        p_request_id, p_tenant_id, p_principal_id, 'execution_' || p_outcome,
        execution_row.permit_id, p_execution_id, p_error_code
    );
END;
$paca_finish_execution$;

ALTER FUNCTION public.paca_guard_authz_permit_state() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_guard_authz_execution_state() OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_transition_authz_permit(uuid, text, text, text) OWNER TO CURRENT_USER;
ALTER FUNCTION public.paca_finish_authz_execution(uuid, text, text, text, jsonb, text, text)
    OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.paca_guard_authz_permit_state() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_guard_authz_execution_state() FROM PUBLIC, paca_runtime;
REVOKE ALL ON FUNCTION public.paca_transition_authz_permit(uuid, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.paca_finish_authz_execution(uuid, text, text, text, jsonb, text, text)
    FROM PUBLIC;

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
GRANT SELECT ON authz_permits, authz_executions TO paca_runtime;
GRANT INSERT (
    permit_id, tenant_id, principal_id, action, resource_id, arguments_digest,
    context_digest, policy_revision, decision_id, status, expires_at,
    workload_application_id
) ON authz_permits TO paca_runtime;
GRANT INSERT (
    execution_id, permit_id, tenant_id, principal_id, workload_subject,
    workload_application_id, idempotency_key, request_digest, status
) ON authz_executions TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_transition_authz_permit(uuid, text, text, text)
    TO paca_runtime;
GRANT EXECUTE ON FUNCTION public.paca_finish_authz_execution(
    uuid, text, text, text, jsonb, text, text
) TO paca_runtime;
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
