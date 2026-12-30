-- Integration template for an EXISTING customer's PostgreSQL work-item table.
-- Review and adapt identifiers/state semantics to the real enterprise app.
-- No synthetic table, sample data, application credentials or external I/O.
-- Do not run against a database until its owner reviews the real table,
-- constraints, row-level policies and trigger side effects.
-- The DBA provisions paca_enterprise_handler_owner as a restricted NOLOGIN role.
-- Run only after the receipt, barrier and tenant-binding migrations.
BEGIN;
DO $guard$
BEGIN
    IF to_regclass('customer_workflow.work_items') IS NULL
       OR to_regclass('paca_effect_receiver.tenant_binding') IS NULL
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='paca_enterprise_handler_owner'
                      AND NOT (rolcanlogin OR rolsuper OR rolcreaterole OR rolcreatedb
                               OR rolbypassrls OR rolreplication))
       OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member=
                  (SELECT oid FROM pg_roles WHERE rolname='paca_enterprise_handler_owner'))
       OR pg_has_role('paca_effect_receiver','paca_enterprise_handler_owner','MEMBER')
       OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_roles r ON r.oid=c.relowner
                  WHERE c.oid='customer_workflow.work_items'::regclass
                    AND (r.rolname='paca_enterprise_handler_owner' OR
                         pg_has_role('paca_enterprise_handler_owner',r.oid,'MEMBER'))) THEN
        RAISE EXCEPTION 'customer workflow schema or owner not approved';
    END IF;
END;
$guard$;
CREATE SCHEMA IF NOT EXISTS paca_enterprise AUTHORIZATION paca_enterprise_handler_owner;
ALTER SCHEMA paca_enterprise OWNER TO paca_enterprise_handler_owner;
REVOKE ALL ON SCHEMA paca_enterprise FROM PUBLIC, paca_effect_receiver;
GRANT USAGE ON SCHEMA paca_enterprise TO paca_effect_receiver;
GRANT USAGE ON SCHEMA paca_effect_receiver TO paca_enterprise_handler_owner;
GRANT SELECT(tenant_id) ON paca_effect_receiver.tenant_binding TO paca_enterprise_handler_owner;
GRANT USAGE ON SCHEMA customer_workflow TO paca_enterprise_handler_owner;
GRANT SELECT(tenant_id,resource_id,state,revision)
ON customer_workflow.work_items TO paca_enterprise_handler_owner;
GRANT UPDATE(state,revision,last_paca_execution_id)
ON customer_workflow.work_items TO paca_enterprise_handler_owner;

CREATE OR REPLACE FUNCTION paca_enterprise.approve_work_item(
    p_execution uuid, p_tenant text, p_resource text, p_args jsonb
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path=pg_catalog, pg_temp AS $effect$
DECLARE
    expected_revision bigint;
    new_revision bigint;
BEGIN
    IF session_user <> 'paca_effect_receiver'
       OR p_tenant IS DISTINCT FROM (SELECT tenant_id FROM paca_effect_receiver.tenant_binding)
       OR p_execution IS NULL OR p_resource IS NULL
       OR p_resource !~ '^[A-Za-z0-9][A-Za-z0-9._~-]{0,255}$'
       OR jsonb_typeof(p_args) IS DISTINCT FROM 'object'
       OR p_args - 'expected_revision' <> '{}'::jsonb
       OR jsonb_typeof(p_args->'expected_revision') IS DISTINCT FROM 'number'
       OR (p_args->>'expected_revision') !~ '^(0|[1-9][0-9]{0,17})$' THEN
        RAISE EXCEPTION 'work item authorization or argument boundary invalid';
    END IF;
    expected_revision := (p_args->>'expected_revision')::bigint;

    -- Customer-side tenant AND resource AND revision checks are mandatory.
    -- The customer table must uniquely identify (tenant_id, resource_id),
    -- enforce its own RLS where applicable and have only local transactional
    -- triggers. No external APIs, remote FDWs or out-of-transaction effects.
    UPDATE customer_workflow.work_items AS w
    SET state='approved', revision=w.revision+1, last_paca_execution_id=p_execution
    WHERE w.tenant_id=p_tenant AND w.resource_id=p_resource AND w.state='pending'
      AND w.revision=expected_revision
    RETURNING w.revision INTO STRICT new_revision;

    RETURN jsonb_build_object('state','approved','revision',new_revision);
END;
$effect$;
ALTER FUNCTION paca_enterprise.approve_work_item(uuid,text,text,jsonb)
OWNER TO paca_enterprise_handler_owner;
REVOKE ALL ON FUNCTION paca_enterprise.approve_work_item(uuid,text,text,jsonb)
FROM PUBLIC, paca_effect_receiver;
GRANT EXECUTE ON FUNCTION paca_enterprise.approve_work_item(uuid,text,text,jsonb)
TO paca_effect_receiver;
COMMIT;
