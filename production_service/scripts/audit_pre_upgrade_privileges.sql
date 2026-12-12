\set ON_ERROR_STOP on

-- Complete read-only privilege/ownership/consumer inventory for a trusted
-- database administrator. No role, ACL, schema, table, or row is modified.
BEGIN TRANSACTION READ ONLY;

\echo '=== Database identity and server version ==='
SELECT current_database() AS database_name,
       current_user AS migration_operator,
       session_user AS session_identity,
       current_setting('server_version_num') AS server_version_num;

\echo '=== Login-role attributes (no password material) ==='
SELECT rolname,
       rolsuper,
       rolcreatedb,
       rolcreaterole,
       rolinherit,
       rolbypassrls,
       rolreplication,
       rolcanlogin,
       rolvaliduntil
FROM pg_roles
WHERE rolcanlogin
ORDER BY rolname;

\echo '=== All direct role memberships ==='
SELECT granted_role.rolname AS granted_role,
       member_role.rolname AS member_role,
       grantor_role.rolname AS grantor,
       membership.admin_option,
       membership.inherit_option,
       membership.set_option
FROM pg_auth_members AS membership
JOIN pg_roles AS granted_role ON granted_role.oid = membership.roleid
JOIN pg_roles AS member_role ON member_role.oid = membership.member
LEFT JOIN pg_roles AS grantor_role ON grantor_role.oid = membership.grantor
ORDER BY member_role.rolname, granted_role.rolname;

\echo '=== All database ACL entries for the current database ==='
SELECT db.datname,
       db.datistemplate,
       (db.datname = current_database()) AS is_current_database,
       pg_get_userbyid(db.datdba) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
            ELSE COALESCE(grantee_role.rolname, 'OID:' || acl.grantee::text) END AS grantee,
       pg_get_userbyid(acl.grantor) AS grantor,
       acl.privilege_type,
       acl.is_grantable
FROM pg_database AS db
CROSS JOIN LATERAL aclexplode(
    COALESCE(db.datacl, acldefault('d', db.datdba))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE NOT db.datistemplate
ORDER BY grantee, acl.privilege_type;

\echo '=== All non-system schema ACL entries ==='
SELECT ns.nspname AS schema_name,
       pg_get_userbyid(ns.nspowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
            ELSE COALESCE(grantee_role.rolname, 'OID:' || acl.grantee::text) END AS grantee,
       pg_get_userbyid(acl.grantor) AS grantor,
       acl.privilege_type,
       acl.is_grantable
FROM pg_namespace AS ns
CROSS JOIN LATERAL aclexplode(
    COALESCE(ns.nspacl, acldefault('n', ns.nspowner))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY ns.nspname, grantee, acl.privilege_type;

\echo '=== All non-system relation ACL entries and owners ==='
SELECT ns.nspname AS schema_name,
       rel.relname AS relation_name,
       rel.relkind,
       rel.relrowsecurity,
       rel.relforcerowsecurity,
       pg_get_userbyid(rel.relowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
            ELSE COALESCE(grantee_role.rolname, 'OID:' || acl.grantee::text) END AS grantee,
       pg_get_userbyid(acl.grantor) AS grantor,
       acl.privilege_type,
       acl.is_grantable
FROM pg_class AS rel
JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
CROSS JOIN LATERAL aclexplode(
    COALESCE(
        rel.relacl,
        acldefault(
            CASE WHEN rel.relkind = 'S' THEN 'S'::"char" ELSE 'r'::"char" END,
            rel.relowner
        )
    )
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY ns.nspname, rel.relname, grantee, acl.privilege_type;

\echo '=== Explicit non-system column ACL entries ==='
SELECT ns.nspname AS schema_name,
       relation.relname AS relation_name,
       attribute.attname AS column_name,
       pg_get_userbyid(relation.relowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
            ELSE COALESCE(grantee_role.rolname, 'OID:' || acl.grantee::text) END AS grantee,
       pg_get_userbyid(acl.grantor) AS grantor,
       acl.privilege_type,
       acl.is_grantable
FROM pg_attribute AS attribute
JOIN pg_class AS relation ON relation.oid = attribute.attrelid
JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
CROSS JOIN LATERAL aclexplode(attribute.attacl) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE attribute.attnum > 0
  AND NOT attribute.attisdropped
  AND attribute.attacl IS NOT NULL
  AND ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY ns.nspname, relation.relname, attribute.attnum, grantee, acl.privilege_type;

\echo '=== All non-system routine ACL entries and owners (including extension routines) ==='
SELECT ns.nspname AS schema_name,
       proc.proname AS routine_name,
       pg_get_function_identity_arguments(proc.oid) AS identity_arguments,
       proc.prokind,
       pg_get_userbyid(proc.proowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
            ELSE COALESCE(grantee_role.rolname, 'OID:' || acl.grantee::text) END AS grantee,
       pg_get_userbyid(acl.grantor) AS grantor,
       acl.privilege_type,
       acl.is_grantable
FROM pg_proc AS proc
JOIN pg_namespace AS ns ON ns.oid = proc.pronamespace
CROSS JOIN LATERAL aclexplode(
    COALESCE(proc.proacl, acldefault('f', proc.proowner))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY ns.nspname, proc.proname, identity_arguments, grantee, acl.privilege_type;

\echo '=== All non-system type ACL entries ==='
SELECT ns.nspname AS schema_name,
       type_row.typname AS type_name,
       pg_get_userbyid(type_row.typowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
            ELSE COALESCE(grantee_role.rolname, 'OID:' || acl.grantee::text) END AS grantee,
       pg_get_userbyid(acl.grantor) AS grantor,
       acl.privilege_type,
       acl.is_grantable
FROM pg_type AS type_row
JOIN pg_namespace AS ns ON ns.oid = type_row.typnamespace
CROSS JOIN LATERAL aclexplode(
    COALESCE(type_row.typacl, acldefault('T', type_row.typowner))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY ns.nspname, type_row.typname, grantee, acl.privilege_type;

\echo '=== All large-object ACL entries ==='
SELECT lom.oid AS large_object_oid,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
            ELSE COALESCE(grantee_role.rolname, 'OID:' || acl.grantee::text) END AS grantee,
       pg_get_userbyid(acl.grantor) AS grantor,
       acl.privilege_type,
       acl.is_grantable
FROM pg_largeobject_metadata AS lom
CROSS JOIN LATERAL aclexplode(
    COALESCE(lom.lomacl, acldefault('L', lom.lomowner))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
ORDER BY lom.oid, grantee, acl.privilege_type;

\echo '=== All configured default ACL entries ==='
SELECT pg_get_userbyid(default_acl.defaclrole) AS default_object_owner,
       COALESCE(ns.nspname, '<global>') AS schema_name,
       default_acl.defaclobjtype AS object_type_code,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
            ELSE COALESCE(grantee_role.rolname, 'OID:' || acl.grantee::text) END AS grantee,
       pg_get_userbyid(acl.grantor) AS grantor,
       acl.privilege_type,
       acl.is_grantable
FROM pg_default_acl AS default_acl
LEFT JOIN pg_namespace AS ns ON ns.oid = default_acl.defaclnamespace
CROSS JOIN LATERAL aclexplode(default_acl.defaclacl) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
ORDER BY default_object_owner, schema_name, object_type_code, grantee, acl.privilege_type;

\echo '=== All non-system schemas, relations, routines and types with owners ==='
SELECT 'schema' AS object_type,
       ns.nspname AS object_name,
       NULL::text AS identity_arguments,
       pg_get_userbyid(ns.nspowner) AS object_owner
FROM pg_namespace AS ns
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
UNION ALL
SELECT 'relation relkind=' || rel.relkind::text,
       ns.nspname || '.' || rel.relname,
       NULL::text,
       pg_get_userbyid(rel.relowner)
FROM pg_class AS rel
JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
UNION ALL
SELECT 'routine',
       ns.nspname || '.' || proc.proname,
       pg_get_function_identity_arguments(proc.oid),
       pg_get_userbyid(proc.proowner)
FROM pg_proc AS proc
JOIN pg_namespace AS ns ON ns.oid = proc.pronamespace
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
UNION ALL
SELECT 'type',
       ns.nspname || '.' || type_row.typname,
       NULL::text,
       pg_get_userbyid(type_row.typowner)
FROM pg_type AS type_row
JOIN pg_namespace AS ns ON ns.oid = type_row.typnamespace
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY object_type, object_name, identity_arguments;

\echo '=== Non-internal triggers in non-system schemas ==='
SELECT ns.nspname AS schema_name,
       relation.relname AS relation_name,
       trigger_row.tgname AS trigger_name,
       trigger_row.tgenabled AS enabled_state,
       pg_get_userbyid(trigger_function.proowner) AS function_owner,
       trigger_function.prosecdef AS security_definer,
       pg_get_triggerdef(trigger_row.oid, TRUE) AS trigger_definition
FROM pg_trigger AS trigger_row
JOIN pg_class AS relation ON relation.oid = trigger_row.tgrelid
JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
JOIN pg_proc AS trigger_function ON trigger_function.oid = trigger_row.tgfoid
WHERE NOT trigger_row.tgisinternal
  AND ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY ns.nspname, relation.relname, trigger_row.tgname;

\echo '=== Row-level security policies in non-system schemas ==='
SELECT ns.nspname AS schema_name,
       relation.relname AS relation_name,
       policy.polname AS policy_name,
       policy.polcmd::text AS command,
       policy.polpermissive AS permissive,
       COALESCE((
           SELECT string_agg(
               CASE WHEN policy_role.role_oid = 0 THEN 'PUBLIC'
                    ELSE pg_get_userbyid(policy_role.role_oid) END,
               ',' ORDER BY policy_role.role_oid
           )
           FROM unnest(policy.polroles) AS policy_role(role_oid)
       ), '') AS policy_roles,
       pg_get_expr(policy.polqual, policy.polrelid) AS using_expression,
       pg_get_expr(policy.polwithcheck, policy.polrelid) AS check_expression
FROM pg_policy AS policy
JOIN pg_class AS relation ON relation.oid = policy.polrelid
JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY ns.nspname, relation.relname, policy.polname;

\echo '=== Constraints on non-system relations ==='
SELECT ns.nspname AS schema_name,
       relation.relname AS relation_name,
       constraint_row.conname AS constraint_name,
       constraint_row.contype AS constraint_type,
       constraint_row.convalidated AS validated,
       constraint_row.condeferrable AS deferrable,
       constraint_row.condeferred AS initially_deferred,
       pg_get_constraintdef(constraint_row.oid, TRUE) AS definition
FROM pg_constraint AS constraint_row
JOIN pg_class AS relation ON relation.oid = constraint_row.conrelid
JOIN pg_namespace AS ns ON ns.oid = relation.relnamespace
WHERE constraint_row.conrelid <> 0
  AND ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY ns.nspname, relation.relname, constraint_row.conname;

\echo '=== Sequences owned by legacy PACA tables ==='
SELECT owning_ns.nspname AS table_schema,
       owning_relation.relname AS table_name,
       sequence_ns.nspname AS sequence_schema,
       sequence_relation.relname AS sequence_name,
       pg_get_userbyid(sequence_relation.relowner) AS sequence_owner
FROM pg_class AS sequence_relation
JOIN pg_namespace AS sequence_ns ON sequence_ns.oid = sequence_relation.relnamespace
JOIN pg_depend AS dependency
  ON dependency.classid = 'pg_class'::regclass
 AND dependency.objid = sequence_relation.oid
 AND dependency.refclassid = 'pg_class'::regclass
 AND dependency.deptype IN ('a', 'i')
JOIN pg_class AS owning_relation ON owning_relation.oid = dependency.refobjid
JOIN pg_namespace AS owning_ns ON owning_ns.oid = owning_relation.relnamespace
WHERE sequence_relation.relkind = 'S'
  AND owning_ns.nspname = 'public'
  AND owning_relation.relname IN (
      'ai_applications', 'ai_application_reviews',
      'ai_applications_legacy', 'ai_application_reviews_legacy',
      'ai_risks', 'ai_risk_history', 'ai_risks_legacy', 'ai_risk_history_legacy',
      'incidents', 'policy_assignments', 'policy_versions'
  )
ORDER BY owning_ns.nspname, owning_relation.relname,
         sequence_ns.nspname, sequence_relation.relname;

\echo '=== Inbound and outbound catalog dependency edges for legacy PACA relations ==='
SELECT target.relname AS legacy_relation,
       'inbound'::text AS dependency_direction,
       pg_describe_object(dependency.classid, dependency.objid, dependency.objsubid) AS dependent_object,
       pg_describe_object(dependency.refclassid, dependency.refobjid, dependency.refobjsubid) AS referenced_object,
       dependency.deptype
FROM pg_depend AS dependency
JOIN pg_class AS target ON target.oid = dependency.refobjid
JOIN pg_namespace AS target_ns ON target_ns.oid = target.relnamespace
WHERE dependency.refclassid = 'pg_class'::regclass
  AND target_ns.nspname = 'public'
  AND target.relname IN ('ai_applications', 'ai_application_reviews',
      'ai_applications_legacy', 'ai_application_reviews_legacy',
      'ai_risks', 'ai_risk_history', 'ai_risks_legacy', 'ai_risk_history_legacy',
      'incidents', 'policy_assignments', 'policy_versions')
UNION ALL
SELECT target.relname AS legacy_relation,
       'outbound'::text AS dependency_direction,
       pg_describe_object(dependency.classid, dependency.objid, dependency.objsubid) AS dependent_object,
       pg_describe_object(dependency.refclassid, dependency.refobjid, dependency.refobjsubid) AS referenced_object,
       dependency.deptype
FROM pg_depend AS dependency
JOIN pg_class AS target ON target.oid = dependency.objid
JOIN pg_namespace AS target_ns ON target_ns.oid = target.relnamespace
WHERE dependency.classid = 'pg_class'::regclass
  AND target_ns.nspname = 'public'
  AND target.relname IN ('ai_applications', 'ai_application_reviews',
      'ai_applications_legacy', 'ai_application_reviews_legacy',
      'ai_risks', 'ai_risk_history', 'ai_risks_legacy', 'ai_risk_history_legacy',
      'incidents', 'policy_assignments', 'policy_versions')
ORDER BY legacy_relation, dependency_direction, dependent_object;

\echo '=== Sequence dependencies in legacy PACA column defaults ==='
SELECT target.relname AS table_name,
       attribute.attname AS column_name,
       sequence_ns.nspname AS sequence_schema,
       sequence_relation.relname AS sequence_name,
       pg_get_userbyid(sequence_relation.relowner) AS sequence_owner,
       dependency.deptype
FROM pg_depend AS dependency
JOIN pg_attrdef AS column_default
  ON dependency.classid = 'pg_attrdef'::regclass
 AND dependency.objid = column_default.oid
JOIN pg_class AS target ON target.oid = column_default.adrelid
JOIN pg_namespace AS target_ns ON target_ns.oid = target.relnamespace
JOIN pg_attribute AS attribute
  ON attribute.attrelid = target.oid
 AND attribute.attnum = column_default.adnum
JOIN pg_class AS sequence_relation
  ON dependency.refclassid = 'pg_class'::regclass
 AND dependency.refobjid = sequence_relation.oid
 AND sequence_relation.relkind = 'S'
JOIN pg_namespace AS sequence_ns ON sequence_ns.oid = sequence_relation.relnamespace
WHERE target_ns.nspname = 'public'
  AND target.relname IN ('ai_applications', 'ai_application_reviews',
      'ai_applications_legacy', 'ai_application_reviews_legacy',
      'ai_risks', 'ai_risk_history', 'ai_risks_legacy', 'ai_risk_history_legacy',
      'incidents', 'policy_assignments', 'policy_versions')
ORDER BY target.relname, attribute.attnum, sequence_ns.nspname, sequence_relation.relname;

\echo '=== Stored routines with source-text references to legacy PACA relation names ==='
SELECT ns.nspname AS routine_schema,
       proc.proname AS routine_name,
       pg_get_function_identity_arguments(proc.oid) AS identity_arguments,
       pg_get_function_result(proc.oid) AS return_type,
       proc.prorettype::regtype::text AS return_type_name,
       proc.proretset AS returns_set,
       proc.prokind::text AS routine_kind,
       proc_language.lanname AS language,
       pg_get_userbyid(proc.proowner) AS routine_owner,
       proc.prosecdef AS security_definer,
       array_remove(ARRAY[
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_applications([^a-z0-9_]|$)' THEN 'ai_applications' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_application_reviews([^a-z0-9_]|$)' THEN 'ai_application_reviews' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_applications_legacy([^a-z0-9_]|$)' THEN 'ai_applications_legacy' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_application_reviews_legacy([^a-z0-9_]|$)' THEN 'ai_application_reviews_legacy' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_risks([^a-z0-9_]|$)' THEN 'ai_risks' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_risk_history([^a-z0-9_]|$)' THEN 'ai_risk_history' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_risks_legacy([^a-z0-9_]|$)' THEN 'ai_risks_legacy' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_risk_history_legacy([^a-z0-9_]|$)' THEN 'ai_risk_history_legacy' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])incidents([^a-z0-9_]|$)' THEN 'incidents' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])policy_assignments([^a-z0-9_]|$)' THEN 'policy_assignments' END,
           CASE WHEN lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])policy_versions([^a-z0-9_]|$)' THEN 'policy_versions' END
       ], NULL) AS referenced_names
FROM pg_proc AS proc
JOIN pg_namespace AS ns ON ns.oid = proc.pronamespace
JOIN pg_language AS proc_language ON proc_language.oid = proc.prolang
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
  AND (
      lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_applications([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_application_reviews([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_applications_legacy([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_application_reviews_legacy([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_risks([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_risk_history([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_risks_legacy([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])ai_risk_history_legacy([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])incidents([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])policy_assignments([^a-z0-9_]|$)'
      OR lower(COALESCE(proc.prosrc, '')) ~ '(^|[^a-z0-9_])policy_versions([^a-z0-9_]|$)'
  )
ORDER BY ns.nspname, proc.proname, identity_arguments;

\echo '=== Stored routines with source-text references to sequences used by legacy PACA tables ==='
WITH legacy_sequences AS (
    SELECT DISTINCT
           sequence_relation.oid,
           sequence_ns.nspname AS sequence_schema,
           sequence_relation.relname AS sequence_name
    FROM pg_class AS sequence_relation
    JOIN pg_namespace AS sequence_ns
      ON sequence_ns.oid = sequence_relation.relnamespace
    JOIN pg_depend AS ownership_dependency
      ON ownership_dependency.classid = 'pg_class'::regclass
     AND ownership_dependency.objid = sequence_relation.oid
     AND ownership_dependency.refclassid = 'pg_class'::regclass
     AND ownership_dependency.deptype IN ('a', 'i')
    JOIN pg_class AS owning_relation
      ON owning_relation.oid = ownership_dependency.refobjid
    JOIN pg_namespace AS owning_ns
      ON owning_ns.oid = owning_relation.relnamespace
    WHERE sequence_relation.relkind = 'S'
      AND owning_ns.nspname = 'public'
      AND owning_relation.relname IN (
          'ai_applications', 'ai_application_reviews',
          'ai_applications_legacy', 'ai_application_reviews_legacy',
      'ai_risks', 'ai_risk_history', 'ai_risks_legacy', 'ai_risk_history_legacy',
          'incidents', 'policy_assignments', 'policy_versions'
      )
    UNION
    SELECT DISTINCT
           sequence_relation.oid,
           sequence_ns.nspname AS sequence_schema,
           sequence_relation.relname AS sequence_name
    FROM pg_class AS sequence_relation
    JOIN pg_namespace AS sequence_ns
      ON sequence_ns.oid = sequence_relation.relnamespace
    JOIN pg_depend AS default_dependency
      ON default_dependency.classid = 'pg_attrdef'::regclass
     AND default_dependency.refclassid = 'pg_class'::regclass
     AND default_dependency.refobjid = sequence_relation.oid
    JOIN pg_attrdef AS column_default
      ON column_default.oid = default_dependency.objid
    JOIN pg_class AS default_relation
      ON default_relation.oid = column_default.adrelid
    JOIN pg_namespace AS default_ns
      ON default_ns.oid = default_relation.relnamespace
    WHERE sequence_relation.relkind = 'S'
      AND default_ns.nspname = 'public'
      AND default_relation.relname IN (
          'ai_applications', 'ai_application_reviews',
          'ai_applications_legacy', 'ai_application_reviews_legacy',
      'ai_risks', 'ai_risk_history', 'ai_risks_legacy', 'ai_risk_history_legacy',
          'incidents', 'policy_assignments', 'policy_versions'
      )
)
SELECT routine_ns.nspname AS routine_schema,
       routine.proname AS routine_name,
       pg_get_function_identity_arguments(routine.oid) AS identity_arguments,
       pg_get_userbyid(routine.proowner) AS routine_owner,
       routine.prosecdef AS security_definer,
       array_agg(
           DISTINCT legacy_sequences.sequence_schema || '.' || legacy_sequences.sequence_name
           ORDER BY legacy_sequences.sequence_schema || '.' || legacy_sequences.sequence_name
       ) AS referenced_legacy_sequences
FROM legacy_sequences
JOIN pg_proc AS routine
  ON position(
      lower(legacy_sequences.sequence_name)
      IN lower(COALESCE(routine.prosrc, ''))
  ) > 0
JOIN pg_namespace AS routine_ns
  ON routine_ns.oid = routine.pronamespace
WHERE routine_ns.nspname NOT LIKE 'pg_%'
  AND routine_ns.nspname <> 'information_schema'
GROUP BY routine_ns.nspname, routine.oid, routine.proname,
         routine.proowner, routine.prosecdef
ORDER BY routine_ns.nspname, routine.proname, identity_arguments;

\echo '=== Non-system views and materialized views with relation dependencies ==='
SELECT dependent_ns.nspname AS view_schema,
       dependent_relation.relname AS view_name,
       pg_get_userbyid(dependent_relation.relowner) AS view_owner,
       dependent_relation.relkind AS view_kind,
       dependent_relation.reloptions AS view_options,
       referenced_ns.nspname AS referenced_schema,
       referenced_relation.relname AS referenced_relation
FROM pg_depend AS dependency
JOIN pg_rewrite AS rewrite_row
  ON dependency.classid = 'pg_rewrite'::regclass
 AND dependency.objid = rewrite_row.oid
JOIN pg_class AS dependent_relation
  ON dependent_relation.oid = rewrite_row.ev_class
 AND dependent_relation.relkind IN ('v', 'm')
JOIN pg_namespace AS dependent_ns
  ON dependent_ns.oid = dependent_relation.relnamespace
JOIN pg_class AS referenced_relation
  ON dependency.refclassid = 'pg_class'::regclass
 AND dependency.refobjid = referenced_relation.oid
JOIN pg_namespace AS referenced_ns
  ON referenced_ns.oid = referenced_relation.relnamespace
WHERE dependent_relation.oid <> referenced_relation.oid
  AND dependent_ns.nspname NOT LIKE 'pg_%'
  AND dependent_ns.nspname <> 'information_schema'
  AND referenced_ns.nspname NOT LIKE 'pg_%'
  AND referenced_ns.nspname <> 'information_schema'
ORDER BY dependent_ns.nspname, dependent_relation.relname,
         referenced_ns.nspname, referenced_relation.relname;

\echo '=== Current database sessions grouped by role and application (no SQL text) ==='
SELECT COALESCE(usename, '<background>') AS database_role,
       COALESCE(application_name, '<unset>') AS application_name,
       COALESCE(client_addr::text, '<local>') AS client_address,
       backend_type,
       COALESCE(state, '<background>') AS connection_state,
       count(*) AS session_count,
       min(backend_start) AS oldest_session_start
FROM pg_stat_activity
WHERE datname = current_database()
  AND pid <> pg_backend_pid()
GROUP BY usename, application_name, client_addr, backend_type, state
ORDER BY database_role, application_name, client_address, connection_state;

COMMIT;
