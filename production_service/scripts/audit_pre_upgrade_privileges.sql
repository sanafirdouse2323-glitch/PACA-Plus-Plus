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
