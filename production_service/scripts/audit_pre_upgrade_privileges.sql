\set ON_ERROR_STOP on

-- Read-only inventory for a trusted database administrator.
-- This reports grants/ownership; it deliberately changes no roles or ACLs.
BEGIN TRANSACTION READ ONLY;

\echo '=== Database identity and paca_runtime role attributes ==='
SELECT current_database() AS database_name,
       current_user AS migration_operator,
       session_user AS session_identity;
SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolinherit,
       rolbypassrls, rolreplication, rolcanlogin
FROM pg_roles
WHERE rolname = 'paca_runtime';

\echo '=== Direct role memberships granted to paca_runtime ==='
SELECT granted_role.rolname AS granted_role,
       member_role.rolname AS member_role,
       membership.admin_option
FROM pg_auth_members AS membership
JOIN pg_roles AS granted_role ON granted_role.oid = membership.roleid
JOIN pg_roles AS member_role ON member_role.oid = membership.member
WHERE member_role.rolname = 'paca_runtime'
ORDER BY granted_role.rolname;

\echo '=== Database ACL entries for PUBLIC and paca_runtime ==='
SELECT database.datname,
       pg_get_userbyid(database.datdba) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee_role.rolname END AS grantee,
       acl.privilege_type,
       acl.is_grantable
FROM pg_database AS database
CROSS JOIN LATERAL aclexplode(
    COALESCE(database.datacl, acldefault('d', database.datdba))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE database.datname = current_database()
  AND (
      acl.grantee = 0
      OR EXISTS (
          SELECT 1 FROM pg_roles
          WHERE rolname = 'paca_runtime' AND oid = acl.grantee
      )
  )
ORDER BY grantee, acl.privilege_type;

\echo '=== Schema ACL entries for PUBLIC and paca_runtime ==='
SELECT namespace.nspname,
       pg_get_userbyid(namespace.nspowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee_role.rolname END AS grantee,
       acl.privilege_type,
       acl.is_grantable
FROM pg_namespace AS namespace
CROSS JOIN LATERAL aclexplode(
    COALESCE(namespace.nspacl, acldefault('n', namespace.nspowner))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE namespace.nspname NOT LIKE 'pg_%'
  AND namespace.nspname <> 'information_schema'
  AND (
      acl.grantee = 0
      OR EXISTS (
          SELECT 1 FROM pg_roles
          WHERE rolname = 'paca_runtime' AND oid = acl.grantee
      )
  )
ORDER BY namespace.nspname, grantee, acl.privilege_type;

\echo '=== Public-schema relation ACL entries and owners ==='
SELECT namespace.nspname,
       relation.relname,
       relation.relkind,
       pg_get_userbyid(relation.relowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee_role.rolname END AS grantee,
       acl.privilege_type,
       acl.is_grantable
FROM pg_class AS relation
JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
CROSS JOIN LATERAL aclexplode(
    COALESCE(
        relation.relacl,
        acldefault(
            CASE WHEN relation.relkind = 'S' THEN 'S'::"char" ELSE 'r'::"char" END,
            relation.relowner
        )
    )
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE namespace.nspname = 'public'
  AND relation.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
  AND (
      acl.grantee = 0
      OR EXISTS (
          SELECT 1 FROM pg_roles
          WHERE rolname = 'paca_runtime' AND oid = acl.grantee
      )
  )
ORDER BY relation.relname, grantee, acl.privilege_type;

\echo '=== Schemas, relations and routines owned by paca_runtime ==='
SELECT 'schema' AS object_type, namespace.nspname AS object_name,
       NULL::text AS identity_arguments, pg_get_userbyid(namespace.nspowner) AS object_owner
FROM pg_namespace AS namespace
WHERE namespace.nspowner = (SELECT oid FROM pg_roles WHERE rolname = 'paca_runtime')
  AND namespace.nspname NOT LIKE 'pg_%'
  AND namespace.nspname <> 'information_schema'
UNION ALL
SELECT CASE WHEN relation.relkind = 'S' THEN 'sequence' ELSE 'relation' END,
       namespace.nspname || '.' || relation.relname,
       NULL::text,
       pg_get_userbyid(relation.relowner)
FROM pg_class AS relation
JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
WHERE relation.relowner = (SELECT oid FROM pg_roles WHERE rolname = 'paca_runtime')
  AND namespace.nspname NOT LIKE 'pg_%'
  AND namespace.nspname <> 'information_schema'
UNION ALL
SELECT 'routine', namespace.nspname || '.' || procedure.proname,
       pg_get_function_identity_arguments(procedure.oid),
       pg_get_userbyid(procedure.proowner)
FROM pg_proc AS procedure
JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
WHERE procedure.proowner = (SELECT oid FROM pg_roles WHERE rolname = 'paca_runtime')
  AND namespace.nspname NOT LIKE 'pg_%'
  AND namespace.nspname <> 'information_schema'
ORDER BY object_type, object_name, identity_arguments;

\echo '=== Public-schema routine ACL entries and owners (includes extension routines) ==='
SELECT namespace.nspname,
       procedure.proname,
       pg_get_function_identity_arguments(procedure.oid) AS identity_arguments,
       procedure.prokind,
       pg_get_userbyid(procedure.proowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee_role.rolname END AS grantee,
       acl.privilege_type,
       acl.is_grantable
FROM pg_proc AS procedure
JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
CROSS JOIN LATERAL aclexplode(
    COALESCE(procedure.proacl, acldefault('f', procedure.proowner))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE namespace.nspname = 'public'
  AND (
      acl.grantee = 0
      OR EXISTS (
          SELECT 1 FROM pg_roles
          WHERE rolname = 'paca_runtime' AND oid = acl.grantee
      )
  )
ORDER BY procedure.proname, identity_arguments, grantee, acl.privilege_type;

COMMIT;
