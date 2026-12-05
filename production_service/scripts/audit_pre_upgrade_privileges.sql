\set ON_ERROR_STOP on

-- Read-only inventory for a trusted database administrator.
-- This reports grants/ownership; it deliberately changes no roles or ACLs.
BEGIN TRANSACTION READ ONLY;

\echo '=== Database identity and paca_runtime role attributes ==='
SELECT current_database() AS db_name,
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
SELECT db.datname,
       pg_get_userbyid(db.datdba) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee_role.rolname END AS grantee,
       acl.privilege_type,
       acl.is_grantable
FROM pg_database AS db
CROSS JOIN LATERAL aclexplode(
    COALESCE(db.datacl, acldefault('d', db.datdba))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE db.datname = current_database()
  AND (
      acl.grantee = 0
      OR EXISTS (
          SELECT 1 FROM pg_roles
          WHERE rolname = 'paca_runtime' AND oid = acl.grantee
      )
  )
ORDER BY grantee, acl.privilege_type;

\echo '=== Schema ACL entries for PUBLIC and paca_runtime ==='
SELECT ns.nspname,
       pg_get_userbyid(ns.nspowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee_role.rolname END AS grantee,
       acl.privilege_type,
       acl.is_grantable
FROM pg_namespace AS ns
CROSS JOIN LATERAL aclexplode(
    COALESCE(ns.nspacl, acldefault('n', ns.nspowner))
) AS acl
LEFT JOIN pg_roles AS grantee_role ON grantee_role.oid = acl.grantee
WHERE ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
  AND (
      acl.grantee = 0
      OR EXISTS (
          SELECT 1 FROM pg_roles
          WHERE rolname = 'paca_runtime' AND oid = acl.grantee
      )
  )
ORDER BY ns.nspname, grantee, acl.privilege_type;

\echo '=== Non-system relation ACL entries and owners ==='
SELECT ns.nspname,
       rel.relname,
       rel.relkind,
       pg_get_userbyid(rel.relowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee_role.rolname END AS grantee,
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
  AND rel.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
  AND (
      acl.grantee = 0
      OR EXISTS (
          SELECT 1 FROM pg_roles
          WHERE rolname = 'paca_runtime' AND oid = acl.grantee
      )
  )
ORDER BY rel.relname, grantee, acl.privilege_type;

\echo '=== Schemas, relations and routines owned by paca_runtime ==='
SELECT 'schema' AS object_type, ns.nspname AS object_name,
       NULL::text AS identity_arguments, pg_get_userbyid(ns.nspowner) AS object_owner
FROM pg_namespace AS ns
WHERE ns.nspowner = (SELECT oid FROM pg_roles WHERE rolname = 'paca_runtime')
  AND ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
UNION ALL
SELECT CASE WHEN rel.relkind = 'S' THEN 'sequence' ELSE 'relation' END,
       ns.nspname || '.' || rel.relname,
       NULL::text,
       pg_get_userbyid(rel.relowner)
FROM pg_class AS rel
JOIN pg_namespace AS ns ON ns.oid = rel.relnamespace
WHERE rel.relowner = (SELECT oid FROM pg_roles WHERE rolname = 'paca_runtime')
  AND ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
UNION ALL
SELECT 'routine', ns.nspname || '.' || proc.proname,
       pg_get_function_identity_arguments(proc.oid),
       pg_get_userbyid(proc.proowner)
FROM pg_proc AS proc
JOIN pg_namespace AS ns ON ns.oid = proc.pronamespace
WHERE proc.proowner = (SELECT oid FROM pg_roles WHERE rolname = 'paca_runtime')
  AND ns.nspname NOT LIKE 'pg_%'
  AND ns.nspname <> 'information_schema'
ORDER BY object_type, object_name, identity_arguments;

\echo '=== Non-system routine ACL entries and owners (includes extension routines) ==='
SELECT ns.nspname,
       proc.proname,
       pg_get_function_identity_arguments(proc.oid) AS identity_arguments,
       proc.prokind,
       pg_get_userbyid(proc.proowner) AS object_owner,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee_role.rolname END AS grantee,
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
  AND (
      acl.grantee = 0
      OR EXISTS (
          SELECT 1 FROM pg_roles
          WHERE rolname = 'paca_runtime' AND oid = acl.grantee
      )
  )
ORDER BY proc.proname, identity_arguments, grantee, acl.privilege_type;

COMMIT;
