BEGIN READ ONLY;
SET LOCAL statement_timeout = '20s';
WITH routine_rows AS (
    SELECT
        ns.nspname AS routine_schema,
        proc.proname AS routine_name,
        pg_get_function_identity_arguments(proc.oid) AS identity_arguments,
        pg_get_function_result(proc.oid) AS return_type,
        proc.prorettype::oid AS return_type_oid,
        CASE
            WHEN return_relation.oid IS NOT NULL
            THEN return_ns.nspname || '.' || return_relation.relname
            ELSE NULL
        END AS return_type_relation,
        proc.proretset AS returns_set,
        proc.prokind::text AS routine_kind,
        proc_language.lanname AS language,
        pg_get_userbyid(proc.proowner) AS routine_owner,
        proc.prosecdef AS security_definer,
        pg_get_functiondef(proc.oid) AS definition,
        COALESCE((
            SELECT jsonb_agg(
                pg_describe_object(dependent.classid, dependent.objid, dependent.objsubid)
                ORDER BY dependent.classid::text, dependent.objid, dependent.objsubid
            )
            FROM pg_depend AS dependent
            WHERE dependent.refclassid = 'pg_proc'::regclass
              AND dependent.refobjid = proc.oid
        ), '[]'::jsonb) AS dependent_objects
    FROM pg_proc AS proc
    JOIN pg_namespace AS ns ON ns.oid = proc.pronamespace
    JOIN pg_language AS proc_language ON proc_language.oid = proc.prolang
    LEFT JOIN pg_type AS return_type ON return_type.oid = proc.prorettype
    LEFT JOIN pg_class AS return_relation ON return_relation.oid = return_type.typrelid
    LEFT JOIN pg_namespace AS return_ns ON return_ns.oid = return_relation.relnamespace
    WHERE ns.nspname NOT LIKE 'pg_%'
      AND ns.nspname <> 'information_schema'
      AND proc.prokind IN ('f', 'p')
      AND (
          lower(COALESCE(proc.prosrc, '')) ~
              '(ai_applications|ai_application_reviews|ai_risks|ai_risk_history|incidents|policy_assignments|policy_versions)'
          OR return_relation.relname IN ('ai_applications', 'ai_application_reviews')
          -- Always inventory every public overload of the five known legacy
          -- registry/trigger routines, even if an overload's body does not
          -- contain a literal legacy relation reference. The Python validator
          -- requires each known routine exactly once and fails closed on extras.
          OR (
              ns.nspname = 'public'
              AND proc.proname IN (
                  'paca_register_ai_application',
                  'paca_review_ai_application',
                  'paca_lock_ai_application_for_execution',
                  'paca_guard_ai_application_update',
                  'paca_reject_ai_application_review_mutation'
              )
          )
          OR EXISTS (
              SELECT 1
              FROM pg_depend AS routine_dependency
              JOIN pg_class AS legacy_relation
                ON legacy_relation.oid = routine_dependency.refobjid
              JOIN pg_namespace AS legacy_namespace
                ON legacy_namespace.oid = legacy_relation.relnamespace
              WHERE routine_dependency.classid = 'pg_proc'::regclass
                AND routine_dependency.objid = proc.oid
                AND routine_dependency.refclassid = 'pg_class'::regclass
                AND legacy_namespace.nspname = 'public'
                AND legacy_relation.relname IN (
                    'ai_applications', 'ai_application_reviews', 'ai_risks',
                    'ai_risk_history', 'incidents', 'policy_assignments',
                    'policy_versions'
                )
          )
      )
)
SELECT COALESCE(
    jsonb_agg(to_jsonb(routine_rows)
              ORDER BY routine_schema, routine_name, identity_arguments),
    '[]'::jsonb
)::text
FROM routine_rows;
COMMIT;
