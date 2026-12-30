-- Optional owner-only offline retention profile. Provision a dedicated
-- paca_checkpoint_retention LOGIN independently; never grant it to runtime.
BEGIN;
CREATE OR REPLACE FUNCTION public.paca_prune_checkpoint_groups(p_scope text, p_ids text[])
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $prune$
DECLARE
    removed bigint;
    head_id text;
    first_retained text;
    retained_count bigint;
BEGIN
    IF p_scope IS NULL OR p_scope !~ '^paca-lg-[0-9a-f]{64}$'
       OR p_ids IS NULL OR cardinality(p_ids) NOT BETWEEN 1 AND 10000
       OR EXISTS (SELECT 1 FROM unnest(p_ids) AS t(cid)
                  WHERE cid IS NULL OR char_length(cid) NOT BETWEEN 1 AND 256)
       OR (SELECT count(DISTINCT cid) FROM unnest(p_ids) AS t(cid)) <> cardinality(p_ids) THEN
        RAISE EXCEPTION 'invalid checkpoint retention selection';
    END IF;
    SELECT max(checkpoint_id COLLATE "C") INTO head_id
      FROM public.paca_checkpoint_records
     WHERE thread_id=p_scope AND namespace='' AND kind='checkpoint';
    SELECT min(checkpoint_id COLLATE "C"), count(*) INTO first_retained, retained_count
      FROM public.paca_checkpoint_records
     WHERE thread_id=p_scope AND namespace='' AND kind='checkpoint'
       AND NOT (checkpoint_id=ANY(p_ids));
    IF head_id IS NULL OR head_id=ANY(p_ids) OR retained_count < 2
       OR EXISTS (SELECT 1 FROM unnest(p_ids) AS t(cid) WHERE cid COLLATE "C" >= first_retained COLLATE "C")
       OR EXISTS (SELECT 1 FROM public.paca_checkpoint_records
                  WHERE thread_id=p_scope AND namespace <> '')
       OR (SELECT count(*) FROM public.paca_checkpoint_records
           WHERE thread_id=p_scope AND namespace='' AND kind='checkpoint'
             AND checkpoint_id=ANY(p_ids)) <> cardinality(p_ids) THEN
        RAISE EXCEPTION 'unsafe checkpoint retention selection';
    END IF;
    DELETE FROM public.paca_checkpoint_records
     WHERE thread_id=p_scope AND namespace='' AND checkpoint_id=ANY(p_ids);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$prune$;
ALTER FUNCTION public.paca_prune_checkpoint_groups(text,text[]) OWNER TO CURRENT_USER;
REVOKE ALL ON FUNCTION public.paca_prune_checkpoint_groups(text,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.paca_prune_checkpoint_groups(text,text[]) TO paca_checkpoint_retention;
COMMIT;
