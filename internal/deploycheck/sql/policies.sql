-- Every policy on the tables, not only pool_isolation: policies are permissive and
-- combine with OR, so another one can open what pool_isolation closes.
SELECT tablename::text,
       policyname::text,
       cmd::text,
       permissive = 'PERMISSIVE',
       COALESCE(qual, ''),
       COALESCE(with_check, '')
  FROM pg_policies
 WHERE schemaname = current_schema()
   AND tablename = ANY($1::text[])
 ORDER BY tablename, policyname;
