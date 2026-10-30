-- One row per requested name, in the order given: a name with no table comes back
-- with exists = false. owner is true when the connecting role is the table's owner
-- or inherits the owner's privileges, which is when it would skip the policy but
-- for FORCE. can_select and can_delete are the privileges the role holds on the table.
SELECT t.name,
       c.oid IS NOT NULL                                              AS found,
       COALESCE(c.relrowsecurity, false)                              AS enabled,
       COALESCE(c.relforcerowsecurity, false)                         AS forced,
       COALESCE(pg_has_role(current_user, c.relowner, 'USAGE'), false) AS owner,
       COALESCE(has_table_privilege(current_user, c.oid, 'SELECT'), false) AS can_select,
       COALESCE(has_table_privilege(current_user, c.oid, 'DELETE'), false) AS can_delete
  FROM unnest($1::text[]) WITH ORDINALITY AS t(name, ord)
  LEFT JOIN pg_class c
         ON c.relname = t.name
        AND c.relkind IN ('r', 'p')
        AND c.relnamespace = current_schema()::regnamespace
 ORDER BY t.ord;
