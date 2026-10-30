-- Whether member inherits role: the way an application role would reach the platform role with a
-- SET ROLE. Both names come from the two catalogs, never from a caller.
SELECT pg_has_role($1::text::name, $2::text::name, 'USAGE');
