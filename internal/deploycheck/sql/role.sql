-- The connecting role and the two attributes that make it skip every policy.
SELECT rolname::text, rolsuper, rolbypassrls
  FROM pg_roles
 WHERE rolname = current_user;
