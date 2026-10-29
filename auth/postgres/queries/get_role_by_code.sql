-- name: GetRoleByCode :one
-- Role codes are unique per application: the lookup is for the scoped
-- application, or the default one when the context carries none.
SELECT id, code, name, description
  FROM roles
 WHERE code       = sqlc.arg(code)
   AND app_id     = sqlc.arg(app_id)::uuid
   AND pool_id    = sqlc.arg(pool_id)::uuid
   AND deleted_at IS NULL;
