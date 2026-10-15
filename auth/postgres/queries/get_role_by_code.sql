-- name: GetRoleByCode :one
-- Unqualified lookup: resolves within the default application, so a
-- single-application deployment behaves exactly as before.
SELECT id, code, name, description
  FROM roles
 WHERE code       = sqlc.arg(code)
   AND app_id     = '00000000-0000-7000-8000-000000000002'
   AND deleted_at IS NULL;
