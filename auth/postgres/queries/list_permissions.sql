-- name: ListPermissions :many
-- Unqualified listing: the default application's catalog, so a
-- single-application deployment behaves exactly as before.
SELECT id, code, description, app_id
  FROM permissions
 WHERE app_id = '00000000-0000-7000-8000-000000000002'
 ORDER BY code;
