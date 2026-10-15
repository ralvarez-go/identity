-- name: GetPermissionByCode :one
-- Unqualified lookup: resolves within the default application.
SELECT id, code, description
  FROM permissions
 WHERE code   = sqlc.arg(code)
   AND app_id = '00000000-0000-7000-8000-000000000002';
