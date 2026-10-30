-- name: RenameTenant :execrows
-- The name is the only column of a tenant a tenant-scoped connection may change (migration 049);
-- the service decides who may call it.
UPDATE tenants
   SET name = sqlc.arg(name), updated_at = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
