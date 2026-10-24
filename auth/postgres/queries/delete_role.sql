-- name: DeleteRole :execrows
UPDATE roles
   SET deleted_at = now(),
       deleted_by = sqlc.arg(deleted_by),
       updated_at = now()
 WHERE id         = sqlc.arg(id)
   AND app_id      = sqlc.arg(app_id)
   AND deleted_at IS NULL;
