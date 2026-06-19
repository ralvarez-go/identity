-- name: DeleteRole :exec
UPDATE roles
   SET deleted_at = now(),
       deleted_by = sqlc.arg(deleted_by),
       updated_at = now()
 WHERE id         = sqlc.arg(id)
   AND deleted_at IS NULL;
