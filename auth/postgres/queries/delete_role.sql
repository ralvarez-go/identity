-- name: DeleteRole :exec
UPDATE roles
   SET deleted_at = now(),
       deleted_by = $2,
       updated_at = now()
 WHERE id         = $1
   AND deleted_at IS NULL;