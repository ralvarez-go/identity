-- name: UpdateRole :one
UPDATE roles
   SET code        = $2,
       name        = $3,
       description = $4,
       updated_at  = now()
 WHERE id         = $1
   AND deleted_at IS NULL
RETURNING id, code, name, description;