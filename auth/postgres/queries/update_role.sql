-- name: UpdateRole :one
UPDATE roles
   SET code        = sqlc.arg(code),
       name        = sqlc.arg(name),
       description = sqlc.arg(description),
       updated_at  = now()
 WHERE id         = sqlc.arg(id)
   AND app_id      = sqlc.arg(app_id)
   AND pool_id     = sqlc.arg(pool_id)::uuid
   AND deleted_at IS NULL
RETURNING id, code, name, description;
