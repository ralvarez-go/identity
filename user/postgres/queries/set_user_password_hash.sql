-- name: SetUserPasswordHash :execrows
UPDATE users
   SET password_hash        = sqlc.arg(password_hash),
       must_change_password = false,
       updated_at           = sqlc.arg(updated_at)
 WHERE id         = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND deleted_at IS NULL;
