-- name: SetUserPasswordRecheck :execrows
UPDATE users
   SET must_change_password  = sqlc.arg(compromised),
       password_rechecked_at = sqlc.arg(rechecked_at),
       updated_at            = sqlc.arg(updated_at)
 WHERE id         = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND deleted_at IS NULL;
