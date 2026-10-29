-- name: SetUserStatus :execrows
UPDATE users
   SET status     = sqlc.arg(next_status),
       updated_at = sqlc.arg(updated_at),
       suspended_at     = NULL,
       suspended_until  = NULL,
       suspended_reason = NULL,
       suspended_by     = NULL
 WHERE id         = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND status     = sqlc.arg(expected_status)
   AND deleted_at IS NULL;
