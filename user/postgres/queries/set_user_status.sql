-- name: SetUserStatus :execrows
UPDATE users
   SET status     = sqlc.arg(next_status),
       updated_at = sqlc.arg(updated_at)
 WHERE id         = sqlc.arg(id)
   AND status     = sqlc.arg(expected_status)
   AND deleted_at IS NULL;
