-- name: SetUserSuspension :execrows
UPDATE users
   SET status           = 'suspended',
       updated_at       = sqlc.arg(now),
       suspended_at     = sqlc.arg(now),
       suspended_until  = sqlc.arg(suspended_until),
       suspended_reason = sqlc.arg(suspended_reason),
       suspended_by     = sqlc.arg(suspended_by)
 WHERE id         = sqlc.arg(id)
   AND status     IN ('active', 'suspended')
   AND deleted_at IS NULL;
