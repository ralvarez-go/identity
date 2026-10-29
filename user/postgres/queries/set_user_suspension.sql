-- name: SetUserSuspension :execrows
UPDATE users
   SET status           = sqlc.arg(suspended_status),
       updated_at       = sqlc.arg(now),
       suspended_at     = sqlc.arg(now),
       suspended_until  = sqlc.arg(suspended_until),
       suspended_reason = sqlc.arg(suspended_reason),
       suspended_by     = sqlc.arg(suspended_by)
 WHERE id         = sqlc.arg(id)
   AND pool_id    = sqlc.arg(pool_id)
   AND (status = sqlc.arg(active_status) OR status = sqlc.arg(suspended_status))
   AND deleted_at IS NULL;
