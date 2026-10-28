-- name: ReactivateExpiredSuspensions :execrows
UPDATE users
   SET status           = sqlc.arg(next_status),
       updated_at       = sqlc.arg(now),
       suspended_at     = NULL,
       suspended_until  = NULL,
       suspended_reason = NULL,
       suspended_by     = NULL
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND status = sqlc.arg(from_status)
   AND suspended_until IS NOT NULL
   AND suspended_until <= sqlc.arg(now);
