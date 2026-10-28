-- name: ReactivateExpiredSuspensions :execrows
UPDATE users
   SET status           = 'active',
       updated_at       = sqlc.arg(now),
       suspended_at     = NULL,
       suspended_until  = NULL,
       suspended_reason = NULL,
       suspended_by     = NULL
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND status = 'suspended'
   AND suspended_until IS NOT NULL
   AND suspended_until <= sqlc.arg(now);
