-- name: SuspendPool :execrows
-- Suspending again replaces the reason and keeps the first time.
UPDATE user_pools
   SET suspended_at = COALESCE(suspended_at, now()),
       suspended_reason = sqlc.arg(reason),
       updated_at = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
