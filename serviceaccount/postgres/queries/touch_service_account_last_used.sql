-- name: TouchServiceAccountLastUsed :exec
UPDATE service_accounts
   SET last_used_at = sqlc.arg(at)
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid;
