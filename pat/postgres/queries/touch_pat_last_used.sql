-- name: TouchPATLastUsed :exec
UPDATE personal_access_tokens
   SET last_used_at = now()
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid;
