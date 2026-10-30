-- name: RevokeAllPATsByPool :exec
-- A suspended pool loses every personal access token, shared or not.
UPDATE personal_access_tokens
   SET revoked_at = now()
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL;
