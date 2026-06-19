-- name: RevokeRefreshToken :exec
UPDATE refresh_tokens
   SET revoked_at = now()
 WHERE id         = sqlc.arg(id)
   AND revoked_at IS NULL;
