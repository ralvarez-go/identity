-- name: IsAccessTokenActive :one
SELECT EXISTS (
    SELECT 1
      FROM access_tokens
     WHERE id         = sqlc.arg(id)
       AND pool_id    = sqlc.arg(pool_id)::uuid
       AND revoked_at IS NULL
       AND expires_at > now()
);
