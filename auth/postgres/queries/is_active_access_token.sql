-- name: IsAccessTokenActive :one
SELECT EXISTS (
    SELECT 1
      FROM access_tokens
     WHERE id         = $1
       AND revoked_at IS NULL
       AND expires_at > now()
);