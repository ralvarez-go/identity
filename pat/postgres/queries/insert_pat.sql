-- name: InsertPAT :one
INSERT INTO personal_access_tokens (id, user_id, name, token_hash, token_prefix, expires_at)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(name), sqlc.arg(token_hash),
        sqlc.arg(token_prefix), sqlc.arg(expires_at))
RETURNING id, user_id, name, token_hash, token_prefix,
          expires_at, revoked_at, last_used_at, created_at;
