-- name: SaveAccessToken :exec
-- The pool comes from the token's user, which a composite foreign key pins it to:
-- the row can never name a pool its user is not in.
INSERT INTO access_tokens (id, user_id, hash, expires_at, pool_id)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(hash), sqlc.arg(expires_at),
        (SELECT u.pool_id FROM users u WHERE u.id = sqlc.arg(user_id)));
