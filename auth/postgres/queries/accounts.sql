-- name: SaveAccount :one
INSERT INTO accounts (id, user_id, pool_id, provider, subject, email, email_verified, sealed_tokens)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(pool_id)::uuid, sqlc.arg(provider), sqlc.arg(subject),
        sqlc.arg(email), sqlc.arg(email_verified), sqlc.narg(sealed_tokens))
RETURNING id, user_id, pool_id, provider, subject, email, email_verified, sealed_tokens,
          created_at, last_used_at;

-- name: FindAccountBySubject :one
-- The unique index is scoped to the pool, so the lookup is too: the same
-- provider subject can be a different user in another pool.
SELECT id, user_id, pool_id, provider, subject, email, email_verified, sealed_tokens,
       created_at, last_used_at
  FROM accounts
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND provider = sqlc.arg(provider)
   AND subject = sqlc.arg(subject);

-- name: ListAccountsByUser :many
-- A user's linked accounts in the scoped pool, ordered by provider.
SELECT id, user_id, pool_id, provider, subject, email, email_verified, sealed_tokens,
       created_at, last_used_at
  FROM accounts
 WHERE user_id = sqlc.arg(user_id)
   AND pool_id = sqlc.arg(pool_id)::uuid
 ORDER BY provider, subject;

-- name: DeleteAccount :execrows
-- Scoped to the owner and the pool so a caller cannot unlink another user's
-- provider account by guessing its id.
DELETE FROM accounts
 WHERE id      = sqlc.arg(id)
   AND user_id = sqlc.arg(user_id)
   AND pool_id = sqlc.arg(pool_id)::uuid;

-- name: TouchAccountLastUsed :exec
UPDATE accounts
   SET last_used_at = now()
 WHERE id = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid;
