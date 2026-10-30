-- name: SetServiceAccountSecretHash :execrows
-- A plain rotation cuts the previous secret too.
UPDATE service_accounts
   SET secret_hash = sqlc.arg(secret_hash),
       previous_secret_hash = NULL,
       previous_secret_until = NULL
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL;
