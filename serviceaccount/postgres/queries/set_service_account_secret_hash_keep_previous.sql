-- name: SetServiceAccountSecretHashKeepPrevious :execrows
-- The current digest becomes the previous one, valid until previous_until.
UPDATE service_accounts
   SET previous_secret_hash = secret_hash,
       previous_secret_until = sqlc.arg(previous_until),
       secret_hash = sqlc.arg(secret_hash)
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL;
