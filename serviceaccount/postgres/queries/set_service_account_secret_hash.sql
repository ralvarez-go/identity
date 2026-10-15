-- name: SetServiceAccountSecretHash :execrows
UPDATE service_accounts
   SET secret_hash = sqlc.arg(secret_hash)
 WHERE id = sqlc.arg(id) AND revoked_at IS NULL;
