-- name: GetServiceAccountByClientID :one
-- The id may be the account's current client id or its legacy one; the service decides
-- whether the legacy id is still valid.
SELECT id, client_id, name, app_id, secret_hash, created_at, last_used_at, revoked_at,
       previous_secret_hash, previous_secret_until, legacy_client_id, legacy_until
  FROM service_accounts
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND (client_id = sqlc.arg(client_id) OR legacy_client_id = sqlc.arg(client_id));
