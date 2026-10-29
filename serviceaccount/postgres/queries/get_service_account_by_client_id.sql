-- name: GetServiceAccountByClientID :one
SELECT id, client_id, name, app_id, secret_hash, created_at, last_used_at, revoked_at
  FROM service_accounts
 WHERE client_id = sqlc.arg(client_id)
   AND pool_id   = sqlc.arg(pool_id)::uuid;
