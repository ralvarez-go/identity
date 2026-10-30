-- name: RevokeApplicationServiceAccounts :execrows
UPDATE service_accounts
   SET revoked_at = now()
 WHERE app_id  = sqlc.arg(app_id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL;
