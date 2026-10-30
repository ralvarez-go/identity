-- name: SetServiceAccountClientID :execrows
-- Gives an unprefixed account its prefixed id and keeps the old one until legacy_until.
UPDATE service_accounts
   SET client_id = sqlc.arg(new_client_id),
       legacy_client_id = client_id,
       legacy_until = sqlc.arg(legacy_until)
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND client_id = sqlc.arg(old_client_id)
   AND revoked_at IS NULL
   AND position('.' in client_id) = 0
   AND legacy_client_id IS NULL;
