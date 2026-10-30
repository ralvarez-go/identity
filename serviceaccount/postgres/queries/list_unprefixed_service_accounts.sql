-- name: ListUnprefixedServiceAccounts :many
-- Keyset page of the pool's live accounts whose client id has no pool prefix (no dot).
SELECT id, client_id, name, app_id, created_at, last_used_at, revoked_at
  FROM service_accounts
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL
   AND position('.' in client_id) = 0
   AND (sqlc.arg(after_id)::text = '' OR id > sqlc.arg(after_id)::uuid)
 ORDER BY id
 LIMIT sqlc.arg(page_limit);
