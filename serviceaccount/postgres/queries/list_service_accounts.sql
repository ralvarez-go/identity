-- name: ListServiceAccounts :many
-- Keyset page of an application's non-revoked accounts ordered by id; an empty
-- after_id starts from the beginning.
SELECT id, client_id, name, app_id, created_at, last_used_at, revoked_at
  FROM service_accounts
 WHERE app_id  = sqlc.arg(app_id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND revoked_at IS NULL
   AND (sqlc.arg(after_id)::text = '' OR id > sqlc.arg(after_id)::uuid)
 ORDER BY id
 LIMIT sqlc.arg(page_limit);
