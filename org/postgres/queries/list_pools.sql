-- name: ListPools :many
-- Keyset page ordered by id; an empty after_id starts from the beginning.
SELECT id, code, name, created_at, suspended_at, suspended_reason, tenant_id
  FROM user_pools
 WHERE deleted_at IS NULL
   AND (sqlc.arg(after_id)::text = '' OR id > sqlc.arg(after_id)::uuid)
 ORDER BY id
 LIMIT sqlc.arg(page_limit);
