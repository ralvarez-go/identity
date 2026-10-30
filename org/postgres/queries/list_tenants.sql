-- name: ListTenants :many
-- Keyset page ordered by id; an empty after_id starts from the beginning.
SELECT id, code, name, admin_pool_id, default_pool_id, max_pools, max_applications, created_at
  FROM tenants
 WHERE deleted_at IS NULL
   AND (sqlc.arg(after_id)::text = '' OR id > sqlc.arg(after_id)::uuid)
 ORDER BY id
 LIMIT sqlc.arg(page_limit);
