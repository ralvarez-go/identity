-- name: SetTenantPools :one
-- The last step of creating a tenant: name the pools the transaction just inserted.
UPDATE tenants
   SET admin_pool_id   = sqlc.arg(admin_pool_id),
       default_pool_id = sqlc.arg(default_pool_id),
       updated_at      = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL
RETURNING id, code, name, admin_pool_id, default_pool_id, max_pools, max_applications, created_at;
