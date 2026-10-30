-- name: NameTenantPools :execrows
-- EnsureRoot names the pools of the root tenant, which migration 048 seeds without any. It writes
-- only a tenant that has none, so the process that loses a race changes nothing and adopts what
-- the winner named. The composite foreign keys keep both pools inside the tenant.
UPDATE tenants
   SET admin_pool_id   = sqlc.arg(admin_pool_id),
       default_pool_id = sqlc.arg(default_pool_id),
       updated_at      = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL
   AND admin_pool_id IS NULL AND default_pool_id IS NULL;
