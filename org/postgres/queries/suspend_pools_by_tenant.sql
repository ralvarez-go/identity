-- name: SuspendPoolsByTenant :many
-- One statement for every live pool of the tenant, so a tenant suspension is all or nothing. Like
-- SuspendPool, suspending again replaces the reason and keeps the first time.
UPDATE user_pools
   SET suspended_at = COALESCE(suspended_at, now()),
       suspended_reason = sqlc.arg(reason),
       updated_at = now()
 WHERE tenant_id = sqlc.arg(tenant_id)::uuid AND deleted_at IS NULL
RETURNING id;
