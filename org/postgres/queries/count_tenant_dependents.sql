-- name: CountTenantDependents :one
-- What keeps a tenant from being deleted (ADR 0009, decision 11): pools of its own beyond the two
-- it is born with, and users or applications beyond its console in those two. An empty pool id is
-- the nil UUID, which no row has.
SELECT
    (SELECT count(*) FROM user_pools p
      WHERE p.tenant_id = sqlc.arg(tenant_id)::uuid
        AND p.deleted_at IS NULL
        AND p.id NOT IN (sqlc.arg(admin_pool_id)::uuid, sqlc.arg(default_pool_id)::uuid)) AS other_pools,
    (SELECT count(*) FROM users u
      WHERE u.deleted_at IS NULL
        AND u.pool_id IN (sqlc.arg(admin_pool_id)::uuid, sqlc.arg(default_pool_id)::uuid)) AS users,
    (SELECT count(*) FROM applications a
      WHERE a.deleted_at IS NULL
        AND a.pool_id IN (sqlc.arg(admin_pool_id)::uuid, sqlc.arg(default_pool_id)::uuid)
        AND a.code <> sqlc.arg(console_code)) AS applications;
