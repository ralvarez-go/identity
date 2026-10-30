-- name: CountTenantPools :one
-- The live pools of a tenant, counted under the tenant row lock before a creation so two
-- concurrent creations cannot both pass max_pools (ADR 0009).
SELECT count(*) FROM user_pools
 WHERE tenant_id = sqlc.arg(tenant_id)::uuid AND deleted_at IS NULL;
