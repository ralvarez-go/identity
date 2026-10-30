-- name: CountTenantApplications :one
-- The live applications of every pool of a tenant, counted under the tenant row lock before a
-- creation so two concurrent creations cannot both pass max_applications (ADR 0009).
SELECT count(*) FROM applications a
  JOIN user_pools p ON p.id = a.pool_id
 WHERE p.tenant_id = sqlc.arg(tenant_id)::uuid AND a.deleted_at IS NULL;
