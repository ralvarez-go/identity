-- name: ResumePoolsByTenant :many
-- One statement for every live pool of the tenant, so a tenant resume is all or nothing. The
-- credentials revoked by the suspension stay revoked: users sign in again.
UPDATE user_pools
   SET suspended_at = NULL,
       suspended_reason = NULL,
       updated_at = now()
 WHERE tenant_id = sqlc.arg(tenant_id)::uuid AND deleted_at IS NULL
RETURNING id;
