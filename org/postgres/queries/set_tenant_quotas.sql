-- name: SetTenantQuotas :execrows
UPDATE tenants
   SET max_pools = sqlc.arg(max_pools), max_applications = sqlc.arg(max_applications), updated_at = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
