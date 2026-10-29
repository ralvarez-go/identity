-- name: SetApplicationRequireMembership :execrows
UPDATE applications
   SET require_membership = sqlc.arg(require_membership), updated_at = now()
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND deleted_at IS NULL;
