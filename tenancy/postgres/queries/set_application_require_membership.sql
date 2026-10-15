-- name: SetApplicationRequireMembership :execrows
UPDATE applications
   SET require_membership = sqlc.arg(require_membership), updated_at = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
