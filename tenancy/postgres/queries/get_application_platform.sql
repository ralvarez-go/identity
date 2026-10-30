-- name: GetApplicationPlatform :one
-- Platform role only: the pool is not on the context, so the row is found by id
-- whatever its pool and whether or not it was deleted. A role subject to the
-- pool policy sees nothing here, which is the point: only the role that bypasses
-- it may ask which pool an application serves.
SELECT id, code, name, description, pool_id, require_membership, is_system, created_at,
       (deleted_at IS NOT NULL)::boolean AS deleted
  FROM applications
 WHERE id = sqlc.arg(id);
