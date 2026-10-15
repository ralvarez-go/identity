-- name: CountPoolDependents :one
-- Live applications and users that still reference the pool; a pool with any
-- cannot be deleted.
SELECT (SELECT count(*) FROM applications a WHERE a.pool_id = sqlc.arg(id) AND a.deleted_at IS NULL)
     + (SELECT count(*) FROM users u WHERE u.pool_id = sqlc.arg(id) AND u.deleted_at IS NULL) AS dependents;
