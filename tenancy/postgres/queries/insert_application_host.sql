-- name: InsertApplicationHost :one
-- The row takes the application's pool, and only a live application of the pool on
-- the call can be named: another pool's application yields no row.
INSERT INTO application_hosts (host, app_id, pool_id)
SELECT sqlc.arg(host), a.id, a.pool_id
  FROM applications a
 WHERE a.id = sqlc.arg(app_id)
   AND a.pool_id = sqlc.arg(pool_id)::uuid
   AND a.deleted_at IS NULL
RETURNING host, app_id, pool_id, created_at;
