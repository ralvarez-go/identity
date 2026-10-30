-- name: ListApplicationHosts :many
SELECT host, app_id, pool_id, created_at
  FROM application_hosts
 WHERE app_id = sqlc.arg(app_id) AND pool_id = sqlc.arg(pool_id)::uuid
 ORDER BY host;
