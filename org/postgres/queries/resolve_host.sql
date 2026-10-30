-- name: ResolveHost :one
-- No pool filter: the edge resolves a host before it knows the pool. Under
-- row-level security the host_lookup policy lets every role read this table.
SELECT host, app_id, pool_id, created_at
  FROM application_hosts
 WHERE host = sqlc.arg(host);
