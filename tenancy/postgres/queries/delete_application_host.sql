-- name: DeleteApplicationHost :execrows
DELETE FROM application_hosts
 WHERE host = sqlc.arg(host) AND pool_id = sqlc.arg(pool_id)::uuid;
