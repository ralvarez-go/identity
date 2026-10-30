-- name: DeleteApplicationHostsForApp :exec
-- Frees the hosts of an application that was just deleted, so the names can be reused.
DELETE FROM application_hosts
 WHERE app_id = sqlc.arg(app_id) AND pool_id = sqlc.arg(pool_id)::uuid;
