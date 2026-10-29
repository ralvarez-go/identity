-- name: InsertServiceAccount :one
INSERT INTO service_accounts (id, client_id, name, app_id, secret_hash, pool_id)
VALUES (sqlc.arg(id), sqlc.arg(client_id), sqlc.arg(name), sqlc.arg(app_id), sqlc.arg(secret_hash),
        sqlc.arg(pool_id)::uuid)
RETURNING id, client_id, name, app_id, created_at, last_used_at, revoked_at;
