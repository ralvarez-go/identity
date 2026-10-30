-- name: InsertTenant :one
-- A tenant is inserted without its pools: the transaction that creates it inserts the pools and
-- then fills admin_pool_id and default_pool_id (they form a cycle with user_pools).
INSERT INTO tenants (id, code, name, max_pools, max_applications)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(name), sqlc.arg(max_pools), sqlc.arg(max_applications))
RETURNING id, code, name, admin_pool_id, default_pool_id, max_pools, max_applications, created_at;
