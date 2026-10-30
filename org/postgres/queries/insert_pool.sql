-- name: InsertPool :one
-- The tenant is resolved before the call: CreatePool names the default tenant when none is given,
-- and the column default covers a raw INSERT.
INSERT INTO user_pools (id, code, name, tenant_id)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(name), sqlc.arg(tenant_id)::uuid)
RETURNING id, code, name, created_at, suspended_at, suspended_reason, tenant_id;
