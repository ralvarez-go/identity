-- name: InsertPool :one
-- An empty tenant joins the default tenant (the column default), so a pool created by code that
-- predates tenants keeps working.
INSERT INTO user_pools (id, code, name, tenant_id)
VALUES (sqlc.arg(id), sqlc.arg(code), sqlc.arg(name),
        COALESCE(NULLIF(sqlc.arg(tenant_id)::text, '')::uuid, '00000000-0000-7000-8000-000000000003'))
RETURNING id, code, name, created_at, suspended_at, suspended_reason, tenant_id;
