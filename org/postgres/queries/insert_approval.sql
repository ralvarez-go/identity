-- name: InsertApproval :one
INSERT INTO pool_setting_approvals (
    id, pool_id, operation, target_id, from_value, to_value,
    requested_by, required_approvals, status, expires_at
) VALUES (
    sqlc.arg(id), sqlc.arg(pool_id)::uuid, sqlc.arg(operation),
    sqlc.narg(target_id), sqlc.arg(from_value), sqlc.arg(to_value),
    sqlc.arg(requested_by)::uuid, sqlc.arg(required_approvals), 'pending', sqlc.arg(expires_at)
)
RETURNING id, pool_id, operation, target_id, from_value, to_value, requested_by,
          required_approvals, status, created_at, expires_at, decided_at;
