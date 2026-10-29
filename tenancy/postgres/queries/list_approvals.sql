-- name: ListApprovals :many
SELECT id, pool_id, operation, target_id, from_value, to_value, requested_by,
       required_approvals, status, created_at, expires_at, decided_at
  FROM pool_setting_approvals
 WHERE pool_id = sqlc.arg(pool_id)::uuid AND status = sqlc.arg(status)
 ORDER BY created_at DESC, id DESC;
