-- name: GetApprovalForUpdate :one
-- ApplyApproval locks the request before it records the vote, so two
-- administrators voting at once serialize: the second sees the first's vote and
-- the decision the first made.
SELECT id, pool_id, operation, target_id, from_value, to_value, requested_by,
       required_approvals, status, created_at, expires_at, decided_at
  FROM pool_setting_approvals
 WHERE id = sqlc.arg(id) AND pool_id = sqlc.arg(pool_id)::uuid
 FOR UPDATE;
