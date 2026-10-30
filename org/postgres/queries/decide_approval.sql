-- name: DecideApproval :execrows
UPDATE pool_setting_approvals
   SET status = sqlc.arg(status), decided_at = sqlc.arg(decided_at)
 WHERE id = sqlc.arg(id) AND pool_id = sqlc.arg(pool_id)::uuid AND status = 'pending';
