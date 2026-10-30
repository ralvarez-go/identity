-- name: InsertApprovalVote :execrows
INSERT INTO pool_setting_approval_votes (approval_id, pool_id, actor_id, decision)
VALUES (sqlc.arg(approval_id)::uuid, sqlc.arg(pool_id)::uuid, sqlc.arg(actor_id)::uuid, sqlc.arg(decision))
ON CONFLICT (approval_id, actor_id) DO NOTHING;
