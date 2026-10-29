-- name: CountApproveVotes :one
SELECT count(*)::int AS n
  FROM pool_setting_approval_votes
 WHERE approval_id = sqlc.arg(approval_id)::uuid
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND decision = 'approve';
