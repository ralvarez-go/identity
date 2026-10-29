-- name: GetMembership :one
SELECT user_id, app_id, status, granted_by, granted_at
  FROM app_memberships
 WHERE user_id = sqlc.arg(user_id)
   AND app_id  = sqlc.arg(app_id)
   AND pool_id = sqlc.arg(pool_id)::uuid;
