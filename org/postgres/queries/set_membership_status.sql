-- name: SetMembershipStatus :execrows
UPDATE app_memberships
   SET status = sqlc.arg(status)
 WHERE user_id = sqlc.arg(user_id)
   AND app_id  = sqlc.arg(app_id)
   AND pool_id = sqlc.arg(pool_id)::uuid;
