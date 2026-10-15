-- name: DeleteMembership :execrows
DELETE FROM app_memberships
 WHERE user_id = sqlc.arg(user_id) AND app_id = sqlc.arg(app_id);
