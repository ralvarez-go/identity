-- name: DeleteMembershipsForApp :exec
DELETE FROM app_memberships WHERE app_id = sqlc.arg(app_id);
