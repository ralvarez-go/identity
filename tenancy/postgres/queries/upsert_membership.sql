-- name: UpsertMembership :one
INSERT INTO app_memberships (user_id, app_id, status, granted_by, pool_id)
VALUES (sqlc.arg(user_id), sqlc.arg(app_id), 'active', sqlc.arg(granted_by), sqlc.arg(pool_id)::uuid)
ON CONFLICT (user_id, app_id)
DO UPDATE SET status = 'active', granted_by = EXCLUDED.granted_by, granted_at = now()
RETURNING user_id, app_id, status, granted_by, granted_at;
