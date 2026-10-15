-- name: UpsertMembership :one
INSERT INTO app_memberships (user_id, app_id, status, granted_by)
VALUES (sqlc.arg(user_id), sqlc.arg(app_id), 'active', sqlc.arg(granted_by))
ON CONFLICT (user_id, app_id)
DO UPDATE SET status = 'active', granted_by = EXCLUDED.granted_by, granted_at = now()
RETURNING user_id, app_id, status, granted_by, granted_at;
