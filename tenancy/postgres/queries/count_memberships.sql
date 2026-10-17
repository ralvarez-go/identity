-- name: CountMemberships :one
SELECT count(*)::bigint AS n
  FROM app_memberships
 WHERE app_id = sqlc.arg(app_id);
