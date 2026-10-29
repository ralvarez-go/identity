-- name: CountUsersWithRole :one
SELECT count(*)::bigint AS total
  FROM user_roles ur
  JOIN users u ON u.id = ur.user_id
 WHERE ur.role_id   = sqlc.arg(role_id)
   AND u.pool_id    = sqlc.arg(pool_id)
   AND u.status     = 'active'
   AND u.deleted_at IS NULL;
