-- name: FindUsersByIDs :many
SELECT id, email, name, password_hash, totp_secret, totp_enabled,
       status, pending_email, created_at, updated_at, deleted_at,
       pool_id, suspended_at, suspended_until, suspended_reason, suspended_by,
       must_change_password, password_rechecked_at
  FROM users
 WHERE deleted_at IS NULL
   AND pool_id    = sqlc.arg(pool_id)
   AND id = ANY(sqlc.arg(ids)::uuid[]);
