-- name: FindUserByEmail :one
-- Email is unique within a pool, so the lookup is always for one pool: the
-- scoped one, or the default pool when the context carries none.
SELECT id, email, name, password_hash, totp_secret, totp_enabled,
       status, pending_email, created_at, updated_at, deleted_at,
       pool_id, suspended_at, suspended_until, suspended_reason, suspended_by,
       must_change_password, password_rechecked_at
  FROM users
 WHERE email      = sqlc.arg(email)
   AND pool_id    = sqlc.arg(pool_id)::uuid
   AND deleted_at IS NULL;
