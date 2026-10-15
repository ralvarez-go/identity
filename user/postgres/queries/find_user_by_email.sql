-- name: FindUserByEmail :one
-- Unqualified lookup: resolves within the default pool, so a single-pool
-- deployment behaves exactly as before. Pool-aware callers use the tenancy
-- slice to pick the pool first.
SELECT id, email, name, password_hash, totp_secret, totp_enabled,
       status, pending_email, created_at, updated_at, deleted_at,
       pool_id
  FROM users
 WHERE email      = sqlc.arg(email)
   AND pool_id    = '00000000-0000-7000-8000-000000000001'
   AND deleted_at IS NULL;
