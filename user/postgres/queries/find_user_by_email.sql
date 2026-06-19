-- name: FindUserByEmail :one
SELECT id, email, name, password_hash, totp_secret, totp_enabled,
       status, pending_email, created_at, updated_at, deleted_at
  FROM users
 WHERE email      = sqlc.arg(email)
   AND deleted_at IS NULL;
