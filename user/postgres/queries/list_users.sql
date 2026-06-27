-- name: ListUsers :many
SELECT id, email, name, password_hash, totp_secret, totp_enabled,
       status, pending_email, created_at, updated_at, deleted_at
  FROM users
 WHERE deleted_at IS NULL
 ORDER BY created_at DESC
 LIMIT  sqlc.arg(page_limit)
OFFSET sqlc.arg(page_offset);
