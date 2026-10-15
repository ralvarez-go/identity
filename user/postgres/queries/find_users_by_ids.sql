-- name: FindUsersByIDs :many
SELECT id, email, name, password_hash, totp_secret, totp_enabled,
       status, pending_email, created_at, updated_at, deleted_at,
       pool_id
  FROM users
 WHERE deleted_at IS NULL
   AND id::text = ANY(sqlc.arg(ids)::text[]);
