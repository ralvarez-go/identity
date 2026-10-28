-- name: CountPlaintextTOTPSecrets :one
-- Enabled TOTP secrets that are not sealed in the enc:v<N>: form. A deployment
-- without a SecretBox stores every secret here; one that adopted it later still
-- has the secrets written before it.
SELECT COUNT(*)::bigint
  FROM users
 WHERE deleted_at IS NULL
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND totp_enabled = true
   AND totp_secret <> ''
   AND totp_secret NOT LIKE 'enc:v%';
