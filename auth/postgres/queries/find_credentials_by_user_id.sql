-- name: FindCredentialsByUserID :many
SELECT id, user_id, public_key, attestation_type, transports, sign_count, created_at
  FROM webauthn_credentials
 WHERE user_id = sqlc.arg(user_id)
 ORDER BY created_at;
