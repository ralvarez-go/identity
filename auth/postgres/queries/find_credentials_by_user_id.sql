-- name: FindCredentialsByUserID :many
SELECT id, user_id, public_key, attestation_type, transports, sign_count, created_at
  FROM webauthn_credentials
 WHERE user_id = sqlc.arg(user_id)
   AND pool_id = sqlc.arg(pool_id)::uuid
 ORDER BY created_at;
