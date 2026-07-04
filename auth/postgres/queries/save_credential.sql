-- name: SaveCredential :exec
INSERT INTO webauthn_credentials (id, user_id, public_key, attestation_type, transports, sign_count)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(public_key), sqlc.arg(attestation_type), sqlc.arg(transports), sqlc.arg(sign_count));
