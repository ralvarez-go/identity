-- name: SaveCredential :exec
INSERT INTO webauthn_credentials (id, user_id, public_key, attestation_type, transports, sign_count, pool_id)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(public_key), sqlc.arg(attestation_type), sqlc.arg(transports),
        sqlc.arg(sign_count),
        (SELECT u.pool_id FROM users u
          WHERE u.id = sqlc.arg(user_id) AND u.pool_id = sqlc.arg(pool_id)::uuid));
