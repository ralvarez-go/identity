-- name: DeleteCredential :exec
DELETE FROM webauthn_credentials
 WHERE id      = sqlc.arg(id)
   AND user_id = sqlc.arg(user_id)
   AND pool_id = sqlc.arg(pool_id)::uuid;
