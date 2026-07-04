-- name: DeleteCredential :exec
DELETE FROM webauthn_credentials
 WHERE id      = sqlc.arg(id)
   AND user_id = sqlc.arg(user_id);
