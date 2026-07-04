-- name: UpdateCredentialSignCount :exec
UPDATE webauthn_credentials
   SET sign_count = sqlc.arg(sign_count)
 WHERE id          = sqlc.arg(id);
