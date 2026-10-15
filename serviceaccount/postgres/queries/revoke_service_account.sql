-- name: RevokeServiceAccount :execrows
UPDATE service_accounts
   SET revoked_at = COALESCE(revoked_at, now())
 WHERE id = sqlc.arg(id);
