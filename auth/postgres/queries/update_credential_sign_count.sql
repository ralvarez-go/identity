-- name: UpdateCredentialSignCount :exec
-- The counter only moves forward: a stale or replayed value never overwrites a
-- higher one. Authenticators that always report 0 (no counter support) keep
-- working because 0 over a stored 0 is a harmless no-op.
UPDATE webauthn_credentials
   SET sign_count = sqlc.arg(sign_count)::bigint
 WHERE id          = sqlc.arg(id)
   AND pool_id     = sqlc.arg(pool_id)::uuid
   AND (sign_count < sqlc.arg(sign_count)::bigint
        OR (sqlc.arg(sign_count)::bigint = 0 AND sign_count = 0));
