-- Atomically revoke the old refresh token and insert the new one.
-- If the old token is already revoked (revoked_at IS NOT NULL),
-- no INSERT occurs and RowsAffected() returns 0 → ErrTokenReuse.
WITH revoked AS (
    UPDATE refresh_tokens
       SET revoked_at = now()
     WHERE hash        = $1
       AND revoked_at IS NULL
     RETURNING id
)
INSERT INTO refresh_tokens (id, user_id, rotated_from_id, hash, user_agent, ip, created_at, expires_at)
SELECT $2, $3, $4, $5, $6, $7, $8, $9
 WHERE EXISTS (SELECT 1 FROM revoked)
