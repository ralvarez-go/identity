-- name: IncrementAuthAttempts :one
-- Counts one failure for the key. A row whose window has run out starts a new
-- one, so the window is fixed from the first failure and repeated failures
-- cannot extend it.
INSERT INTO auth_attempts (key_hash, attempts, window_start)
VALUES (@key_hash, 1, now())
ON CONFLICT (key_hash) DO UPDATE SET
    attempts = CASE
        WHEN auth_attempts.window_start <= now() - make_interval(secs => @window_secs::double precision)
        THEN 1
        ELSE auth_attempts.attempts + 1
    END,
    window_start = CASE
        WHEN auth_attempts.window_start <= now() - make_interval(secs => @window_secs::double precision)
        THEN now()
        ELSE auth_attempts.window_start
    END
RETURNING attempts;

-- name: GetAuthAttempts :one
-- The failures counted for the key in the current window. No row means none.
SELECT attempts
FROM auth_attempts
WHERE key_hash = @key_hash
  AND window_start > now() - make_interval(secs => @window_secs::double precision);

-- name: DeleteAuthAttempts :exec
DELETE FROM auth_attempts WHERE key_hash = @key_hash;

-- name: PruneAuthAttempts :execrows
-- Drops the windows that have run out.
DELETE FROM auth_attempts
WHERE window_start <= now() - make_interval(secs => @window_secs::double precision);

-- name: AuthAttemptRetryAfter :one
-- How long the key's current window has left, in seconds; 0 when it has none.
SELECT COALESCE(
    GREATEST(
        0,
        EXTRACT(EPOCH FROM (
            window_start + make_interval(secs => @window_secs::double precision) - now()
        ))
    ),
    0
)::double precision AS retry_after_secs
FROM auth_attempts
WHERE key_hash = @key_hash;
