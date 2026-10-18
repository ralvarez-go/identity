-- name: PruneAccessTokens :execrows
-- Deletes up to batch access tokens that expired before the cutoff. A token is
-- only ever checked while it is unexpired, so once past its expiry (plus the
-- retention margin the caller picks) the row is dead weight for RevokeAll and the
-- session queries.
DELETE FROM access_tokens
WHERE id IN (
    SELECT id FROM access_tokens
    WHERE expires_at < @before::timestamptz
    LIMIT @batch::int
);

-- name: PruneOneTimeTokens :execrows
-- Deletes up to batch one-time tokens (verification, reset, email change) that
-- expired before the cutoff, used or not.
DELETE FROM one_time_tokens
WHERE id IN (
    SELECT id FROM one_time_tokens
    WHERE expires_at < @before::timestamptz
    LIMIT @batch::int
);

-- name: PruneRefreshTokens :execrows
-- Deletes up to batch refresh tokens that expired before the cutoff.
--
-- A rotated token points at its parent (rotated_from_id, a foreign key), and a
-- newer token in the same session can outlive an expired parent. The statement
-- first detaches any retained token that points into the batch, in the same
-- statement as the delete, so the foreign key holds when it is checked at the end.
-- Nothing reads a token's own rotated_from_id: "was this token rotated" asks
-- whether some other token points at it.
WITH batch AS MATERIALIZED (
    SELECT coalesce(array_agg(id), '{}'::uuid[]) AS ids
    FROM (
        SELECT id FROM refresh_tokens
        WHERE expires_at < @before::timestamptz
        LIMIT @batch::int
    ) AS expired
), detached AS (
    UPDATE refresh_tokens
       SET rotated_from_id = NULL
     WHERE rotated_from_id = ANY ((SELECT ids FROM batch)::uuid[])
       AND NOT (id = ANY ((SELECT ids FROM batch)::uuid[]))
)
DELETE FROM refresh_tokens
WHERE id = ANY ((SELECT ids FROM batch)::uuid[]);
