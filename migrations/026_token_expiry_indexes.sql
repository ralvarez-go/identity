-- +goose Up

-- PruneTokens (auth/postgres) deletes expired tokens in batches by expires_at,
-- and ends every run with a probe that finds nothing. Without an index each batch
-- and that closing probe read the whole table: on 400k access tokens a batch of
-- 1000 took 64 ms and the empty probe 102 ms; with the index 4.4 ms and 0.7 ms
-- (refresh tokens, 480k rows: the empty probe 222 ms against 14 ms). See
-- docs/2026-10-18-token-purge-review.md for the plans.
--
-- IF NOT EXISTS lets a deployment with a very large token table build them
-- CONCURRENTLY under the same names before upgrading.
CREATE INDEX IF NOT EXISTS access_tokens_expires_idx ON access_tokens (expires_at);
CREATE INDEX IF NOT EXISTS refresh_tokens_expires_idx ON refresh_tokens (expires_at);
CREATE INDEX IF NOT EXISTS one_time_tokens_expires_idx ON one_time_tokens (expires_at);

-- +goose Down

DROP INDEX one_time_tokens_expires_idx;
DROP INDEX refresh_tokens_expires_idx;
DROP INDEX access_tokens_expires_idx;
