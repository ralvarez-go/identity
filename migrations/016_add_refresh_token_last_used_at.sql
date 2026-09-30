-- +goose Up

-- Session listings reported created_at as "last used" because nothing tracked
-- real activity. last_used_at is stamped when a refresh token is issued by
-- rotation (the moment the session was last exercised); it stays NULL for a
-- token that has never been rotated, and readers fall back to created_at, so
-- existing rows need no backfill.

ALTER TABLE refresh_tokens ADD COLUMN last_used_at timestamptz;

-- +goose Down

ALTER TABLE refresh_tokens DROP COLUMN last_used_at;
