-- +goose Up

-- Migration 013 already indexed refresh_tokens.rotated_from_id as
-- refresh_tokens_rotated_from_id_idx; migration 017 added a second index on
-- the same column under another name. Drop the duplicate (017's) so writes
-- maintain one index. IF EXISTS keeps this safe on databases that never had it.

DROP INDEX IF EXISTS refresh_tokens_rotated_from_idx;

-- +goose Down

CREATE INDEX IF NOT EXISTS refresh_tokens_rotated_from_idx ON refresh_tokens (rotated_from_id);
