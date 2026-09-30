-- +goose Up

-- session_started_at is the creation time of the first token of a session,
-- copied onto every rotated successor so a maximum session age can be
-- enforced across rotations. It stays NULL for tokens issued before this
-- migration and for fresh logins (readers fall back to created_at), so no
-- backfill is needed.
--
-- The rotated_from_id index backs the "was this token rotated?" lookup that
-- distinguishes refresh-token theft from an explicit logout.

ALTER TABLE refresh_tokens ADD COLUMN session_started_at timestamptz;

CREATE INDEX refresh_tokens_rotated_from_idx ON refresh_tokens (rotated_from_id);

-- +goose Down

DROP INDEX refresh_tokens_rotated_from_idx;

ALTER TABLE refresh_tokens DROP COLUMN session_started_at;
