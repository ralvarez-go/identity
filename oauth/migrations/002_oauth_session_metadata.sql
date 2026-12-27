-- +goose Up
-- OAuth grants become first-class sessions: each rotating refresh-token family
-- carries when it was created, when it was last used, and the device that
-- exchanged the tokens. Existing rows keep auth_time as their creation time and
-- have empty device fields.
ALTER TABLE oauth_refresh_tokens
    ADD COLUMN created_at   timestamptz,
    ADD COLUMN last_used_at timestamptz,
    ADD COLUMN user_agent   text NOT NULL DEFAULT '',
    ADD COLUMN ip           text NOT NULL DEFAULT '';

UPDATE oauth_refresh_tokens SET created_at = auth_time WHERE created_at IS NULL;

ALTER TABLE oauth_refresh_tokens ALTER COLUMN created_at SET NOT NULL;
ALTER TABLE oauth_refresh_tokens ALTER COLUMN created_at SET DEFAULT now();

-- A user's live grants are looked up by user, newest first.
CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_user_live_idx
    ON oauth_refresh_tokens (user_id, family_id) WHERE revoked_at IS NULL;

-- +goose Down
DROP INDEX IF EXISTS oauth_refresh_tokens_user_live_idx;
ALTER TABLE oauth_refresh_tokens DROP COLUMN IF EXISTS ip;
ALTER TABLE oauth_refresh_tokens DROP COLUMN IF EXISTS user_agent;
ALTER TABLE oauth_refresh_tokens DROP COLUMN IF EXISTS last_used_at;
ALTER TABLE oauth_refresh_tokens DROP COLUMN IF EXISTS created_at;
