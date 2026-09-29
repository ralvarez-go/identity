-- +goose Up

-- Personal Access Tokens (PATs): long-lived Bearer credentials for non-browser
-- callers that resolve to the same auth.Claims{UserID} a cookie session does.
-- The raw token is never stored, only its SHA-256 hash, so a leaked dump can't
-- be replayed. token_prefix is a display-only slice of the raw token so a user
-- can tell tokens apart in a list.
--
-- RESTRICT matches the other user-owned tables (see 008): users are
-- soft-deleted, so a hard delete is only a safety net.
--
-- IF NOT EXISTS is deliberate, unlike 001-005: PATs began life in a consuming
-- app (finance-platform), and identity's migrations run before the app's own,
-- so this must be a no-op against an already-existing table. See
-- docs/2026-09-28-personal-access-tokens.md for the adoption steps.

CREATE TABLE IF NOT EXISTS personal_access_tokens (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    user_id      uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    name         text        NOT NULL,
    token_hash   text        NOT NULL,
    token_prefix text        NOT NULL,
    expires_at   timestamptz,
    revoked_at   timestamptz,
    last_used_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- Every Bearer request looks a token up by hash.
CREATE UNIQUE INDEX IF NOT EXISTS personal_access_tokens_token_hash_key
    ON personal_access_tokens (token_hash);

-- Backs the self-service list/revoke lookups and the users FK.
CREATE INDEX IF NOT EXISTS personal_access_tokens_user_id_idx
    ON personal_access_tokens (user_id);

-- +goose Down

DROP TABLE IF EXISTS personal_access_tokens;
