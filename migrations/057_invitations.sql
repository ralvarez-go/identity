-- +goose Up

-- Invitations hold pending onboarding links for users who do not yet exist in
-- users (Option 2: keep users clean until accepted, support listing, revoking,
-- resending, and pre-assigning application roles).
--
-- Only the SHA-256 hash of the raw invite token is stored. Email is canonical
-- (trimmed and lower-cased) and unique among live invitations for an application.
CREATE TABLE invitations (
    id               uuid        PRIMARY KEY DEFAULT uuidv7(),
    pool_id          uuid        NOT NULL REFERENCES user_pools (id) ON DELETE RESTRICT,
    app_id           uuid        NOT NULL,
    email            text        NOT NULL,
    name             text        NOT NULL DEFAULT '',
    token_hash       text        NOT NULL UNIQUE,
    role_ids         uuid[]      NOT NULL DEFAULT '{}',
    invited_by       uuid,
    expires_at       timestamptz NOT NULL,
    accepted_at      timestamptz,
    accepted_user_id uuid        REFERENCES users (id) ON DELETE SET NULL,
    revoked_at       timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT invitations_app_pool_fkey FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id),
    CONSTRAINT invitations_email_not_blank CHECK (btrim(email) <> ''),
    CONSTRAINT invitations_not_both_accepted_and_revoked CHECK (
        NOT (accepted_at IS NOT NULL AND revoked_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX invitations_active_email_app_idx
    ON invitations (app_id, email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;

CREATE INDEX invitations_pool_app_created_idx
    ON invitations (pool_id, app_id, created_at DESC, id DESC);

-- +goose Down

DROP TABLE IF EXISTS invitations;
