-- +goose Up

-- External identities: "this user is this subject at that provider". One row
-- per linked provider account; the password and TOTP stay on users (ADR 0002).
-- pool_id is copied from the user, so the same provider subject can sign in
-- separately in two pools; the unique index is scoped to it.
--
-- sealed_tokens holds provider tokens only when a consumer opts in, sealed
-- with auth.SecretBox in the same enc:v1: form as TOTP secrets; NULL means
-- nothing was stored.
CREATE TABLE accounts (
    id             uuid        PRIMARY KEY DEFAULT uuidv7(),
    user_id        uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    pool_id        uuid        NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001'
                               REFERENCES user_pools (id) ON DELETE RESTRICT,
    provider       text        NOT NULL,
    subject        text        NOT NULL,
    email          text        NOT NULL DEFAULT '',
    email_verified boolean     NOT NULL DEFAULT false,
    sealed_tokens  text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz
);

CREATE UNIQUE INDEX accounts_pool_provider_subject_key
    ON accounts (pool_id, provider, subject);

CREATE INDEX accounts_user_id_idx ON accounts (user_id);

-- +goose Down

DROP TABLE IF EXISTS accounts;
