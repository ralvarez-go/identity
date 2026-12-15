-- +goose Up
CREATE TABLE IF NOT EXISTS oauth_resources (
    resource       text        PRIMARY KEY,
    application_id text        NOT NULL,
    allowed_scopes text[]      NOT NULL DEFAULT '{}',
    cimd_enabled   boolean     NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id          text        PRIMARY KEY,
    application_id     text        NOT NULL,
    name               text        NOT NULL,
    client_secret_hash text        NOT NULL DEFAULT '',
    redirect_uris      text[]      NOT NULL DEFAULT '{}',
    allowed_resources  text[]      NOT NULL DEFAULT '{}',
    allowed_scopes     text[]      NOT NULL DEFAULT '{}',
    created_at         timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
    code_hash             text        PRIMARY KEY,
    client_id             text        NOT NULL,
    application_id        text        NOT NULL,
    user_id               text        NOT NULL,
    redirect_uri          text        NOT NULL,
    resource              text        NOT NULL,
    scopes                text[]      NOT NULL DEFAULT '{}',
    code_challenge        text        NOT NULL,
    code_challenge_method text        NOT NULL,
    auth_time             timestamptz NOT NULL,
    expires_at            timestamptz NOT NULL,
    used_at               timestamptz
);

CREATE INDEX IF NOT EXISTS oauth_authorization_codes_expires_idx ON oauth_authorization_codes (expires_at);

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    token_hash     text        PRIMARY KEY,
    family_id      text        NOT NULL,
    client_id      text        NOT NULL,
    application_id text        NOT NULL,
    user_id        text        NOT NULL,
    resource       text        NOT NULL,
    scopes         text[]      NOT NULL DEFAULT '{}',
    auth_time      timestamptz NOT NULL,
    expires_at     timestamptz NOT NULL,
    revoked_at     timestamptz
);

CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_family_idx ON oauth_refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_expires_idx ON oauth_refresh_tokens (expires_at);

CREATE TABLE IF NOT EXISTS oauth_consents (
    user_id        text        NOT NULL,
    client_id      text        NOT NULL,
    application_id text        NOT NULL,
    scopes         text[]      NOT NULL DEFAULT '{}',
    granted_at     timestamptz NOT NULL,
    PRIMARY KEY (user_id, client_id, application_id)
);

-- +goose Down
DROP TABLE oauth_consents;
DROP TABLE oauth_refresh_tokens;
DROP TABLE oauth_authorization_codes;
DROP TABLE oauth_clients;
DROP TABLE oauth_resources;
