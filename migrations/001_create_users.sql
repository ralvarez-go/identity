-- +goose Up
CREATE TABLE users (
    id            uuid         PRIMARY KEY,
    email         text         NOT NULL UNIQUE,
    name          text         NOT NULL DEFAULT '',
    password_hash text         NOT NULL,
    totp_secret   text         NOT NULL DEFAULT '',
    totp_enabled  boolean      NOT NULL DEFAULT false,
    status        text         NOT NULL DEFAULT 'pending',
    pending_email text,
    created_at    timestamptz  NOT NULL DEFAULT now(),
    updated_at    timestamptz  NOT NULL DEFAULT now(),
    deleted_at    timestamptz
);

CREATE INDEX users_email_idx  ON users (email)  WHERE deleted_at IS NULL;
CREATE INDEX users_status_idx ON users (status) WHERE deleted_at IS NULL;

-- +goose Down
DROP TABLE IF EXISTS users;
