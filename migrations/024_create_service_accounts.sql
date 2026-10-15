-- +goose Up

-- A service account is a non-human caller that authenticates with a client id
-- and secret (OAuth2 client_credentials) and receives a short-lived access token
-- whose audience is its application. Only a SHA-256 digest of the secret is
-- stored; the secret is shown once at creation or rotation.
CREATE TABLE service_accounts (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    client_id    text        NOT NULL UNIQUE,
    name         text        NOT NULL,
    app_id       uuid        NOT NULL REFERENCES applications (id) ON DELETE RESTRICT,
    secret_hash  text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at   timestamptz,
    CONSTRAINT service_accounts_name_not_blank CHECK (btrim(name) <> '')
);

CREATE INDEX service_accounts_app_id_idx ON service_accounts (app_id);

-- +goose Down

DROP TABLE service_accounts;
