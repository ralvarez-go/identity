-- +goose Up

CREATE TABLE webauthn_credentials (
    id               text        PRIMARY KEY,
    user_id          uuid        NOT NULL,
    public_key       bytea       NOT NULL,
    attestation_type text        NOT NULL DEFAULT '',
    transports       text        NOT NULL DEFAULT '',
    sign_count       bigint      NOT NULL DEFAULT 0,
    created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX webauthn_credentials_user_idx ON webauthn_credentials (user_id);

-- +goose Down
DROP TABLE IF EXISTS webauthn_credentials;
