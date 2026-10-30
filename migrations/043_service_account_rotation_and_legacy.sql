-- +goose Up

-- Two things a service account needs besides its secret.
--
-- Rotation overlap: when a secret is rotated and the owner asks to keep the previous one,
-- the old digest also authenticates until previous_secret_until, so a fleet can be
-- re-deployed without a window in which nothing works. Both columns are set together
-- or neither is; rotating again (or rotating without overlap) clears them.
--
-- Legacy client ids: an account created before the pool prefix has a client id with no
-- dot. The prefix command gives it the new id and keeps the old one in legacy_client_id,
-- valid until legacy_until, so its owner can switch over. Both are set together or
-- neither is.
ALTER TABLE service_accounts
    ADD COLUMN previous_secret_hash  text,
    ADD COLUMN previous_secret_until timestamptz,
    ADD COLUMN legacy_client_id      text,
    ADD COLUMN legacy_until          timestamptz,
    ADD CONSTRAINT service_accounts_previous_secret_pair
        CHECK ((previous_secret_hash IS NULL) = (previous_secret_until IS NULL)),
    ADD CONSTRAINT service_accounts_legacy_pair
        CHECK ((legacy_client_id IS NULL) = (legacy_until IS NULL));

CREATE UNIQUE INDEX service_accounts_legacy_client_id_key
    ON service_accounts (legacy_client_id) WHERE legacy_client_id IS NOT NULL;

-- +goose Down

DROP INDEX service_accounts_legacy_client_id_key;
ALTER TABLE service_accounts
    DROP CONSTRAINT service_accounts_legacy_pair,
    DROP CONSTRAINT service_accounts_previous_secret_pair,
    DROP COLUMN legacy_until,
    DROP COLUMN legacy_client_id,
    DROP COLUMN previous_secret_until,
    DROP COLUMN previous_secret_hash;
