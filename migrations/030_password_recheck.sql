-- +goose Up

-- The background breach re-check (identity.WithPasswordRecheck). A login whose
-- password has not been checked for a while is checked against the configured
-- policy off the request path; a hit sets must_change_password so the
-- application can ask for a new one, and password_rechecked_at records the last
-- check of any outcome, so a clean password is not looked up on every login.
-- Both columns are cleared whenever the password is replaced.
ALTER TABLE users
    ADD COLUMN must_change_password  boolean NOT NULL DEFAULT false,
    ADD COLUMN password_rechecked_at timestamptz;

-- +goose Down

ALTER TABLE users
    DROP COLUMN password_rechecked_at,
    DROP COLUMN must_change_password;
