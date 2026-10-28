-- +goose Up

-- Why and until when an account is suspended. suspended_at is set exactly when
-- the account carries the details; a suspension made without them (the plain
-- SuspendAccount) leaves all four NULL, as every existing row is. A NULL
-- suspended_until is an open-ended suspension. An elapsed suspended_until is
-- honored lazily: the next sign-in or refresh of the account reactivates it.
ALTER TABLE users
    ADD COLUMN suspended_at     timestamptz,
    ADD COLUMN suspended_until  timestamptz,
    ADD COLUMN suspended_reason text,
    ADD COLUMN suspended_by     text;

-- +goose Down

ALTER TABLE users
    DROP COLUMN suspended_by,
    DROP COLUMN suspended_reason,
    DROP COLUMN suspended_until,
    DROP COLUMN suspended_at;
