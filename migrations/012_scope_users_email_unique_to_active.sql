-- +goose Up

-- The column-level UNIQUE on email is global, so a soft-deleted user's email
-- stays reserved forever and can never be reused by a new signup. Every other
-- soft-deleted table in this schema (roles) scopes uniqueness to active rows
-- via a partial index; do the same here. users_email_idx becomes fully
-- redundant once this partial unique index exists, since it covers the same
-- (email) WHERE deleted_at IS NULL lookups.

ALTER TABLE users DROP CONSTRAINT users_email_key;
DROP INDEX users_email_idx;

CREATE UNIQUE INDEX users_email_active_key ON users (email) WHERE deleted_at IS NULL;

-- +goose Down

DROP INDEX users_email_active_key;

CREATE INDEX users_email_idx ON users (email) WHERE deleted_at IS NULL;
ALTER TABLE users ADD CONSTRAINT users_email_key UNIQUE (email);
