-- +goose Up

-- The seeded, protected administration application is the root application: "root" names
-- what is seeded and cannot be deleted (RootTenant, RootPool, the root application),
-- while "system" is reserved for what may be done (system permissions). Only the column
-- name changes; the default and every row stay as they were.
ALTER TABLE applications RENAME COLUMN is_system TO is_root;

-- +goose Down

ALTER TABLE applications RENAME COLUMN is_root TO is_system;
