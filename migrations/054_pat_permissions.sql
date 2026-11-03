-- +goose Up

-- permission scopes: the permission codes a personal access token is limited to. Empty means the
-- token may do whatever its owner's roles allow, which is the behavior of every token issued before
-- this column existed. The codes narrow the owner's permissions; they never grant one the owner does
-- not hold, and creation checks that (identity.CreatePATWithPermissions). No index: the list travels
-- with the row and is never filtered on.
ALTER TABLE personal_access_tokens
    ADD COLUMN permissions text[] NOT NULL DEFAULT '{}';

-- +goose Down

ALTER TABLE personal_access_tokens
    DROP COLUMN IF EXISTS permissions;
