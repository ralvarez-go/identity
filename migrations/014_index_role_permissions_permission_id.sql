-- +goose Up

-- PRIMARY KEY (role_id, permission_id) only serves WHERE role_id = ?.
-- Reverse lookups ("which roles grant permission X") force a seq scan
-- without a leading index on permission_id.

CREATE INDEX role_permissions_permission_id_idx ON role_permissions (permission_id);

-- +goose Down

DROP INDEX role_permissions_permission_id_idx;
