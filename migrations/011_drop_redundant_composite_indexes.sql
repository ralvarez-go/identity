-- +goose Up

-- Both indexes duplicate the leading column of an existing composite
-- key/constraint on the same table, so single-column lookups on user_id
-- already use that composite index without needing a dedicated one.

DROP INDEX user_roles_user_idx;      -- redundant with PRIMARY KEY (user_id, role_id)
DROP INDEX backup_codes_user_idx;    -- redundant with UNIQUE (user_id, hash)

-- +goose Down

CREATE INDEX user_roles_user_idx ON user_roles (user_id);
CREATE INDEX backup_codes_user_idx ON backup_codes (user_id);
