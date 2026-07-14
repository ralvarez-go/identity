-- +goose Up

-- These FK columns (added in 008_add_missing_user_fkeys.sql) have never had
-- a covering index, so lookups and FK-check scans on them fall back to a
-- seq scan.

CREATE INDEX user_roles_granted_by_idx      ON user_roles (granted_by);
CREATE INDEX refresh_tokens_rotated_from_id_idx ON refresh_tokens (rotated_from_id);
CREATE INDEX one_time_tokens_user_idx       ON one_time_tokens (user_id);
CREATE INDEX roles_deleted_by_idx           ON roles (deleted_by);

-- +goose Down

DROP INDEX roles_deleted_by_idx;
DROP INDEX one_time_tokens_user_idx;
DROP INDEX refresh_tokens_rotated_from_id_idx;
DROP INDEX user_roles_granted_by_idx;
