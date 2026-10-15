-- +goose Up

-- Roles and permissions belong to an application, so two applications can both
-- declare "admin" without colliding and a role held in one is not authority in
-- another. user_roles and role_permissions need no change: a role knows its
-- application, so an assignment is scoped by composition.
--
-- Existing rows are backfilled to the default application, and the column
-- default keeps unqualified inserts working.
ALTER TABLE roles       ADD COLUMN app_id uuid REFERENCES applications (id) ON DELETE RESTRICT;
ALTER TABLE permissions ADD COLUMN app_id uuid REFERENCES applications (id) ON DELETE RESTRICT;

UPDATE roles       SET app_id = '00000000-0000-7000-8000-000000000002' WHERE app_id IS NULL;
UPDATE permissions SET app_id = '00000000-0000-7000-8000-000000000002' WHERE app_id IS NULL;

ALTER TABLE roles       ALTER COLUMN app_id SET DEFAULT '00000000-0000-7000-8000-000000000002';
ALTER TABLE permissions ALTER COLUMN app_id SET DEFAULT '00000000-0000-7000-8000-000000000002';
ALTER TABLE roles       ALTER COLUMN app_id SET NOT NULL;
ALTER TABLE permissions ALTER COLUMN app_id SET NOT NULL;

CREATE INDEX roles_app_id_idx       ON roles (app_id);
CREATE INDEX permissions_app_id_idx ON permissions (app_id);

-- Uniqueness moves from global to per-application.
DROP INDEX roles_code_active_idx;
CREATE UNIQUE INDEX roles_app_code_active_idx ON roles (app_id, code) WHERE deleted_at IS NULL;

ALTER TABLE permissions DROP CONSTRAINT permissions_code_key;
CREATE UNIQUE INDEX permissions_app_code_key ON permissions (app_id, code);

-- +goose Down

DROP INDEX permissions_app_code_key;
ALTER TABLE permissions ADD CONSTRAINT permissions_code_key UNIQUE (code);
DROP INDEX roles_app_code_active_idx;
CREATE UNIQUE INDEX roles_code_active_idx ON roles (code) WHERE deleted_at IS NULL;
DROP INDEX permissions_app_id_idx;
DROP INDEX roles_app_id_idx;
ALTER TABLE permissions DROP COLUMN app_id;
ALTER TABLE roles DROP COLUMN app_id;
