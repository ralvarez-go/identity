-- +goose Up

-- Seed the default roles so EnsureAdmin (and consumers using the built-in role
-- codes) work out of the box. Without this, GetRoleByCode('admin') returns
-- ErrRoleNotFound on a fresh database. Idempotent via NOT EXISTS so re-running
-- (or running after a role was created manually) is a no-op.

INSERT INTO roles (id, code, name, description)
SELECT gen_random_uuid(), 'admin', 'Administrator', 'Full system administration access'
WHERE NOT EXISTS (SELECT 1 FROM roles WHERE code = 'admin' AND deleted_at IS NULL);

INSERT INTO roles (id, code, name, description)
SELECT gen_random_uuid(), 'member', 'Member', 'Standard member access'
WHERE NOT EXISTS (SELECT 1 FROM roles WHERE code = 'member' AND deleted_at IS NULL);

-- +goose Down

DELETE FROM roles WHERE code IN ('admin', 'member');
