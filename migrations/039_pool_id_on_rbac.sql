-- +goose Up

-- The RBAC tables carry their pool too, copied from their application and pinned
-- to it: roles and permissions by (app_id, pool_id), a role-permission pair to
-- both ends, and a role assignment to the role and the user. Without the last
-- two, nothing in the schema stopped a role of one application being paired with
-- another application's permission, or granted to a user of another pool; only
-- the policy refused it, and only for a tenant connection. user_roles had no
-- foreign key to users at all.
ALTER TABLE roles ADD COLUMN pool_id uuid;
UPDATE roles r SET pool_id = a.pool_id FROM applications a WHERE a.id = r.app_id;
ALTER TABLE roles ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE roles
    ADD CONSTRAINT roles_app_pool_fkey FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id);

ALTER TABLE permissions ADD COLUMN pool_id uuid;
UPDATE permissions p SET pool_id = a.pool_id FROM applications a WHERE a.id = p.app_id;
ALTER TABLE permissions ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE permissions
    ADD CONSTRAINT permissions_app_pool_fkey FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id);

ALTER TABLE roles ADD CONSTRAINT roles_id_pool_key UNIQUE (id, pool_id);
ALTER TABLE permissions ADD CONSTRAINT permissions_id_pool_key UNIQUE (id, pool_id);

ALTER TABLE role_permissions ADD COLUMN pool_id uuid;
UPDATE role_permissions rp SET pool_id = r.pool_id FROM roles r WHERE r.id = rp.role_id;
ALTER TABLE role_permissions ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE role_permissions
    ADD CONSTRAINT role_permissions_role_pool_fkey FOREIGN KEY (role_id, pool_id) REFERENCES roles (id, pool_id),
    ADD CONSTRAINT role_permissions_permission_pool_fkey
        FOREIGN KEY (permission_id, pool_id) REFERENCES permissions (id, pool_id);

ALTER TABLE user_roles ADD COLUMN pool_id uuid;
UPDATE user_roles ur SET pool_id = r.pool_id FROM roles r WHERE r.id = ur.role_id;
ALTER TABLE user_roles ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE user_roles
    ADD CONSTRAINT user_roles_user_pool_fkey FOREIGN KEY (user_id, pool_id) REFERENCES users (id, pool_id),
    ADD CONSTRAINT user_roles_role_pool_fkey FOREIGN KEY (role_id, pool_id) REFERENCES roles (id, pool_id);

-- +goose Down

ALTER TABLE user_roles
    DROP CONSTRAINT user_roles_role_pool_fkey,
    DROP CONSTRAINT user_roles_user_pool_fkey,
    DROP COLUMN pool_id;
ALTER TABLE role_permissions
    DROP CONSTRAINT role_permissions_permission_pool_fkey,
    DROP CONSTRAINT role_permissions_role_pool_fkey,
    DROP COLUMN pool_id;
ALTER TABLE permissions
    DROP CONSTRAINT permissions_id_pool_key,
    DROP CONSTRAINT permissions_app_pool_fkey,
    DROP COLUMN pool_id;
ALTER TABLE roles
    DROP CONSTRAINT roles_id_pool_key,
    DROP CONSTRAINT roles_app_pool_fkey,
    DROP COLUMN pool_id;
