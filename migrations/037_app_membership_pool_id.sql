-- +goose Up

-- A membership now carries its pool, copied from its application and pinned to
-- both parents, so a row can never join a user of one pool to an application of
-- another.
ALTER TABLE app_memberships ADD COLUMN pool_id uuid;
UPDATE app_memberships m SET pool_id = a.pool_id FROM applications a WHERE a.id = m.app_id;
ALTER TABLE app_memberships ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE app_memberships
    ADD CONSTRAINT app_memberships_user_pool_fkey
    FOREIGN KEY (user_id, pool_id) REFERENCES users (id, pool_id) ON DELETE RESTRICT,
    ADD CONSTRAINT app_memberships_app_pool_fkey
    FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id) ON DELETE RESTRICT;

-- +goose Down

ALTER TABLE app_memberships
    DROP CONSTRAINT app_memberships_app_pool_fkey,
    DROP CONSTRAINT app_memberships_user_pool_fkey,
    DROP COLUMN pool_id;
