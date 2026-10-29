-- +goose Up

-- A service account now carries its pool, copied from its application and pinned
-- to it, for the same reason as the personal access token above.
ALTER TABLE service_accounts ADD COLUMN pool_id uuid;
UPDATE service_accounts s SET pool_id = a.pool_id FROM applications a WHERE a.id = s.app_id;
ALTER TABLE service_accounts ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE service_accounts
    ADD CONSTRAINT service_accounts_app_pool_fkey
    FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id) ON DELETE RESTRICT;

-- +goose Down

ALTER TABLE service_accounts
    DROP CONSTRAINT service_accounts_app_pool_fkey,
    DROP COLUMN pool_id;
