-- +goose Up

-- A user pool is a set of users that share credentials and an email namespace.
-- A user belongs to exactly one pool; email is unique within a pool, not
-- globally. Applications select a pool (migration 022).
--
-- Every existing deployment keeps working unchanged: all current users are
-- backfilled into one default pool whose well-known id is also the column
-- default, so inserts that do not name a pool still succeed.
CREATE TABLE user_pools (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    code       text        NOT NULL,
    name       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz,
    deleted_by uuid
);

CREATE UNIQUE INDEX user_pools_code_active_idx ON user_pools (code) WHERE deleted_at IS NULL;

INSERT INTO user_pools (id, code, name)
VALUES ('00000000-0000-7000-8000-000000000001', 'default', 'Default');

ALTER TABLE users ADD COLUMN pool_id uuid REFERENCES user_pools (id) ON DELETE RESTRICT;
UPDATE users SET pool_id = '00000000-0000-7000-8000-000000000001' WHERE pool_id IS NULL;
ALTER TABLE users ALTER COLUMN pool_id SET DEFAULT '00000000-0000-7000-8000-000000000001';
ALTER TABLE users ALTER COLUMN pool_id SET NOT NULL;

CREATE INDEX users_pool_id_idx ON users (pool_id);

-- Email uniqueness moves from global to per-pool (live rows only, as before).
DROP INDEX users_email_active_key;
CREATE UNIQUE INDEX users_pool_email_active_key ON users (pool_id, email) WHERE deleted_at IS NULL;

-- +goose Down

DROP INDEX users_pool_email_active_key;
CREATE UNIQUE INDEX users_email_active_key ON users (email) WHERE deleted_at IS NULL;
DROP INDEX users_pool_id_idx;
ALTER TABLE users DROP COLUMN pool_id;
DROP TABLE user_pools;
