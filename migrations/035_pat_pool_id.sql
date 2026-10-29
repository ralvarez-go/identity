-- +goose Up

-- A personal access token now carries its pool, so the store filters with an
-- equality instead of asking the user's row, and the in-memory adapter can
-- mirror it. The composite foreign key pins the copy to the user's pool.
ALTER TABLE personal_access_tokens ADD COLUMN pool_id uuid;
UPDATE personal_access_tokens p SET pool_id = u.pool_id FROM users u WHERE u.id = p.user_id;
ALTER TABLE personal_access_tokens ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE personal_access_tokens
    ADD CONSTRAINT personal_access_tokens_user_pool_fkey
    FOREIGN KEY (user_id, pool_id) REFERENCES users (id, pool_id) ON DELETE RESTRICT;

-- +goose Down

ALTER TABLE personal_access_tokens
    DROP CONSTRAINT personal_access_tokens_user_pool_fkey,
    DROP COLUMN pool_id;
