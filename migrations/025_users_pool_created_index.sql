-- +goose Up

-- ListUsers pages one pool's live users newest first: WHERE pool_id = $1 AND
-- deleted_at IS NULL AND (created_at, id) < (...) ORDER BY created_at DESC,
-- id DESC. With only users_pool_id_idx the planner read every row of the pool
-- and sorted it for each page (63 ms for a 100k-user pool, growing with the
-- pool); this index returns the page already in order and stops at the limit.
-- users_pool_id_idx stays: it is the foreign-key index and also covers
-- soft-deleted rows.
CREATE INDEX users_pool_created_idx
    ON users (pool_id, created_at DESC, id DESC) WHERE deleted_at IS NULL;

-- +goose Down

DROP INDEX users_pool_created_idx;
