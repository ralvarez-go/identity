-- +goose Up

-- A pool can be suspended: the users of a suspended pool cannot sign in or refresh, and the
-- platform cuts the credentials the pool already holds. The suspension is a timestamp and a
-- reason, set together or not at all, so a live pool has neither. Suspending a pool again
-- replaces the reason and keeps the first time. A later tenant suspension is "suspend every
-- pool of the tenant" (ADR 0009).
ALTER TABLE user_pools
    ADD COLUMN suspended_at     timestamptz,
    ADD COLUMN suspended_reason text,
    ADD CONSTRAINT user_pools_suspension_pair
        CHECK ((suspended_at IS NULL) = (suspended_reason IS NULL));

-- +goose Down

ALTER TABLE user_pools
    DROP CONSTRAINT user_pools_suspension_pair,
    DROP COLUMN suspended_reason,
    DROP COLUMN suspended_at;
