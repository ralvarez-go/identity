-- +goose Up

-- Some columns of user_pools belong to the platform, not to the pool: the suspension (migration
-- 045) and the sharing ceiling allow_shared (migration 040). The row-level-security policy of
-- user_pools lets a role write its own pool's row, so the policy alone cannot keep a pool from
-- resuming itself or opening its own ceiling. This trigger refuses a CHANGE to those columns
-- unless the connecting role is a superuser or has BYPASSRLS, which is the platform role the
-- documentation already requires for them. Rewriting the same value is allowed, so the pool
-- settings an application role owns (session_scope, pat_scope_max) can still be updated by
-- statements that carry the ceiling along unchanged.
-- +goose StatementBegin
CREATE FUNCTION user_pools_platform_columns_guard() RETURNS trigger
    LANGUAGE plpgsql
AS $$
BEGIN
    IF (NEW.suspended_at     IS DISTINCT FROM OLD.suspended_at
        OR NEW.suspended_reason IS DISTINCT FROM OLD.suspended_reason
        OR NEW.allow_shared     IS DISTINCT FROM OLD.allow_shared)
       AND NOT EXISTS (
           SELECT 1 FROM pg_roles
            WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
       )
    THEN
        RAISE EXCEPTION 'only a superuser or a role with BYPASSRLS may change suspended_at, suspended_reason or allow_shared of a pool'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER user_pools_platform_columns
    BEFORE UPDATE ON user_pools
    FOR EACH ROW EXECUTE FUNCTION user_pools_platform_columns_guard();

-- +goose Down

DROP TRIGGER user_pools_platform_columns ON user_pools;
DROP FUNCTION user_pools_platform_columns_guard();
