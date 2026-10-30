-- +goose Up

-- The ceilings, the code, the deletion and the two pools a tenant names belong to the platform, not
-- to the tenant (ADR 0009, decision 13). The tenants policy lets a connection whose tenant setting
-- (app.tenant_id) is the row's update it, so the policy alone cannot keep a tenant from opening its
-- own ceiling; migration 046 did the same for the columns of user_pools that belong to the
-- platform, and this is its counterpart on tenants.
--
-- The name stays writable for the tenant's own row: the catalog grants tenant:update for renaming
-- the tenant. Rewriting the same value is always allowed, and a superuser or a role with BYPASSRLS
-- keeps the row. A future stored counter (pool_count, application_count) is added to the protected
-- list here, with the exemption for the trigger that maintains it (pg_trigger_depth() > 0).
-- +goose StatementBegin
CREATE FUNCTION tenants_platform_columns_guard() RETURNS trigger
    LANGUAGE plpgsql
AS $$
DECLARE
    platform boolean;
BEGIN
    SELECT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
    ) INTO platform;

    IF platform THEN
        RETURN NEW;
    END IF;

    IF NEW.id                IS DISTINCT FROM OLD.id
       OR NEW.max_pools       IS DISTINCT FROM OLD.max_pools
       OR NEW.max_applications IS DISTINCT FROM OLD.max_applications
       OR NEW.code             IS DISTINCT FROM OLD.code
       OR NEW.deleted_at       IS DISTINCT FROM OLD.deleted_at
       OR NEW.deleted_by       IS DISTINCT FROM OLD.deleted_by
       OR NEW.admin_pool_id    IS DISTINCT FROM OLD.admin_pool_id
       OR NEW.default_pool_id  IS DISTINCT FROM OLD.default_pool_id
    THEN
        RAISE EXCEPTION 'only a superuser or a role with BYPASSRLS may change the identity, the ceilings, the code, the deletion or the pools of a tenant'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER tenants_platform_columns
    BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION tenants_platform_columns_guard();

-- +goose Down

DROP TRIGGER tenants_platform_columns ON tenants;
DROP FUNCTION tenants_platform_columns_guard();
