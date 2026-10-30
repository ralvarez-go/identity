-- +goose Up

-- Three holes migration 051 left open, all of them about a row that the model says is final
-- (ADR 0009, R1; ADR 0008):
--
-- 1. Deletion is final. Every table soft-deletes (`deleted_at`/`deleted_by`) and every uniqueness
--    index counts live rows only, so a direct `UPDATE ... SET deleted_at = NULL` silently revived a
--    pool whose code another pool may already own, a tenant whose pools were deleted with it, or an
--    application whose code was tombstoned with `:id` at delete time. There is no restore use case in
--    the library, and none is planned: a row that comes back is a row the model no longer describes.
--    The trigger refuses the resurrection of any of the three, to every role; the platform repairs by
--    creating a new row, not by reviving the old one.
-- +goose StatementBegin
CREATE FUNCTION refuse_resurrection() RETURNS trigger
    LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.deleted_at IS NOT NULL AND NEW.deleted_at IS NULL THEN
        RAISE EXCEPTION 'a deleted % cannot be restored; its deletion is final', TG_TABLE_NAME
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER user_pools_no_resurrection
    BEFORE UPDATE OF deleted_at ON user_pools
    FOR EACH ROW EXECUTE FUNCTION refuse_resurrection();
CREATE TRIGGER tenants_no_resurrection
    BEFORE UPDATE OF deleted_at ON tenants
    FOR EACH ROW EXECUTE FUNCTION refuse_resurrection();
CREATE TRIGGER applications_no_resurrection
    BEFORE UPDATE OF deleted_at ON applications
    FOR EACH ROW EXECUTE FUNCTION refuse_resurrection();

-- 2. A tenant code has the shape of the codes derived from it. The Go side already refuses one that
--    is not 1-55 characters of a-z, 0-9 and '-', but a direct INSERT did not, and a longer code made
--    `<code>-default` pass the 63 characters a pool code allows. Tenants only exist since 048 and
--    every one of them was created through the API, so there should be no historical row to fix; if
--    there is, the migration names it instead of failing on the constraint's generic message.
-- +goose StatementBegin
DO $$
DECLARE
    offenders text;
BEGIN
    SELECT string_agg(quote_literal(code), ', ') INTO offenders
      FROM tenants
     WHERE code !~ '^[a-z0-9]([a-z0-9-]{0,53}[a-z0-9])?$';
    IF offenders IS NOT NULL THEN
        RAISE EXCEPTION
            'tenants whose code is not 1-55 characters of a-z, 0-9 and "-": %; rename them before applying 052',
            offenders;
    END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE tenants
    ADD CONSTRAINT tenants_code_shape
    CHECK (code ~ '^[a-z0-9]([a-z0-9-]{0,53}[a-z0-9])?$');

-- 3. An application's tenant is its pool's, so moving it to a pool of another tenant would move its
--    audience and every credential minted for it across the tenant boundary. R1 forbids the same
--    move for a pool; this is the application half. A move inside the tenant keeps working, which is
--    what a single-pool deployment's RepointApplication does. An unknown target pool falls through
--    to the foreign key, which reports it as before.
-- +goose StatementBegin
CREATE FUNCTION applications_pool_tenant_guard() RETURNS trigger
    LANGUAGE plpgsql
AS $$
DECLARE
    old_tenant uuid;
    new_tenant uuid;
BEGIN
    IF NEW.pool_id IS NOT DISTINCT FROM OLD.pool_id THEN
        RETURN NEW;
    END IF;

    SELECT tenant_id INTO old_tenant FROM user_pools WHERE id = OLD.pool_id;
    SELECT tenant_id INTO new_tenant FROM user_pools WHERE id = NEW.pool_id;
    IF old_tenant IS NULL OR new_tenant IS NULL THEN
        RETURN NEW;
    END IF;
    IF old_tenant <> new_tenant THEN
        RAISE EXCEPTION 'an application cannot move to a pool of another tenant; create a new application instead'
            USING ERRCODE = 'IDT01';
    END IF;

    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER applications_pool_tenant
    BEFORE UPDATE OF pool_id ON applications
    FOR EACH ROW EXECUTE FUNCTION applications_pool_tenant_guard();

-- +goose Down

DROP TRIGGER applications_pool_tenant ON applications;
DROP FUNCTION applications_pool_tenant_guard();
DROP TRIGGER applications_no_resurrection ON applications;
DROP TRIGGER tenants_no_resurrection ON tenants;
DROP TRIGGER user_pools_no_resurrection ON user_pools;
DROP FUNCTION refuse_resurrection();
ALTER TABLE tenants DROP CONSTRAINT tenants_code_shape;
