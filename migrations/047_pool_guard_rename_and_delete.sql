-- +goose Up

-- Migration 046 reserved the suspension and the sharing ceiling of a pool for the platform role.
-- The same hole exists for the name and the soft delete: the user_pools policy lets a role write
-- its own pool's row, so an application role could rename or delete the pool it serves. The
-- guard now also refuses a change to name, deleted_at or deleted_by unless the connecting role
-- is a superuser or has BYPASSRLS. Rewriting the same value is still allowed.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION user_pools_platform_columns_guard() RETURNS trigger
    LANGUAGE plpgsql
AS $$
BEGIN
    IF (NEW.suspended_at     IS DISTINCT FROM OLD.suspended_at
        OR NEW.suspended_reason IS DISTINCT FROM OLD.suspended_reason
        OR NEW.allow_shared     IS DISTINCT FROM OLD.allow_shared
        OR NEW.name             IS DISTINCT FROM OLD.name
        OR NEW.deleted_at       IS DISTINCT FROM OLD.deleted_at
        OR NEW.deleted_by       IS DISTINCT FROM OLD.deleted_by)
       AND NOT EXISTS (
           SELECT 1 FROM pg_roles
            WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
       )
    THEN
        RAISE EXCEPTION 'only a superuser or a role with BYPASSRLS may change the name, the deletion, the suspension or allow_shared of a pool'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose Down

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION user_pools_platform_columns_guard() RETURNS trigger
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
