-- +goose Up

-- The quota of a tenant is the tenant's, not the service's (ADR 0009, decision 9). The service
-- locks the tenant row and counts before it inserts, which bounds every call that goes through it;
-- a direct INSERT into user_pools or applications — from a bug, a job or a connection with the
-- application role, whose policy lets it write its own tenant — bypassed that check entirely.
--
-- These triggers are the backstop for every writer: they lock the tenant row, count the live rows
-- and refuse the insert past the ceiling with a SQLSTATE of their own (IDQ01), which the store
-- answers as org.ErrTenantQuotaExceeded. The root tenant is exempt, as it is in the service. The
-- count matches CountTenantPools/CountTenantApplications: live rows only, and an application
-- counts through the tenant of its pool whatever the pool's own deletion state.
--
-- A backfill that must exceed a ceiling raises it first (SetTenantQuotas) or runs as the platform
-- role and raises it; the trigger applies to every role on purpose, because the ceiling is a rule
-- of the tenant, not a privilege of the connection.
-- +goose StatementBegin
CREATE FUNCTION user_pools_tenant_quota_guard() RETURNS trigger
    LANGUAGE plpgsql
AS $$
DECLARE
    ceiling integer;
BEGIN
    -- The root tenant is exempt (ADR 0009): its id is seeded by migration 048.
    IF NEW.tenant_id = '00000000-0000-7000-8000-000000000004' THEN
        RETURN NEW;
    END IF;

    SELECT max_pools INTO ceiling FROM tenants WHERE id = NEW.tenant_id FOR UPDATE;
    IF ceiling IS NULL THEN
        -- The foreign key reports the unknown tenant, with its own error.
        RETURN NEW;
    END IF;

    IF (SELECT count(*) FROM user_pools
         WHERE tenant_id = NEW.tenant_id AND deleted_at IS NULL) >= ceiling
    THEN
        RAISE EXCEPTION 'the tenant reached its pool ceiling' USING ERRCODE = 'IDQ01';
    END IF;

    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER user_pools_tenant_quota
    BEFORE INSERT ON user_pools
    FOR EACH ROW EXECUTE FUNCTION user_pools_tenant_quota_guard();

-- +goose StatementBegin
CREATE FUNCTION applications_tenant_quota_guard() RETURNS trigger
    LANGUAGE plpgsql
AS $$
DECLARE
    owner_tenant uuid;
    ceiling      integer;
BEGIN
    SELECT tenant_id INTO owner_tenant FROM user_pools WHERE id = NEW.pool_id;
    IF owner_tenant IS NULL THEN
        -- The foreign key reports the unknown pool, with its own error.
        RETURN NEW;
    END IF;
    IF owner_tenant = '00000000-0000-7000-8000-000000000004' THEN
        RETURN NEW;
    END IF;

    SELECT max_applications INTO ceiling FROM tenants WHERE id = owner_tenant FOR UPDATE;
    IF ceiling IS NULL THEN
        RETURN NEW;
    END IF;

    IF (SELECT count(*) FROM applications a JOIN user_pools p ON p.id = a.pool_id
         WHERE p.tenant_id = owner_tenant AND a.deleted_at IS NULL) >= ceiling
    THEN
        RAISE EXCEPTION 'the tenant reached its application ceiling' USING ERRCODE = 'IDQ01';
    END IF;

    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER applications_tenant_quota
    BEFORE INSERT ON applications
    FOR EACH ROW EXECUTE FUNCTION applications_tenant_quota_guard();

-- +goose Down

DROP TRIGGER applications_tenant_quota ON applications;
DROP FUNCTION applications_tenant_quota_guard();
DROP TRIGGER user_pools_tenant_quota ON user_pools;
DROP FUNCTION user_pools_tenant_quota_guard();
