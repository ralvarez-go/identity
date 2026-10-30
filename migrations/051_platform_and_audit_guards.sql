-- +goose Up

-- The three guards the tenant layer was still missing. They close the last places where a column
-- that belongs to the platform, or a row that is history, could be changed by a connection that
-- does not.
--
-- 1. applications.is_root marks the seeded, protected root application (ADR 0009). CreateApplication
--    took the flag from its caller and nothing stopped a direct UPDATE, so any tenant could make its
--    own application root — and then delete it, which the store only refuses for the flag. Only a
--    superuser or a BYPASSRLS role may change the flag, in either direction, and a root application
--    must live in a pool of the root tenant (a stray one would confuse the 048 backfill rule and the
--    operator's model). Rewriting the same value is always allowed.
-- +goose StatementBegin
CREATE FUNCTION applications_root_guard() RETURNS trigger
    LANGUAGE plpgsql
AS $$
DECLARE
    platform     boolean;
    flag_changed boolean;
    owner_tenant uuid;
BEGIN
    IF TG_OP = 'INSERT' THEN
        flag_changed := NEW.is_root;
    ELSE
        flag_changed := NEW.is_root IS DISTINCT FROM OLD.is_root;
    END IF;

    IF flag_changed THEN
        SELECT EXISTS (
            SELECT 1 FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
        ) INTO platform;
        IF NOT platform THEN
            RAISE EXCEPTION 'only a superuser or a role with BYPASSRLS may mark an application as root'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    END IF;

    IF NOT NEW.is_root THEN
        RETURN NEW;
    END IF;

    SELECT tenant_id INTO owner_tenant FROM user_pools WHERE id = NEW.pool_id;
    IF owner_tenant IS NULL THEN
        -- The foreign key reports the unknown pool, with its own error.
        RETURN NEW;
    END IF;
    IF owner_tenant <> '00000000-0000-7000-8000-000000000004' THEN
        RAISE EXCEPTION 'a root application must live in a pool of the root tenant'
            USING ERRCODE = 'IDR01';
    END IF;

    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER applications_root
    BEFORE INSERT OR UPDATE ON applications
    FOR EACH ROW EXECUTE FUNCTION applications_root_guard();

-- 2. The audit trail is append-only (ADR 0009: a tenant sees what changed what it may do). The
--    roles.AuditAppendOnly grants are opt-in; this trigger is always on, so a deployment that skips
--    them still cannot have its history rewritten. The platform keeps UPDATE and DELETE for pruning
--    and TRUNCATE for retention; every other role is refused. TRUNCATE needs a statement trigger,
--    because it fires no row trigger.
-- +goose StatementBegin
CREATE FUNCTION audit_events_append_only_guard() RETURNS trigger
    LANGUAGE plpgsql
AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
    ) THEN
        CASE TG_OP
            WHEN 'UPDATE' THEN RETURN NEW;
            WHEN 'DELETE' THEN RETURN OLD;
            ELSE RETURN NULL;
        END CASE;
    END IF;

    RAISE EXCEPTION 'the audit trail is append-only: only a superuser or a role with BYPASSRLS may change it'
        USING ERRCODE = 'insufficient_privilege';
END
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_events_append_only
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_append_only_guard();

CREATE TRIGGER audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only_guard();

-- 3. A suspension carries its reason. Migration 045 already ties suspended_at to suspended_reason;
--    this refuses a reason that is only whitespace, which the service trims but a direct write does
--    not have to.
ALTER TABLE user_pools
    ADD CONSTRAINT user_pools_suspension_reason_not_blank
    CHECK (suspended_reason IS NULL OR btrim(suspended_reason) <> '');

-- +goose Down

ALTER TABLE user_pools DROP CONSTRAINT user_pools_suspension_reason_not_blank;
DROP TRIGGER audit_events_no_truncate ON audit_events;
DROP TRIGGER audit_events_append_only ON audit_events;
DROP FUNCTION audit_events_append_only_guard();
DROP TRIGGER applications_root ON applications;
DROP FUNCTION applications_root_guard();
