-- +goose Up

-- The tenant: the customer that owns pools and applications (ADR 0009). It sits above the pool
-- (tenant -> pool -> application); credentials, tokens and the per-instance auth.Config do not
-- change. A tenant always exists: this migration seeds the default tenant, which adopts what
-- existed before (the historical default pool and every pool of the customer), and the root
-- tenant of the operators, which adopts the pool that holds a root application.
--
-- A tenant names two pools: admin_pool_id, where its administrators sign in, and
-- default_pool_id, where its end users go unless a call names another. Both are NULL only while
-- the tenant is being created: one transaction inserts the tenant, inserts its pools and sets
-- the two columns. A composite foreign key pins each of them to a pool of the same tenant.
CREATE TABLE tenants (
    id               uuid        PRIMARY KEY DEFAULT uuidv7(),
    code             text        NOT NULL,
    name             text        NOT NULL,
    admin_pool_id    uuid,
    default_pool_id  uuid,
    max_pools        integer     NOT NULL DEFAULT 100  CHECK (max_pools >= 2),
    max_applications integer     NOT NULL DEFAULT 1000 CHECK (max_applications >= 1),
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    deleted_at       timestamptz,
    deleted_by       uuid,
    CONSTRAINT tenants_name_not_blank CHECK (btrim(name) <> '')
);

CREATE UNIQUE INDEX tenants_code_active_idx ON tenants (code) WHERE deleted_at IS NULL;

-- The two tenants every instance has. Their ids are well known, like the default pool's.
INSERT INTO tenants (id, code, name) VALUES
    ('00000000-0000-7000-8000-000000000003', 'default', 'Default'),
    ('00000000-0000-7000-8000-000000000004', 'root', 'Root');

-- A root application in the default pool would make the same pool both the customer's and the
-- operators'; refuse instead of guessing.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM applications
         WHERE is_root AND deleted_at IS NULL
           AND pool_id = '00000000-0000-7000-8000-000000000001'
    ) THEN
        RAISE EXCEPTION
            'the default pool holds a root application; move the root application to a pool of its own before applying 048 (ADR 0009)';
    END IF;
END $$;
-- +goose StatementEnd

ALTER TABLE user_pools ADD COLUMN tenant_id uuid;

-- A pool that holds a live root application belongs to the root tenant; every other pool,
-- deleted ones included, to the default tenant. This is the only time a pool's tenant is
-- assigned by anything but its creation.
UPDATE user_pools p
   SET tenant_id = CASE
       WHEN EXISTS (
           SELECT 1 FROM applications a
            WHERE a.pool_id = p.id AND a.is_root AND a.deleted_at IS NULL
       ) THEN '00000000-0000-7000-8000-000000000004'::uuid
       ELSE '00000000-0000-7000-8000-000000000003'::uuid
   END;

-- New code that does not name a tenant keeps working in the default tenant, as inserts that do
-- not name a pool do (migration 021).
ALTER TABLE user_pools
    ALTER COLUMN tenant_id SET NOT NULL,
    ALTER COLUMN tenant_id SET DEFAULT '00000000-0000-7000-8000-000000000003',
    ADD CONSTRAINT user_pools_tenant_fkey
        FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE RESTRICT,
    ADD CONSTRAINT user_pools_id_tenant_key UNIQUE (id, tenant_id);
CREATE INDEX user_pools_tenant_id_idx ON user_pools (tenant_id);

-- The default tenant: the historical default pool is both of its pools (its administrators
-- already live there).
UPDATE tenants
   SET admin_pool_id = '00000000-0000-7000-8000-000000000001',
       default_pool_id = '00000000-0000-7000-8000-000000000001'
 WHERE id = '00000000-0000-7000-8000-000000000003';

-- The root tenant: the pool that holds the root application, if any. Without one, both stay
-- NULL until EnsureRoot seeds the root pool.
UPDATE tenants t
   SET admin_pool_id = r.id, default_pool_id = r.id
  FROM (SELECT p.id FROM user_pools p
         WHERE p.tenant_id = '00000000-0000-7000-8000-000000000004' AND p.deleted_at IS NULL
         ORDER BY p.id LIMIT 1) r
 WHERE t.id = '00000000-0000-7000-8000-000000000004';

ALTER TABLE tenants
    ADD CONSTRAINT tenants_admin_pool_fkey
        FOREIGN KEY (admin_pool_id, id) REFERENCES user_pools (id, tenant_id) ON DELETE RESTRICT,
    ADD CONSTRAINT tenants_default_pool_fkey
        FOREIGN KEY (default_pool_id, id) REFERENCES user_pools (id, tenant_id) ON DELETE RESTRICT;

-- The guard of migrations 046 and 047, now tenant-aware (ADR 0009, decisions 6 and 13):
--  * tenant_id never changes, for anybody (a pool is moved by creating a new one);
--  * the suspension and allow_shared stay reserved to a superuser or a BYPASSRLS role;
--  * the name and the deletion may also be changed by a connection whose tenant setting
--    (app.tenant_id) is the pool's tenant: a tenant administrator manages the pools of their
--    own tenant through the service's application role, never through a connection of their own.
-- Rewriting the same value is always allowed.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION user_pools_platform_columns_guard() RETURNS trigger
    LANGUAGE plpgsql
AS $$
DECLARE
    platform boolean;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        RAISE EXCEPTION 'the tenant of a pool never changes; create a new pool instead'
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = current_user AND (rolsuper OR rolbypassrls)
    ) INTO platform;

    IF platform THEN
        RETURN NEW;
    END IF;

    IF NEW.suspended_at        IS DISTINCT FROM OLD.suspended_at
       OR NEW.suspended_reason IS DISTINCT FROM OLD.suspended_reason
       OR NEW.allow_shared     IS DISTINCT FROM OLD.allow_shared
    THEN
        RAISE EXCEPTION 'only a superuser or a role with BYPASSRLS may change the suspension or allow_shared of a pool'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    IF (NEW.name           IS DISTINCT FROM OLD.name
        OR NEW.deleted_at  IS DISTINCT FROM OLD.deleted_at
        OR NEW.deleted_by  IS DISTINCT FROM OLD.deleted_by)
       AND OLD.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
    THEN
        RAISE EXCEPTION 'only a superuser, a role with BYPASSRLS or the pool''s own tenant may rename or delete a pool'
            USING ERRCODE = 'insufficient_privilege';
    END IF;

    RETURN NEW;
END
$$;
-- +goose StatementEnd

-- +goose Down

-- Back to the guard of migration 047.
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

ALTER TABLE tenants
    DROP CONSTRAINT tenants_default_pool_fkey,
    DROP CONSTRAINT tenants_admin_pool_fkey;
DROP INDEX user_pools_tenant_id_idx;
ALTER TABLE user_pools
    DROP CONSTRAINT user_pools_id_tenant_key,
    DROP CONSTRAINT user_pools_tenant_fkey,
    DROP COLUMN tenant_id;
DROP TABLE tenants;
