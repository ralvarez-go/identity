-- +goose Up

-- The pool and application codes follow the shape the Go side enforces (org.codePattern): 1-63
-- characters of a-z, 0-9 and '-', without a leading or trailing '-'. Migration 052 added the
-- counterpart on tenants.code; these two columns were left out because their rows predate the Go
-- validation. The audit migrate/audit/code_shape.sql came back empty on every deployment that has
-- the pools model (this library's home lab and dev, the app's prod and dev, 2026-10-30), which is the
-- condition the design set before the constraint could be added.
--
-- A deployment that still holds a code of another shape fails this migration with a check
-- violation instead of carrying a constraint the data does not meet: run the audit first, rename
-- what it lists, and apply this afterwards.
--
-- A deleted application keeps its code with ':<id>' appended, so deleting the same code twice stays
-- unique (DeleteApplication writes both columns in one UPDATE); the suffix is stripped with the
-- application's own id before the shape is checked, which is exactly what the audit does. A deleted
-- pool keeps its code unchanged, so it needs no branch.

ALTER TABLE user_pools
    ADD CONSTRAINT user_pools_code_shape
        CHECK (code ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$');

ALTER TABLE applications
    ADD CONSTRAINT applications_code_shape
        CHECK (
            (CASE
                 WHEN deleted_at IS NOT NULL
                     THEN regexp_replace(code, ':' || id::text || '$', '')
                 ELSE code
             END) ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
        );

-- +goose Down

ALTER TABLE applications DROP CONSTRAINT applications_code_shape;
ALTER TABLE user_pools DROP CONSTRAINT user_pools_code_shape;
