-- +goose Up

-- Multi-pool hardening, phase 1 (ADR 0008).
--
-- Every credential row now records the application that issued it and whether
-- the pool allows that credential to be used from another application of the
-- same pool. The pool owns the policy; an application can only close it with
-- applications.isolated. Widening a pool setting is an approval flow, so the
-- pending requests live here too.

-- Pool policy names. The defaults keep a single-pool deployment on today's
-- behavior: a session and a PAT are application-scoped unless the pool opens
-- them, and only the platform can allow sharing at all.
ALTER TABLE user_pools
    ADD COLUMN session_scope  text    NOT NULL DEFAULT 'application'
        CHECK (session_scope IN ('application', 'pool')),
    ADD COLUMN pat_scope_max  text    NOT NULL DEFAULT 'application'
        CHECK (pat_scope_max IN ('application', 'pool')),
    ADD COLUMN allow_shared   boolean NOT NULL DEFAULT false;

ALTER TABLE applications ADD COLUMN isolated boolean NOT NULL DEFAULT false;

-- A pool with live credentials and no live application cannot be backfilled:
-- there is no application to bind them to and no host that could have issued
-- them. Fail with a message the operator can act on instead of inventing one.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM access_tokens t
         WHERE NOT EXISTS (
             SELECT 1 FROM applications a
              WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL)
        UNION ALL
        SELECT 1 FROM refresh_tokens t
         WHERE NOT EXISTS (
             SELECT 1 FROM applications a
              WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL)
        UNION ALL
        SELECT 1 FROM one_time_tokens t
         WHERE NOT EXISTS (
             SELECT 1 FROM applications a
              WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL)
        UNION ALL
        SELECT 1 FROM trusted_devices t
         WHERE NOT EXISTS (
             SELECT 1 FROM applications a
              WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL)
        UNION ALL
        SELECT 1 FROM personal_access_tokens t
         WHERE NOT EXISTS (
             SELECT 1 FROM applications a
              WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL)
    ) THEN
        RAISE EXCEPTION
            'identity 040: a pool with live credentials has no live application; create one before migrating';
    END IF;
END $$;
-- +goose StatementEnd

-- access_tokens
ALTER TABLE access_tokens
    ADD COLUMN app_id uuid,
    ADD COLUMN shared boolean NOT NULL DEFAULT false;
UPDATE access_tokens t
   SET app_id = a.id
  FROM applications a
 WHERE a.pool_id = t.pool_id
   AND a.deleted_at IS NULL
   AND (SELECT count(*) FROM applications a2
         WHERE a2.pool_id = t.pool_id AND a2.deleted_at IS NULL) = 1;
UPDATE access_tokens SET revoked_at = now() WHERE app_id IS NULL AND revoked_at IS NULL;
UPDATE access_tokens t
   SET app_id = (SELECT a.id FROM applications a
                  WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL
                  ORDER BY a.created_at, a.id LIMIT 1)
 WHERE t.app_id IS NULL;
ALTER TABLE access_tokens ALTER COLUMN app_id SET NOT NULL;
ALTER TABLE access_tokens
    ADD CONSTRAINT access_tokens_app_pool_fkey
    FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id) ON DELETE RESTRICT;
CREATE INDEX access_tokens_app_idx ON access_tokens (app_id) WHERE revoked_at IS NULL;

-- refresh_tokens
ALTER TABLE refresh_tokens
    ADD COLUMN app_id uuid,
    ADD COLUMN shared boolean NOT NULL DEFAULT false;
UPDATE refresh_tokens t
   SET app_id = a.id
  FROM applications a
 WHERE a.pool_id = t.pool_id
   AND a.deleted_at IS NULL
   AND (SELECT count(*) FROM applications a2
         WHERE a2.pool_id = t.pool_id AND a2.deleted_at IS NULL) = 1;
UPDATE refresh_tokens SET revoked_at = now() WHERE app_id IS NULL AND revoked_at IS NULL;
UPDATE refresh_tokens t
   SET app_id = (SELECT a.id FROM applications a
                  WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL
                  ORDER BY a.created_at, a.id LIMIT 1)
 WHERE t.app_id IS NULL;
ALTER TABLE refresh_tokens ALTER COLUMN app_id SET NOT NULL;
ALTER TABLE refresh_tokens
    ADD CONSTRAINT refresh_tokens_app_pool_fkey
    FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id) ON DELETE RESTRICT;
CREATE INDEX refresh_tokens_app_idx ON refresh_tokens (app_id) WHERE revoked_at IS NULL;

-- one_time_tokens: a used token is the invalid one; no separate revoked column.
ALTER TABLE one_time_tokens
    ADD COLUMN app_id uuid,
    ADD COLUMN shared boolean NOT NULL DEFAULT false;
UPDATE one_time_tokens t
   SET app_id = a.id
  FROM applications a
 WHERE a.pool_id = t.pool_id
   AND a.deleted_at IS NULL
   AND (SELECT count(*) FROM applications a2
         WHERE a2.pool_id = t.pool_id AND a2.deleted_at IS NULL) = 1;
UPDATE one_time_tokens SET used_at = now() WHERE app_id IS NULL AND used_at IS NULL;
UPDATE one_time_tokens t
   SET app_id = (SELECT a.id FROM applications a
                  WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL
                  ORDER BY a.created_at, a.id LIMIT 1)
 WHERE t.app_id IS NULL;
ALTER TABLE one_time_tokens ALTER COLUMN app_id SET NOT NULL;
ALTER TABLE one_time_tokens
    ADD CONSTRAINT one_time_tokens_app_pool_fkey
    FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id) ON DELETE RESTRICT;

-- trusted_devices: expiry is the invalidation, as the store already prunes it.
ALTER TABLE trusted_devices
    ADD COLUMN app_id uuid,
    ADD COLUMN shared boolean NOT NULL DEFAULT false;
UPDATE trusted_devices t
   SET app_id = a.id
  FROM applications a
 WHERE a.pool_id = t.pool_id
   AND a.deleted_at IS NULL
   AND (SELECT count(*) FROM applications a2
         WHERE a2.pool_id = t.pool_id AND a2.deleted_at IS NULL) = 1;
UPDATE trusted_devices SET expires_at = now() WHERE app_id IS NULL AND expires_at > now();
UPDATE trusted_devices t
   SET app_id = (SELECT a.id FROM applications a
                  WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL
                  ORDER BY a.created_at, a.id LIMIT 1)
 WHERE t.app_id IS NULL;
ALTER TABLE trusted_devices ALTER COLUMN app_id SET NOT NULL;
ALTER TABLE trusted_devices
    ADD CONSTRAINT trusted_devices_app_pool_fkey
    FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id) ON DELETE RESTRICT;

-- personal_access_tokens
ALTER TABLE personal_access_tokens
    ADD COLUMN app_id uuid,
    ADD COLUMN shared boolean NOT NULL DEFAULT false;
UPDATE personal_access_tokens t
   SET app_id = a.id
  FROM applications a
 WHERE a.pool_id = t.pool_id
   AND a.deleted_at IS NULL
   AND (SELECT count(*) FROM applications a2
         WHERE a2.pool_id = t.pool_id AND a2.deleted_at IS NULL) = 1;
UPDATE personal_access_tokens SET revoked_at = now() WHERE app_id IS NULL AND revoked_at IS NULL;
UPDATE personal_access_tokens t
   SET app_id = (SELECT a.id FROM applications a
                  WHERE a.pool_id = t.pool_id AND a.deleted_at IS NULL
                  ORDER BY a.created_at, a.id LIMIT 1)
 WHERE t.app_id IS NULL;
ALTER TABLE personal_access_tokens ALTER COLUMN app_id SET NOT NULL;
ALTER TABLE personal_access_tokens
    ADD CONSTRAINT personal_access_tokens_app_pool_fkey
    FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id) ON DELETE RESTRICT;
CREATE INDEX personal_access_tokens_app_idx ON personal_access_tokens (app_id) WHERE revoked_at IS NULL;

-- Widening approvals (S10). A pool setting change that widens (session_scope
-- application -> pool, pat_scope_max application -> pool, or clearing
-- applications.isolated) becomes a pending request when the platform requires
-- more than one approver. The request snapshots the required count, and a vote
-- is one row per administrator, so the database enforces one vote each.
CREATE TABLE pool_setting_approvals (
    id                 uuid        PRIMARY KEY DEFAULT uuidv7(),
    pool_id            uuid        NOT NULL REFERENCES user_pools (id) ON DELETE RESTRICT,
    operation          text        NOT NULL
        CHECK (operation IN ('session_scope', 'pat_scope_max', 'application_isolated')),
    target_id          uuid        REFERENCES applications (id) ON DELETE RESTRICT,
    from_value         text        NOT NULL,
    to_value           text        NOT NULL,
    requested_by       uuid        NOT NULL,
    required_approvals integer     NOT NULL CHECK (required_approvals >= 1),
    status             text        NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    created_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz NOT NULL,
    decided_at         timestamptz,
    CONSTRAINT pool_setting_approvals_id_pool_key UNIQUE (id, pool_id),
    CONSTRAINT pool_setting_approvals_target_check
        CHECK ((operation = 'application_isolated') = (target_id IS NOT NULL))
);

CREATE INDEX pool_setting_approvals_pool_status_idx
    ON pool_setting_approvals (pool_id, status, created_at);
CREATE INDEX pool_setting_approvals_pending_expiry_idx
    ON pool_setting_approvals (expires_at) WHERE status = 'pending';

CREATE TABLE pool_setting_approval_votes (
    approval_id uuid        NOT NULL,
    pool_id     uuid        NOT NULL,
    actor_id    uuid        NOT NULL,
    decision    text        NOT NULL CHECK (decision IN ('approve', 'reject')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (approval_id, actor_id),
    CONSTRAINT pool_setting_approval_votes_approval_pool_fkey
        FOREIGN KEY (approval_id, pool_id)
        REFERENCES pool_setting_approvals (id, pool_id) ON DELETE CASCADE
);

CREATE INDEX pool_setting_approval_votes_pool_idx
    ON pool_setting_approval_votes (pool_id, approval_id);

-- +goose Down

DROP TABLE pool_setting_approval_votes;
DROP TABLE pool_setting_approvals;

ALTER TABLE personal_access_tokens
    DROP CONSTRAINT personal_access_tokens_app_pool_fkey,
    DROP COLUMN app_id,
    DROP COLUMN shared;

ALTER TABLE trusted_devices
    DROP CONSTRAINT trusted_devices_app_pool_fkey,
    DROP COLUMN app_id,
    DROP COLUMN shared;

ALTER TABLE one_time_tokens
    DROP CONSTRAINT one_time_tokens_app_pool_fkey,
    DROP COLUMN app_id,
    DROP COLUMN shared;

ALTER TABLE refresh_tokens
    DROP CONSTRAINT refresh_tokens_app_pool_fkey,
    DROP COLUMN app_id,
    DROP COLUMN shared;

ALTER TABLE access_tokens
    DROP CONSTRAINT access_tokens_app_pool_fkey,
    DROP COLUMN app_id,
    DROP COLUMN shared;

ALTER TABLE applications DROP COLUMN isolated;

ALTER TABLE user_pools
    DROP COLUMN allow_shared,
    DROP COLUMN pat_scope_max,
    DROP COLUMN session_scope;
