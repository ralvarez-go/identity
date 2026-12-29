-- +goose Up

-- An application is an OIDC client: a budgeting app, a booking app, a shop. Its code is
-- the token audience. Each application selects exactly one pool; a pool can
-- serve many applications. There is no mandatory global pool.
CREATE TABLE applications (
    id                 uuid        PRIMARY KEY DEFAULT uuidv7(),
    code               text        NOT NULL,
    name               text        NOT NULL,
    description        text,
    pool_id            uuid        NOT NULL REFERENCES user_pools (id) ON DELETE RESTRICT,
    require_membership boolean     NOT NULL DEFAULT false,
    is_system          boolean     NOT NULL DEFAULT false,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    deleted_at         timestamptz,
    deleted_by         uuid
);

CREATE UNIQUE INDEX applications_code_active_idx ON applications (code) WHERE deleted_at IS NULL;
CREATE INDEX applications_pool_id_idx ON applications (pool_id);

-- The default application owns every pre-existing role and permission and is
-- what an unqualified call resolves to, so single-application consumers see no
-- change.
INSERT INTO applications (id, code, name, pool_id)
VALUES ('00000000-0000-7000-8000-000000000002', 'default', 'Default',
        '00000000-0000-7000-8000-000000000001');

-- Pool membership does not imply application access when the application is
-- invite-only (require_membership). A member with no role is still a member.
CREATE TABLE app_memberships (
    user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    app_id     uuid        NOT NULL REFERENCES applications (id) ON DELETE RESTRICT,
    status     text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    granted_by uuid        NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, app_id)
);

CREATE INDEX app_memberships_app_idx ON app_memberships (app_id);

-- +goose Down

DROP TABLE app_memberships;
DROP TABLE applications;
