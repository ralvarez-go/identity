-- +goose Up

-- Roles and permissions (RBAC)

CREATE TABLE roles (
    id          uuid        PRIMARY KEY,
    code        text        NOT NULL,
    name        text        NOT NULL,
    description text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    deleted_at  timestamptz,
    deleted_by  uuid
);

CREATE UNIQUE INDEX roles_code_active_idx ON roles (code) WHERE deleted_at IS NULL;

CREATE TABLE permissions (
    id          uuid PRIMARY KEY,
    code        text NOT NULL UNIQUE,
    description text
);

CREATE TABLE user_roles (
    user_id    uuid        NOT NULL,
    role_id    uuid        NOT NULL REFERENCES roles (id),
    granted_by uuid        NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX user_roles_user_idx ON user_roles (user_id);

CREATE TABLE role_permissions (
    role_id       uuid NOT NULL REFERENCES roles (id),
    permission_id uuid NOT NULL REFERENCES permissions (id),
    PRIMARY KEY (role_id, permission_id)
);

-- Token stores

CREATE TABLE access_tokens (
    id         uuid        PRIMARY KEY,
    user_id    uuid        NOT NULL,
    hash       text        NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX access_tokens_user_idx ON access_tokens (user_id);

CREATE TABLE refresh_tokens (
    id              uuid        PRIMARY KEY,
    user_id         uuid        NOT NULL,
    rotated_from_id uuid        REFERENCES refresh_tokens (id),
    hash            text        NOT NULL UNIQUE,
    user_agent      text        NOT NULL DEFAULT '',
    ip              text        NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    revoked_at      timestamptz
);

CREATE INDEX refresh_tokens_user_idx ON refresh_tokens (user_id);
CREATE INDEX refresh_tokens_hash_idx ON refresh_tokens (hash);

CREATE TABLE one_time_tokens (
    id         uuid        PRIMARY KEY,
    user_id    uuid        NOT NULL,
    kind       text        NOT NULL,
    hash       text        NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX one_time_tokens_hash_kind_idx ON one_time_tokens (hash, kind);

CREATE TABLE backup_codes (
    id         uuid        PRIMARY KEY,
    user_id    uuid        NOT NULL,
    hash       text        NOT NULL,
    used_at    timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, hash)
);

CREATE INDEX backup_codes_user_idx ON backup_codes (user_id);

-- +goose Down
DROP TABLE IF EXISTS backup_codes;
DROP TABLE IF EXISTS one_time_tokens;
DROP TABLE IF EXISTS refresh_tokens;
DROP TABLE IF EXISTS access_tokens;
DROP TABLE IF EXISTS role_permissions;
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS permissions;
DROP TABLE IF EXISTS roles;
