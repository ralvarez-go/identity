-- +goose Up

-- These user_id / granted_by / deleted_by columns were never declared as
-- foreign keys, so referential integrity with users(id) was only an app-code
-- promise. Enforce it at the DB level. RESTRICT matches this schema's
-- soft-delete pattern: users are never hard-deleted in normal operation, so
-- this only fires as a safety net.

ALTER TABLE user_roles
    ADD CONSTRAINT user_roles_user_id_fkey     FOREIGN KEY (user_id)     REFERENCES users (id) ON DELETE RESTRICT,
    ADD CONSTRAINT user_roles_granted_by_fkey  FOREIGN KEY (granted_by) REFERENCES users (id) ON DELETE RESTRICT;

ALTER TABLE access_tokens
    ADD CONSTRAINT access_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT;

ALTER TABLE refresh_tokens
    ADD CONSTRAINT refresh_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT;

ALTER TABLE one_time_tokens
    ADD CONSTRAINT one_time_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT;

ALTER TABLE backup_codes
    ADD CONSTRAINT backup_codes_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT;

ALTER TABLE webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT;

ALTER TABLE roles
    ADD CONSTRAINT roles_deleted_by_fkey FOREIGN KEY (deleted_by) REFERENCES users (id) ON DELETE RESTRICT;

-- +goose Down

ALTER TABLE roles              DROP CONSTRAINT roles_deleted_by_fkey;
ALTER TABLE webauthn_credentials DROP CONSTRAINT webauthn_credentials_user_id_fkey;
ALTER TABLE backup_codes       DROP CONSTRAINT backup_codes_user_id_fkey;
ALTER TABLE one_time_tokens    DROP CONSTRAINT one_time_tokens_user_id_fkey;
ALTER TABLE refresh_tokens     DROP CONSTRAINT refresh_tokens_user_id_fkey;
ALTER TABLE access_tokens      DROP CONSTRAINT access_tokens_user_id_fkey;
ALTER TABLE user_roles
    DROP CONSTRAINT user_roles_granted_by_fkey,
    DROP CONSTRAINT user_roles_user_id_fkey;
