-- +goose Up

-- The tokens, codes and credentials that belong to a user now carry their pool,
-- copied from the user's row and pinned to it by a composite foreign key, as the
-- personal access tokens do since 035. The policy on each table becomes one
-- equality instead of a probe of users, and the lookup on every authenticated
-- request stops paying that probe.
--
-- Four of the six tables had no foreign key to users at all (only the credential
-- and the trusted device did), so this also makes an orphan row impossible. The
-- migrations refuse to run if one exists; an orphan has to be cleaned up first.
ALTER TABLE access_tokens ADD COLUMN pool_id uuid;
UPDATE access_tokens t SET pool_id = u.pool_id FROM users u WHERE u.id = t.user_id;
ALTER TABLE access_tokens ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE access_tokens
    ADD CONSTRAINT access_tokens_user_pool_fkey
    FOREIGN KEY (user_id, pool_id) REFERENCES users (id, pool_id) ON DELETE RESTRICT;

ALTER TABLE refresh_tokens ADD COLUMN pool_id uuid;
UPDATE refresh_tokens t SET pool_id = u.pool_id FROM users u WHERE u.id = t.user_id;
ALTER TABLE refresh_tokens ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE refresh_tokens
    ADD CONSTRAINT refresh_tokens_user_pool_fkey
    FOREIGN KEY (user_id, pool_id) REFERENCES users (id, pool_id) ON DELETE RESTRICT;

ALTER TABLE one_time_tokens ADD COLUMN pool_id uuid;
UPDATE one_time_tokens t SET pool_id = u.pool_id FROM users u WHERE u.id = t.user_id;
ALTER TABLE one_time_tokens ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE one_time_tokens
    ADD CONSTRAINT one_time_tokens_user_pool_fkey
    FOREIGN KEY (user_id, pool_id) REFERENCES users (id, pool_id) ON DELETE RESTRICT;

ALTER TABLE backup_codes ADD COLUMN pool_id uuid;
UPDATE backup_codes t SET pool_id = u.pool_id FROM users u WHERE u.id = t.user_id;
ALTER TABLE backup_codes ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE backup_codes
    ADD CONSTRAINT backup_codes_user_pool_fkey
    FOREIGN KEY (user_id, pool_id) REFERENCES users (id, pool_id) ON DELETE RESTRICT;

ALTER TABLE webauthn_credentials ADD COLUMN pool_id uuid;
UPDATE webauthn_credentials t SET pool_id = u.pool_id FROM users u WHERE u.id = t.user_id;
ALTER TABLE webauthn_credentials ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_user_pool_fkey
    FOREIGN KEY (user_id, pool_id) REFERENCES users (id, pool_id) ON DELETE RESTRICT;

ALTER TABLE trusted_devices ADD COLUMN pool_id uuid;
UPDATE trusted_devices t SET pool_id = u.pool_id FROM users u WHERE u.id = t.user_id;
ALTER TABLE trusted_devices ALTER COLUMN pool_id SET NOT NULL;
ALTER TABLE trusted_devices
    ADD CONSTRAINT trusted_devices_user_pool_fkey
    FOREIGN KEY (user_id, pool_id) REFERENCES users (id, pool_id) ON DELETE CASCADE;

-- +goose Down

ALTER TABLE trusted_devices
    DROP CONSTRAINT trusted_devices_user_pool_fkey, DROP COLUMN pool_id;
ALTER TABLE webauthn_credentials
    DROP CONSTRAINT webauthn_credentials_user_pool_fkey, DROP COLUMN pool_id;
ALTER TABLE backup_codes
    DROP CONSTRAINT backup_codes_user_pool_fkey, DROP COLUMN pool_id;
ALTER TABLE one_time_tokens
    DROP CONSTRAINT one_time_tokens_user_pool_fkey, DROP COLUMN pool_id;
ALTER TABLE refresh_tokens
    DROP CONSTRAINT refresh_tokens_user_pool_fkey, DROP COLUMN pool_id;
ALTER TABLE access_tokens
    DROP CONSTRAINT access_tokens_user_pool_fkey, DROP COLUMN pool_id;
