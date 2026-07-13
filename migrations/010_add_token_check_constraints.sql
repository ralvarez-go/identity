-- +goose Up

ALTER TABLE access_tokens
    ADD CONSTRAINT access_tokens_expires_after_created_check CHECK (expires_at > created_at);

ALTER TABLE refresh_tokens
    ADD CONSTRAINT refresh_tokens_expires_after_created_check CHECK (expires_at > created_at);

ALTER TABLE one_time_tokens
    ADD CONSTRAINT one_time_tokens_expires_after_created_check CHECK (expires_at > created_at);

ALTER TABLE webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_sign_count_check CHECK (sign_count >= 0);

-- +goose Down

ALTER TABLE webauthn_credentials DROP CONSTRAINT webauthn_credentials_sign_count_check;
ALTER TABLE one_time_tokens      DROP CONSTRAINT one_time_tokens_expires_after_created_check;
ALTER TABLE refresh_tokens       DROP CONSTRAINT refresh_tokens_expires_after_created_check;
ALTER TABLE access_tokens        DROP CONSTRAINT access_tokens_expires_after_created_check;
