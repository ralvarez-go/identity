-- +goose Up

CREATE TYPE user_status AS ENUM ('pending', 'active', 'suspended', 'deleted');
CREATE TYPE ott_kind    AS ENUM ('email_verification', 'password_reset', 'email_change');

ALTER TABLE users
    ALTER COLUMN status TYPE user_status USING status::user_status,
    ALTER COLUMN status SET DEFAULT 'pending';

ALTER TABLE one_time_tokens
    ALTER COLUMN kind TYPE ott_kind USING kind::ott_kind;

-- +goose Down

ALTER TABLE one_time_tokens
    ALTER COLUMN kind TYPE text USING kind::text;

ALTER TABLE users
    ALTER COLUMN status TYPE text   USING status::text,
    ALTER COLUMN status SET DEFAULT 'pending';

DROP TYPE ott_kind;
DROP TYPE user_status;
