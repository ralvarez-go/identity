-- +goose NO TRANSACTION

-- +goose Up

-- The email sign-in flows (B3) issue two one-time-token kinds that the original
-- enum did not know: a magic link and a short email code. The memory stores
-- already accepted them; Postgres rejected the insert with SQLSTATE 22P02.
--
-- NO TRANSACTION: ALTER TYPE ... ADD VALUE cannot share a transaction with the
-- statements that would use the value, and keeping the two statements
-- independent makes the migration safe on every supported Postgres.
ALTER TYPE ott_kind ADD VALUE IF NOT EXISTS 'magic_link';
ALTER TYPE ott_kind ADD VALUE IF NOT EXISTS 'email_code';

-- +goose Down

-- Postgres cannot remove an enum value. Rebuild the type only when no row uses
-- the two values this migration added; otherwise fail with an actionable error
-- instead of orphaning the rows.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM one_time_tokens
         WHERE kind IN ('magic_link', 'email_code')
    ) THEN
        RAISE EXCEPTION
            'ott_kind still has magic_link/email_code rows; delete or convert them before rolling back 041';
    END IF;
END $$;
-- +goose StatementEnd

ALTER TYPE ott_kind RENAME TO ott_kind_old;

CREATE TYPE ott_kind AS ENUM ('email_verification', 'password_reset', 'email_change');

ALTER TABLE one_time_tokens
    ALTER COLUMN kind DROP DEFAULT,
    ALTER COLUMN kind TYPE ott_kind USING kind::text::ott_kind,
    ALTER COLUMN kind SET DEFAULT 'email_verification'::ott_kind;

DROP TYPE ott_kind_old;
