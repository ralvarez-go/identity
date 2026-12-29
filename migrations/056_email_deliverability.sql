-- +goose Up
-- Email deliverability state updated when the sending app reports a permanent bounce
-- or spam complaint (a consumer backlog item). Kept separate from email_verified so
-- an address can remain historically verified while blocked from outbound mail.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS email_deliverable      boolean     NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS email_bounce_reason    text        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS email_undeliverable_at timestamptz;

-- +goose Down
ALTER TABLE users
    DROP COLUMN IF EXISTS email_undeliverable_at,
    DROP COLUMN IF EXISTS email_bounce_reason,
    DROP COLUMN IF EXISTS email_deliverable;
