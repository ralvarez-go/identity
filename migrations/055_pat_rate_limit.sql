-- +goose Up

-- rate_limit_per_minute is the token's own budget, spent by AuthenticatePAT through the limiter the
-- deployment supplies. Zero means no budget, which is what every token issued before this column
-- existed has. A budget is a property of the token, not of its owner: two tokens of one user are
-- throttled separately.
ALTER TABLE personal_access_tokens
    ADD COLUMN rate_limit_per_minute integer NOT NULL DEFAULT 0;

-- +goose Down

ALTER TABLE personal_access_tokens
    DROP COLUMN IF EXISTS rate_limit_per_minute;
