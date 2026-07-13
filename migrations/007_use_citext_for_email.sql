-- +goose Up

-- citext makes email comparisons and the unique constraint case-insensitive
-- at the DB layer, closing the gap where 'Foo@x.com' and 'foo@x.com' could
-- otherwise collide in the app but not in a WHERE email = $1 lookup.

CREATE EXTENSION IF NOT EXISTS citext;

ALTER TABLE users
    ALTER COLUMN email         TYPE citext USING email::citext,
    ALTER COLUMN pending_email TYPE citext USING pending_email::citext;

-- +goose Down

ALTER TABLE users
    ALTER COLUMN email         TYPE text USING email::text,
    ALTER COLUMN pending_email TYPE text USING pending_email::text;

DROP EXTENSION IF EXISTS citext;
