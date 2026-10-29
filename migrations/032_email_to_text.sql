-- +goose Up

-- The address is stored in its canonical form (trimmed, NFC, punycode, lower
-- case) by every entry point, so citext's case-insensitive comparison adds
-- nothing for new writes. It costs something: citext's equality function is not
-- LEAKPROOF, and with row-level security on, Postgres will not use an index for
-- a condition on a column whose operator is not leakproof, so the lookup by
-- email scanned the pool's users (5.8 ms against 41 µs at 20,000 users).
--
-- The unique index on (pool_id, email) already forbids two live rows that
-- differ only by case, so lower-casing what is stored cannot collide. Deleted
-- rows hold '' or a placeholder. 033 keeps the column lower case for writers
-- that do not canonicalize.
UPDATE users
   SET email         = lower(email),
       pending_email = lower(pending_email)
 WHERE email <> lower(email)
    OR pending_email <> lower(pending_email);

ALTER TABLE users
    ALTER COLUMN email         TYPE text USING email::text,
    ALTER COLUMN pending_email TYPE text USING pending_email::text;

-- +goose Down

ALTER TABLE users
    ALTER COLUMN email         TYPE citext USING email::citext,
    ALTER COLUMN pending_email TYPE citext USING pending_email::citext;
