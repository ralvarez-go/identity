-- Whether a table exists in the current schema; an installed schema area is
-- detected by its goose version table.
SELECT to_regclass(quote_ident(current_schema()) || '.' || quote_ident($1::text)) IS NOT NULL;
