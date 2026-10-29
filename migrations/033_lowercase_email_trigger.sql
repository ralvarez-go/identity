-- +goose Up

-- With the column back to text, nothing in the database folds case any more. A
-- writer that does not canonicalize (the library's own entry points do; a
-- consumer's mirror or importer may not) would otherwise create 'Ana@x.io'
-- beside 'ana@x.io'. This trigger lowers the address on the way in, so the
-- stored form is always lower case and the unique index keeps refusing the
-- duplicate with the same unique violation citext gave. A lookup written as
-- plain SQL must now pass the address in lower case.
-- +goose StatementBegin
CREATE FUNCTION users_lowercase_email() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    NEW.email         := lower(NEW.email);
    NEW.pending_email := lower(NEW.pending_email);
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER users_lowercase_email
    BEFORE INSERT OR UPDATE OF email, pending_email ON users
    FOR EACH ROW EXECUTE FUNCTION users_lowercase_email();

-- +goose Down

DROP TRIGGER users_lowercase_email ON users;
DROP FUNCTION users_lowercase_email();
