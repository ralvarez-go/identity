-- +goose Up

-- PG 18 ships uuidv7() natively; giving each id column this default lets the
-- database generate sortable UUIDs on any insert path that omits id, instead
-- of relying solely on application code (uuid.NewV7() in Go).

ALTER TABLE users             ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE roles             ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE permissions       ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE access_tokens     ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE refresh_tokens    ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE one_time_tokens   ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE backup_codes      ALTER COLUMN id SET DEFAULT uuidv7();

-- +goose Down

ALTER TABLE users             ALTER COLUMN id DROP DEFAULT;
ALTER TABLE roles             ALTER COLUMN id DROP DEFAULT;
ALTER TABLE permissions       ALTER COLUMN id DROP DEFAULT;
ALTER TABLE access_tokens     ALTER COLUMN id DROP DEFAULT;
ALTER TABLE refresh_tokens    ALTER COLUMN id DROP DEFAULT;
ALTER TABLE one_time_tokens   ALTER COLUMN id DROP DEFAULT;
ALTER TABLE backup_codes      ALTER COLUMN id DROP DEFAULT;
