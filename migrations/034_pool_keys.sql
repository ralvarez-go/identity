-- +goose Up

-- The parents whose pool the child rows copy (migrations 035-037) need (id, pool_id)
-- to be unique, so a composite foreign key can pin the copy: a row can never name
-- a pool its user or application is not in.
ALTER TABLE users ADD CONSTRAINT users_id_pool_key UNIQUE (id, pool_id);
ALTER TABLE applications ADD CONSTRAINT applications_id_pool_key UNIQUE (id, pool_id);

-- +goose Down

ALTER TABLE applications DROP CONSTRAINT applications_id_pool_key;
ALTER TABLE users DROP CONSTRAINT users_id_pool_key;
