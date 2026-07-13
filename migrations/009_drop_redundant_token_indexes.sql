-- +goose Up

-- refresh_tokens.hash and one_time_tokens.hash already carry a UNIQUE
-- constraint (and therefore an implicit unique btree index). The extra
-- indexes below duplicated that index, adding write overhead with no
-- query benefit: a unique index on hash alone already serves lookups that
-- also filter by kind, since hash uniquely identifies at most one row.

DROP INDEX refresh_tokens_hash_idx;
DROP INDEX one_time_tokens_hash_kind_idx;

-- +goose Down

CREATE INDEX refresh_tokens_hash_idx ON refresh_tokens (hash);
CREATE INDEX one_time_tokens_hash_kind_idx ON one_time_tokens (hash, kind);
