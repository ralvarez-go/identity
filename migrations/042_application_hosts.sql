-- +goose Up

-- The host → application map lives in the database instead of a file each
-- deployment keeps. A host is unique across every pool, because the edge resolves
-- it before it knows the pool. The row copies its application's pool and is pinned
-- to it by a composite foreign key, so a host can never name one pool's application
-- under another's pool_id.
--
-- The host is stored the way the host map normalizes it: lower case, a bare name
-- with no scheme, path, port or wildcard.
CREATE TABLE application_hosts (
    host       text        PRIMARY KEY
               CHECK (host <> '' AND host = lower(host) AND host !~ '[/?#*:[:space:]]' AND right(host, 1) <> '.'),
    app_id     uuid        NOT NULL,
    pool_id    uuid        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT application_hosts_app_pool_fkey
        FOREIGN KEY (app_id, pool_id) REFERENCES applications (id, pool_id) ON DELETE RESTRICT
);

CREATE INDEX application_hosts_app_id_idx ON application_hosts (app_id);

-- +goose Down

DROP TABLE application_hosts;
