-- +goose Up

-- Failed-credential counters behind auth.AttemptLimiter for deployments that
-- have Postgres but no Valkey. One row per key, with a fixed window that starts
-- at the first failure, the same semantics as the Valkey throttle.
--
-- key_hash is the SHA-256 of the key (a login email, a user id for second-factor
-- attempts), so the table does not list the addresses someone tried. window_start
-- is set by the database clock, so replicas with skewed clocks agree.
CREATE TABLE auth_attempts (
    key_hash     bytea       PRIMARY KEY,
    attempts     integer     NOT NULL CHECK (attempts > 0),
    window_start timestamptz NOT NULL DEFAULT now()
);

-- Backs the prune of expired windows.
CREATE INDEX auth_attempts_window_start_idx ON auth_attempts (window_start);

-- +goose Down

DROP TABLE auth_attempts;
