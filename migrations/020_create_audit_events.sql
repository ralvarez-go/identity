-- +goose Up

-- An append-only record of who did what: sign-ins and their failures, password
-- changes, session and token revocations, account administration. It answers
-- "was that me?" after the fact, which the request log (rotated, unstructured)
-- cannot.
--
-- actor_id and target_id are plain text, not foreign keys: a deleted or
-- scrubbed account must not take its history with it, and a target is not
-- always a user (a token, a session). Text columns are NOT NULL with '' as
-- "absent" so readers never branch on NULL. Nothing here may hold a secret:
-- detail is for facts such as a role code or the email a failed login tried.
CREATE TABLE audit_events (
    id          uuid        PRIMARY KEY DEFAULT uuidv7(),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_id    text        NOT NULL DEFAULT '',
    action      text        NOT NULL,
    target_id   text        NOT NULL DEFAULT '',
    outcome     text        NOT NULL CHECK (outcome IN ('success', 'failure', 'denied', 'error')),
    ip          text        NOT NULL DEFAULT '',
    user_agent  text        NOT NULL DEFAULT '',
    request_id  text        NOT NULL DEFAULT '',
    detail      jsonb       NOT NULL DEFAULT '{}'
);

-- The listing order and its keyset cursor, then the two filters.
CREATE INDEX audit_events_occurred_idx ON audit_events (occurred_at DESC, id DESC);
CREATE INDEX audit_events_actor_idx    ON audit_events (actor_id, occurred_at DESC) WHERE actor_id <> '';
CREATE INDEX audit_events_action_idx   ON audit_events (action, occurred_at DESC);

-- +goose Down

DROP TABLE audit_events;
