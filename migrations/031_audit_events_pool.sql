-- +goose Up

-- Tenant isolation for the audit trail. Every event now records the pool the
-- call acted in, so a tenant reads its own history and no other. The column is
-- nullable and has no foreign key on purpose: a NULL row is a platform-level
-- event no tenant may read, and an event must outlive the pool it names, as
-- actor_id and target_id already outlive their users.
ALTER TABLE audit_events ADD COLUMN pool_id uuid;

-- Existing rows: the actor's pool when the actor is a known user, otherwise the
-- default pool, where a single-pool deployment wrote all of its events.
UPDATE audit_events a
   SET pool_id = u.pool_id
  FROM users u
 WHERE a.actor_id = u.id::text;

UPDATE audit_events
   SET pool_id = '00000000-0000-7000-8000-000000000001'
 WHERE pool_id IS NULL;

-- Backs ListAuditEvents, which pages one pool's events newest first.
CREATE INDEX audit_events_pool_occurred_idx ON audit_events (pool_id, occurred_at DESC, id DESC);

-- +goose Down

DROP INDEX audit_events_pool_occurred_idx;
ALTER TABLE audit_events DROP COLUMN pool_id;
