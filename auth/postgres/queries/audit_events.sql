-- name: InsertAuditEvent :exec
INSERT INTO audit_events (actor_id, action, target_id, outcome, ip, user_agent, request_id, detail)
VALUES (@actor_id, @action, @target_id, @outcome, @ip, @user_agent, @request_id, @detail);

-- name: ListAuditEvents :many
-- Newest first. An empty actor_id or action means no filter; has_cursor false
-- means the first page, and before_at/before_id are the last row of the page
-- before.
SELECT id, occurred_at, actor_id, action, target_id, outcome, ip, user_agent, request_id, detail
FROM audit_events
WHERE (@actor_id::text = '' OR actor_id = @actor_id)
  AND (@action::text = '' OR action = @action)
  AND (NOT @has_cursor::boolean OR (occurred_at, id) < (@before_at::timestamptz, @before_id::uuid))
ORDER BY occurred_at DESC, id DESC
LIMIT @page_limit;

-- name: PruneAuditEvents :execrows
DELETE FROM audit_events WHERE occurred_at < @before::timestamptz;
