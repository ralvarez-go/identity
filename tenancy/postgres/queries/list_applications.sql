-- name: ListApplications :many
-- Keyset page ordered by id; an empty after_id starts from the beginning.
SELECT id, code, name, description, pool_id, require_membership, is_system, created_at
  FROM applications
 WHERE deleted_at IS NULL
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND (sqlc.arg(after_id)::text = '' OR id > sqlc.arg(after_id)::uuid)
 ORDER BY id
 LIMIT sqlc.arg(page_limit);
