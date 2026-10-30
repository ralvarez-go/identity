-- name: ResumePool :execrows
UPDATE user_pools
   SET suspended_at = NULL, suspended_reason = NULL, updated_at = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
