-- name: ListUsersFiltered :many
SELECT id, email, name, password_hash, totp_secret, totp_enabled,
       status, pending_email, created_at, updated_at, deleted_at,
       pool_id, suspended_at, suspended_until, suspended_reason, suspended_by,
       must_change_password, password_rechecked_at
  FROM users
 WHERE deleted_at IS NULL
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND (sqlc.narg(status)::user_status IS NULL OR status = sqlc.narg(status)::user_status)
   AND (NOT sqlc.arg(expired_suspensions)::boolean
        OR (status = sqlc.arg(suspended_status)
            AND suspended_until IS NOT NULL
            AND suspended_until <= sqlc.arg(now)))
   AND (created_at, id) < (
         COALESCE(sqlc.narg(after_created_at)::timestamptz, 'infinity'::timestamptz),
         COALESCE(sqlc.narg(after_id)::uuid, '00000000-0000-0000-0000-000000000000'::uuid)
       )
 ORDER BY created_at DESC, id DESC
 LIMIT sqlc.arg(page_limit);
