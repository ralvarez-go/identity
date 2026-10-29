-- name: ListMemberships :many
-- Keyset page of an application's memberships ordered by user id; an empty after_id starts from
-- the beginning.
SELECT user_id, app_id, status, granted_by, granted_at
  FROM app_memberships
 WHERE app_id  = sqlc.arg(app_id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND (sqlc.arg(after_id)::text = '' OR user_id > sqlc.arg(after_id)::uuid)
 ORDER BY user_id
 LIMIT sqlc.arg(page_limit);
