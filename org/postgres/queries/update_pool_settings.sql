-- name: UpdatePoolSettings :execrows
UPDATE user_pools
   SET session_scope = sqlc.arg(session_scope),
       pat_scope_max = sqlc.arg(pat_scope_max),
       allow_shared  = sqlc.arg(allow_shared),
       updated_at    = now()
 WHERE id = sqlc.arg(id) AND deleted_at IS NULL;
