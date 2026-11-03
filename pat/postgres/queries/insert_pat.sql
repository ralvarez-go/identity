-- name: InsertPAT :one
INSERT INTO personal_access_tokens (id, user_id, name, token_hash, token_prefix, expires_at, pool_id, app_id,
                                    shared, permissions, rate_limit_per_minute)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(name), sqlc.arg(token_hash),
        sqlc.arg(token_prefix), sqlc.arg(expires_at), sqlc.arg(pool_id)::uuid,
        sqlc.arg(app_id)::uuid,
        (sqlc.arg(scope)::text = 'pool'
         AND EXISTS (
             SELECT 1
               FROM applications a
               JOIN user_pools up ON up.id = a.pool_id
              WHERE a.id = NULLIF(sqlc.arg(app_id)::text, '')::uuid
                AND a.pool_id = sqlc.arg(pool_id)::uuid
                AND up.session_scope = 'pool'
                AND NOT a.isolated)),
        sqlc.arg(permissions)::text[], sqlc.arg(rate_limit_per_minute))
RETURNING id, user_id, name, token_hash, token_prefix,
          expires_at, revoked_at, last_used_at, created_at, pool_id, app_id, shared, permissions,
          rate_limit_per_minute;
