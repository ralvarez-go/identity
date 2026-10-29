-- name: InsertBackupCode :exec
INSERT INTO backup_codes (id, user_id, hash, pool_id)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(hash),
        (SELECT u.pool_id FROM users u
          WHERE u.id = sqlc.arg(user_id) AND u.pool_id = sqlc.arg(pool_id)::uuid));
