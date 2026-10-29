-- name: FindBackupCodeByHash :one
SELECT id, user_id, hash, used_at
  FROM backup_codes
 WHERE user_id = sqlc.arg(user_id)
   AND hash    = sqlc.arg(hash)
   AND pool_id = sqlc.arg(pool_id)::uuid;
