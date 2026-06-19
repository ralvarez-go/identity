-- name: FindBackupCodeByHash :one
SELECT id, user_id, hash, used_at
  FROM backup_codes
 WHERE user_id = $1
   AND hash    = $2;