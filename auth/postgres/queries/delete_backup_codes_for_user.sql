-- name: DeleteBackupCodesForUser :exec
DELETE FROM backup_codes
 WHERE user_id = sqlc.arg(user_id)
   AND pool_id = sqlc.arg(pool_id)::uuid;
