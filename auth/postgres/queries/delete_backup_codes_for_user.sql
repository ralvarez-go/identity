-- name: DeleteBackupCodesForUser :exec
DELETE FROM backup_codes
 WHERE user_id = sqlc.arg(user_id);
