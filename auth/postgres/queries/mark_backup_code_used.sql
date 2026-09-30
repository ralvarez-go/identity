-- name: MarkBackupCodeUsed :execrows
UPDATE backup_codes
   SET used_at = now()
 WHERE id      = sqlc.arg(id)
   AND used_at IS NULL;
