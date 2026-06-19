-- name: MarkBackupCodeUsed :exec
UPDATE backup_codes
   SET used_at = now()
 WHERE id      = $1
   AND used_at IS NULL;