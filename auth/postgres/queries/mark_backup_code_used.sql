-- name: MarkBackupCodeUsed :execrows
UPDATE backup_codes
   SET used_at = now()
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND used_at IS NULL;
