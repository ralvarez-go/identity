-- name: InsertBackupCode :exec
INSERT INTO backup_codes (id, user_id, hash)
VALUES ($1, $2, $3);