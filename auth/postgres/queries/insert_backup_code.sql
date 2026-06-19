-- name: InsertBackupCode :exec
INSERT INTO backup_codes (id, user_id, hash)
VALUES (sqlc.arg(id), sqlc.arg(user_id), sqlc.arg(hash));
