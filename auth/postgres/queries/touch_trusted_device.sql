-- name: TouchTrustedDevice :execrows
UPDATE trusted_devices
   SET last_used_at = sqlc.arg(now)
 WHERE id = sqlc.arg(id);
