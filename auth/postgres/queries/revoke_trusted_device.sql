-- name: RevokeTrustedDevice :execrows
DELETE FROM trusted_devices
 WHERE id = sqlc.arg(id)
   AND user_id = sqlc.arg(user_id);
