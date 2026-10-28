-- name: RevokeAllTrustedDevices :exec
DELETE FROM trusted_devices
 WHERE user_id = sqlc.arg(user_id);
