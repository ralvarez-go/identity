-- name: RevokeAllTrustedDevices :exec
DELETE FROM trusted_devices
 WHERE user_id = sqlc.arg(user_id)
   AND pool_id = sqlc.arg(pool_id)::uuid;
