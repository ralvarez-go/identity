-- name: RevokeSharedTrustedDevicesByPool :exec
UPDATE trusted_devices
   SET expires_at = now()
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND shared
   AND expires_at > now();
