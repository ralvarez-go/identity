-- name: ListTrustedDevices :many
SELECT id, user_id, token_hash, user_agent, ip, created_at, expires_at, last_used_at
  FROM trusted_devices
 WHERE user_id = sqlc.arg(user_id)
   AND expires_at > now()
 ORDER BY created_at DESC;
