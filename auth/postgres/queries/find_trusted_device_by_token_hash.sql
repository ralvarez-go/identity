-- name: FindTrustedDeviceByTokenHash :one
SELECT id, user_id, token_hash, user_agent, ip, created_at, expires_at, last_used_at
  FROM trusted_devices
 WHERE token_hash = sqlc.arg(token_hash)
   AND expires_at > now();
