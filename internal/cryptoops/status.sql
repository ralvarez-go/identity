-- Counts of every stored value that names, or implies, a cryptographic scheme, per
-- pool, scheme and key version. It returns labels and numbers only: no stored
-- value leaves the database. Token digests count the rows that can still be used.
WITH sealed (kind, pool_id, value) AS (
    SELECT 'totp-secret', pool_id, totp_secret FROM users WHERE totp_secret <> ''
    UNION ALL
    SELECT 'oauth-tokens', pool_id, sealed_tokens FROM accounts WHERE sealed_tokens <> ''
),
digests (kind, pool_id, value) AS (
    SELECT 'access-token-digest', pool_id, hash FROM access_tokens
     WHERE revoked_at IS NULL AND expires_at > now()
    UNION ALL
    SELECT 'refresh-token-digest', pool_id, hash FROM refresh_tokens
     WHERE revoked_at IS NULL AND expires_at > now()
    UNION ALL
    SELECT 'one-time-token-digest', pool_id, hash FROM one_time_tokens
     WHERE used_at IS NULL AND expires_at > now()
    UNION ALL
    SELECT 'trusted-device-digest', pool_id, token_hash FROM trusted_devices
     WHERE expires_at > now()
    UNION ALL
    SELECT 'personal-access-token-digest', pool_id, token_hash FROM personal_access_tokens
     WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())
    UNION ALL
    SELECT 'service-account-digest', pool_id, secret_hash FROM service_accounts
     WHERE revoked_at IS NULL
    UNION ALL
    SELECT 'service-account-digest', pool_id, previous_secret_hash FROM service_accounts
     WHERE revoked_at IS NULL AND previous_secret_hash <> '' AND previous_secret_until > now()
),
labelled (kind, pool_id, scheme, key_version) AS (
    SELECT 'password-hash', pool_id,
           CASE
               WHEN password_hash LIKE '$argon2id$%' THEN 'argon2id'
               WHEN password_hash LIKE '$2%' THEN 'bcrypt'
               ELSE 'unknown'
           END,
           0
      FROM users
     WHERE deleted_at IS NULL AND password_hash <> ''
    UNION ALL
    SELECT kind, pool_id,
           CASE
               WHEN value ~ '^enc:v[1-9][0-9]{0,8}:gcm-aad:[^:]+$' THEN 'gcm-aad'
               WHEN value ~ '^enc:v[1-9][0-9]{0,8}:[^:]+$' THEN 'gcm'
               WHEN value LIKE 'enc:%' THEN 'unknown'
               ELSE 'plain'
           END,
           COALESCE(substring(value FROM '^enc:v([1-9][0-9]{0,8}):')::int, 0)
      FROM sealed
    UNION ALL
    SELECT 'backup-code', pool_id,
           CASE
               WHEN hash ~ '^h3:v[1-9][0-9]{0,8}:' THEN 'hmac-sha256-keyring'
               WHEN hash LIKE 'h2:%' THEN 'hmac-sha256'
               WHEN hash ~ '^[0-9a-f]{64}$' THEN 'sha256'
               ELSE 'unknown'
           END,
           COALESCE(substring(hash FROM '^h3:v([1-9][0-9]{0,8}):')::int, 0)
      FROM backup_codes
     WHERE used_at IS NULL
    UNION ALL
    SELECT kind, pool_id,
           CASE
               WHEN value ~ '^[0-9a-f]{64}$' THEN 'sha256'
               WHEN value ~ '^[a-z0-9-]{1,32}:' THEN split_part(value, ':', 1)
               ELSE 'unknown'
           END,
           0
      FROM digests
)
SELECT kind, pool_id::text, scheme, key_version, count(*)
  FROM labelled
 GROUP BY kind, pool_id, scheme, key_version
 ORDER BY kind, pool_id, scheme, key_version
