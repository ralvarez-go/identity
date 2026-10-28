-- name: CountLegacyBackupCodes :one
-- Stored backup codes that are not in the keyring form (h3:v<N>:). A deployment
-- without a pepper stores every code as a bare SHA-256; one that rotated from
-- the unversioned pepper still has its h2: rows.
SELECT COUNT(*)::bigint
  FROM backup_codes bc
  JOIN users u ON u.id = bc.user_id
 WHERE u.deleted_at IS NULL
   AND u.pool_id = sqlc.arg(pool_id)::uuid
   AND bc.hash NOT LIKE 'h3:v%';
