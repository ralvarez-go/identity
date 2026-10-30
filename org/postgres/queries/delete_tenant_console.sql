-- name: DeleteTenantConsole :execrows
-- The console application goes with the tenant. The code is tombstoned, as DeleteApplication does,
-- so a later tenant may reuse it.
UPDATE applications
   SET deleted_at = now(),
       deleted_by = sqlc.arg(deleted_by),
       updated_at = now(),
       code       = applications.code || ':' || applications.id
 WHERE pool_id    = sqlc.arg(pool_id)::uuid
   AND code       = sqlc.arg(code)
   AND deleted_at IS NULL
   AND is_root    = false;
