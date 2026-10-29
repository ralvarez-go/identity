-- name: DeleteApplication :execrows
UPDATE applications
   SET deleted_at = now(),
       deleted_by = sqlc.arg(deleted_by),
       updated_at = now(),
       -- Tombstone the code: it is unique only among live rows, so a deleted
       -- application's code must not read as a live one anywhere. The id makes
       -- the tombstone unique even when the same code is deleted twice.
       code       = applications.code || ':' || applications.id
 WHERE id      = sqlc.arg(id)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND deleted_at IS NULL
   AND is_system = false;
