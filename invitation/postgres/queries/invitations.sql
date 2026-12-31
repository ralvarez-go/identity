-- name: CreateInvitation :one
INSERT INTO invitations (
    id, pool_id, app_id, email, name, token_hash, role_ids, invited_by, expires_at
)
VALUES (
    sqlc.arg(id)::uuid,
    sqlc.arg(pool_id)::uuid,
    sqlc.arg(app_id)::uuid,
    sqlc.arg(email),
    sqlc.arg(name),
    sqlc.arg(token_hash),
    sqlc.arg(role_ids)::uuid[],
    NULLIF(sqlc.arg(invited_by)::text, '')::uuid,
    sqlc.arg(expires_at)
)
RETURNING id, pool_id, app_id, email, name, token_hash, role_ids,
          COALESCE(invited_by::text, '')::text AS invited_by,
          expires_at, accepted_at,
          COALESCE(accepted_user_id::text, '')::text AS accepted_user_id,
          revoked_at, created_at, updated_at;

-- name: GetInvitationByID :one
SELECT id, pool_id, app_id, email, name, token_hash, role_ids,
       COALESCE(invited_by::text, '')::text AS invited_by,
       expires_at, accepted_at,
       COALESCE(accepted_user_id::text, '')::text AS accepted_user_id,
       revoked_at, created_at, updated_at
  FROM invitations
 WHERE id = sqlc.arg(id)::uuid
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND (sqlc.arg(app_id)::text = '' OR app_id = NULLIF(sqlc.arg(app_id)::text, '')::uuid);

-- name: GetInvitationByTokenHash :one
SELECT id, pool_id, app_id, email, name, token_hash, role_ids,
       COALESCE(invited_by::text, '')::text AS invited_by,
       expires_at, accepted_at,
       COALESCE(accepted_user_id::text, '')::text AS accepted_user_id,
       revoked_at, created_at, updated_at
  FROM invitations
 WHERE token_hash = sqlc.arg(token_hash)
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND (sqlc.arg(app_id)::text = '' OR app_id = NULLIF(sqlc.arg(app_id)::text, '')::uuid);

-- name: GetPendingInvitationByEmail :one
SELECT id, pool_id, app_id, email, name, token_hash, role_ids,
       COALESCE(invited_by::text, '')::text AS invited_by,
       expires_at, accepted_at,
       COALESCE(accepted_user_id::text, '')::text AS accepted_user_id,
       revoked_at, created_at, updated_at
  FROM invitations
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND app_id = sqlc.arg(app_id)::uuid
   AND email = sqlc.arg(email)
   AND accepted_at IS NULL
   AND revoked_at IS NULL;

-- name: ListInvitations :many
SELECT id, pool_id, app_id, email, name, token_hash, role_ids,
       COALESCE(invited_by::text, '')::text AS invited_by,
       expires_at, accepted_at,
       COALESCE(accepted_user_id::text, '')::text AS accepted_user_id,
       revoked_at, created_at, updated_at
  FROM invitations
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND (sqlc.arg(app_id)::text = '' OR app_id = NULLIF(sqlc.arg(app_id)::text, '')::uuid)
   AND (
       sqlc.arg(status)::text = ''
       OR (sqlc.arg(status)::text = 'pending' AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > sqlc.arg(now_at))
       OR (sqlc.arg(status)::text = 'accepted' AND accepted_at IS NOT NULL)
       OR (sqlc.arg(status)::text = 'revoked' AND revoked_at IS NOT NULL)
       OR (sqlc.arg(status)::text = 'expired' AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at <= sqlc.arg(now_at))
   )
 ORDER BY created_at DESC, id DESC
 LIMIT sqlc.arg(row_limit)::int;

-- name: RefreshInvitationToken :one
UPDATE invitations
   SET token_hash = sqlc.arg(token_hash),
       expires_at = sqlc.arg(expires_at),
       updated_at = now()
 WHERE id = sqlc.arg(id)::uuid
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND (sqlc.arg(app_id)::text = '' OR app_id = NULLIF(sqlc.arg(app_id)::text, '')::uuid)
   AND accepted_at IS NULL
   AND revoked_at IS NULL
RETURNING id, pool_id, app_id, email, name, token_hash, role_ids,
          COALESCE(invited_by::text, '')::text AS invited_by,
          expires_at, accepted_at,
          COALESCE(accepted_user_id::text, '')::text AS accepted_user_id,
          revoked_at, created_at, updated_at;

-- name: MarkInvitationAccepted :execrows
UPDATE invitations
   SET accepted_at = sqlc.arg(accepted_at),
       accepted_user_id = sqlc.arg(user_id)::uuid,
       updated_at = sqlc.arg(accepted_at)
 WHERE id = sqlc.arg(id)::uuid
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND (sqlc.arg(app_id)::text = '' OR app_id = NULLIF(sqlc.arg(app_id)::text, '')::uuid)
   AND accepted_at IS NULL
   AND revoked_at IS NULL
   AND expires_at > sqlc.arg(accepted_at);

-- name: RevokeInvitation :execrows
UPDATE invitations
   SET revoked_at = sqlc.arg(revoked_at),
       updated_at = sqlc.arg(revoked_at)
 WHERE id = sqlc.arg(id)::uuid
   AND pool_id = sqlc.arg(pool_id)::uuid
   AND (sqlc.arg(app_id)::text = '' OR app_id = NULLIF(sqlc.arg(app_id)::text, '')::uuid)
   AND accepted_at IS NULL
   AND revoked_at IS NULL;

-- name: PickApplicationForInvitationPool :one
SELECT id
  FROM applications
 WHERE pool_id = sqlc.arg(pool_id)::uuid
   AND deleted_at IS NULL
 ORDER BY created_at, id
 LIMIT 1;
