-- name: UpsertOAuthResource :exec
INSERT INTO oauth_resources (resource, application_id, allowed_scopes, cimd_enabled, created_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (resource) DO UPDATE
SET application_id = EXCLUDED.application_id,
    allowed_scopes = EXCLUDED.allowed_scopes,
    cimd_enabled = EXCLUDED.cimd_enabled;

-- name: GetOAuthResource :one
SELECT resource, application_id, allowed_scopes, cimd_enabled, created_at
FROM oauth_resources
WHERE resource = $1;

-- name: ListOAuthResources :many
SELECT resource, application_id, allowed_scopes, cimd_enabled, created_at
FROM oauth_resources
ORDER BY resource;

-- name: UpsertOAuthClient :exec
INSERT INTO oauth_clients (
    client_id, application_id, name, client_secret_hash,
    redirect_uris, allowed_resources, allowed_scopes, created_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (client_id) DO UPDATE
SET application_id = EXCLUDED.application_id,
    name = EXCLUDED.name,
    client_secret_hash = EXCLUDED.client_secret_hash,
    redirect_uris = EXCLUDED.redirect_uris,
    allowed_resources = EXCLUDED.allowed_resources,
    allowed_scopes = EXCLUDED.allowed_scopes;

-- name: GetOAuthClient :one
SELECT client_id, application_id, name, client_secret_hash,
       redirect_uris, allowed_resources, allowed_scopes, created_at
FROM oauth_clients
WHERE client_id = $1;

-- name: ListOAuthClients :many
SELECT client_id, application_id, name, client_secret_hash,
       redirect_uris, allowed_resources, allowed_scopes, created_at
FROM oauth_clients
ORDER BY client_id;

-- name: CreateOAuthAuthorizationCode :exec
INSERT INTO oauth_authorization_codes (
    code_hash, client_id, application_id, user_id, redirect_uri,
    resource, scopes, code_challenge, code_challenge_method, auth_time, expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11);

-- name: ConsumeOAuthAuthorizationCode :one
UPDATE oauth_authorization_codes
SET used_at = $2
WHERE code_hash = $1
  AND used_at IS NULL
  AND expires_at > $2
RETURNING code_hash, client_id, application_id, user_id, redirect_uri,
          resource, scopes, code_challenge, code_challenge_method, auth_time, expires_at, used_at;

-- name: CreateOAuthRefreshToken :exec
INSERT INTO oauth_refresh_tokens (
    token_hash, family_id, client_id, application_id, user_id,
    resource, scopes, auth_time, expires_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: GetOAuthRefreshToken :one
SELECT token_hash, family_id, client_id, application_id, user_id,
       resource, scopes, auth_time, expires_at, revoked_at
FROM oauth_refresh_tokens
WHERE token_hash = $1;

-- name: RevokeOAuthRefreshToken :execrows
UPDATE oauth_refresh_tokens
SET revoked_at = $2
WHERE token_hash = $1
  AND revoked_at IS NULL;

-- name: RevokeOAuthRefreshFamily :exec
UPDATE oauth_refresh_tokens
SET revoked_at = $2
WHERE family_id = $1
  AND revoked_at IS NULL;

-- name: GetOAuthConsent :one
SELECT user_id, client_id, application_id, scopes, granted_at
FROM oauth_consents
WHERE user_id = $1 AND client_id = $2 AND application_id = $3;

-- name: UpsertOAuthConsent :exec
INSERT INTO oauth_consents (user_id, client_id, application_id, scopes, granted_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (user_id, client_id, application_id) DO UPDATE
SET scopes = EXCLUDED.scopes,
    granted_at = EXCLUDED.granted_at;

-- name: PruneOAuthCodes :exec
DELETE FROM oauth_authorization_codes
WHERE expires_at < $1;

-- name: PruneOAuthRefreshTokens :exec
DELETE FROM oauth_refresh_tokens
WHERE expires_at < $1;
