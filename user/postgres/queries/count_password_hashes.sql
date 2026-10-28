-- name: CountPasswordHashes :one
SELECT count(*) FILTER (WHERE password_hash LIKE '$argon2id$%') AS argon2id,
       count(*) FILTER (WHERE password_hash LIKE '$2%')          AS bcrypt,
       count(*) FILTER (WHERE password_hash NOT LIKE '$argon2id$%'
                         AND password_hash NOT LIKE '$2%')      AS other
  FROM users
 WHERE deleted_at IS NULL
   AND pool_id = sqlc.arg(pool_id)::uuid;
