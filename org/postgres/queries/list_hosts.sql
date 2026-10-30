-- name: ListHosts :many
-- Keyset page over every pool, ordered by host; an empty after_host starts from the beginning.
SELECT host, app_id, pool_id, created_at
  FROM application_hosts
 WHERE sqlc.arg(after_host)::text = '' OR host > sqlc.arg(after_host)::text
 ORDER BY host
 LIMIT sqlc.arg(page_limit);
