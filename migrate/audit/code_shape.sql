-- Audit: pool and application codes that do not have the shape the Go side requires.
--
-- A pool or application code is 1-63 characters of a-z, 0-9 and '-', without a leading or
-- trailing '-' (org.codePattern). The use cases enforce it, but a row written by SQL or by an
-- older version may not follow it, which is why neither table carries a CHECK yet. Run this
-- as the platform role (it reads every pool) and rename what it lists before any CHECK is added.
--
-- A deleted application keeps its code with ':<id>' appended, so deleting the same code twice
-- stays unique (DeleteApplication); that suffix is stripped before the shape is checked.
-- A deleted pool keeps its code unchanged.
--
-- An empty result means the shape can be enforced with a CHECK: migration 053 added it on both tables, so this is now the
-- check to run before upgrading a deployment that has not applied 053 yet.
SELECT 'pool' AS kind, id::text AS id, code, deleted_at IS NOT NULL AS deleted
  FROM user_pools
 WHERE code !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
UNION ALL
SELECT 'application', id::text, code, deleted_at IS NOT NULL
  FROM applications
 WHERE (CASE WHEN deleted_at IS NOT NULL THEN regexp_replace(code, ':' || id::text || '$', '') ELSE code END)
       !~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
 ORDER BY 1, 2;
