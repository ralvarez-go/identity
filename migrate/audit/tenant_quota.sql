-- Audit: live tenants that already hold more live pools or applications than their ceilings allow.
--
-- A ceiling (max_pools, max_applications) is checked when a row is created, by the service under
-- the tenant row lock and by the triggers of migration 050 as the backstop, but a ceiling may be
-- lowered afterwards, and migration 048 seeded the DefaultTenant with the default ceiling of 100
-- whatever it already held. This is the measurement the owner asked for before deciding whether
-- migration 053 must backfill that ceiling with GREATEST(max_pools, live pools): every line is a
-- tenant whose live rows already pass the ceiling its own row declares.
--
-- Run it as the platform role (it reads every tenant). The root tenant is exempt from the quota
-- guards, so it is left out here as it is there, and so is a deleted tenant. Live rows only,
-- matching CountTenantPools, CountTenantApplications and the triggers: a deleted pool or
-- application does not count, while an application counts through the tenant of its pool whatever
-- the pool's own deletion state.
--
-- An empty result means no ceiling needs raising, the DefaultTenant's included.
WITH live AS (
    SELECT t.id,
           t.code,
           t.max_pools,
           t.max_applications,
           (SELECT count(*)
              FROM user_pools p
             WHERE p.tenant_id = t.id AND p.deleted_at IS NULL) AS pools,
           (SELECT count(*)
              FROM applications a
              JOIN user_pools p ON p.id = a.pool_id
             WHERE p.tenant_id = t.id AND a.deleted_at IS NULL) AS applications
      FROM tenants t
     WHERE t.deleted_at IS NULL
       AND t.id <> '00000000-0000-7000-8000-000000000004'
)
SELECT 'pools' AS kind, id::text AS id, code, pools AS live, max_pools AS ceiling
  FROM live
 WHERE pools > max_pools
UNION ALL
SELECT 'applications', id::text, code, applications, max_applications
  FROM live
 WHERE applications > max_applications
 ORDER BY 1, 3;
