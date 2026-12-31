-- Optional hardening, not part of the numbered migrations: row-level security
-- by pool, for the core schema area. Apply it with rls.Enable after the schema
-- is migrated, and connect the application as a role that is NOT the table owner
-- and has no BYPASSRLS (a superuser and a BYPASSRLS role always skip the
-- policies, which is what the platform jobs use). `identity validate
-- --multi-pool` checks both of those facts; the SQL cannot.
--
-- Every table is ENABLEd and FORCEd: FORCE makes the policies bind the table
-- owner too, so a migration or backfill that must see every row runs as a role
-- with BYPASSRLS, not as the owner.
--
-- The script is repeatable: each CREATE POLICY is preceded by DROP POLICY IF
-- EXISTS, so running it twice, or over a deployment that applied the older
-- ENABLE-only script, converges to the same state. That also means it replaces a
-- hand-written policy named pool_isolation on these tables; `identity validate
-- --multi-pool` reports one that differs from the expected. The state lives in
-- the Postgres catalog, not in a version table.
--
-- Every policy reads the transaction-local parameter app.pool_id, which the
-- stores set (pgkit.ContextDB / Transactor). With it unset or empty a policy
-- matches no row and an insert is refused: the database fails closed.
--
-- Every tenant table compares a column of its own: pool_id, or id on user_pools
-- itself. The child rows copy their parent's pool (migrations 035-039) and a
-- composite foreign key keeps the copy equal to it, so no policy needs a
-- subquery. auth_attempts is not covered: its key is hashed and already carries
-- the pool.

-- user_pools is reached by its own pool (the pool setting) or by every pool of its tenant (the
-- tenant setting, ADR 0009): the one policy that is not a single equality. With neither setting
-- it matches no row. tenants is reached only through the tenant setting.
ALTER TABLE user_pools ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_pools FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON user_pools;
CREATE POLICY pool_isolation ON user_pools
    USING (id = nullif(current_setting('app.pool_id', true), '')::uuid
           OR tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (id = nullif(current_setting('app.pool_id', true), '')::uuid
                OR tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON tenants;
CREATE POLICY tenant_isolation ON tenants
    USING (id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON users;
CREATE POLICY pool_isolation ON users
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE accounts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON accounts;
CREATE POLICY pool_isolation ON accounts
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE applications FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON applications;
CREATE POLICY pool_isolation ON applications
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON audit_events;
CREATE POLICY pool_isolation ON audit_events
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE access_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE access_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON access_tokens;
CREATE POLICY pool_isolation ON access_tokens
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON refresh_tokens;
CREATE POLICY pool_isolation ON refresh_tokens
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE one_time_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE one_time_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON one_time_tokens;
CREATE POLICY pool_isolation ON one_time_tokens
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE backup_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE backup_codes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON backup_codes;
CREATE POLICY pool_isolation ON backup_codes
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE webauthn_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE webauthn_credentials FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON webauthn_credentials;
CREATE POLICY pool_isolation ON webauthn_credentials
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE personal_access_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE personal_access_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON personal_access_tokens;
CREATE POLICY pool_isolation ON personal_access_tokens
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE trusted_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE trusted_devices FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON trusted_devices;
CREATE POLICY pool_isolation ON trusted_devices
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE user_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_roles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON user_roles;
CREATE POLICY pool_isolation ON user_roles
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE roles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON roles;
CREATE POLICY pool_isolation ON roles
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE permissions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON permissions;
CREATE POLICY pool_isolation ON permissions
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE service_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_accounts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON service_accounts;
CREATE POLICY pool_isolation ON service_accounts
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE app_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_memberships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON app_memberships;
CREATE POLICY pool_isolation ON app_memberships
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE role_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE role_permissions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON role_permissions;
CREATE POLICY pool_isolation ON role_permissions
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

-- application_hosts maps a host to its application, and the edge resolves a host
-- before it knows the pool, so reading it cannot depend on the pool setting: host_lookup
-- lets every role read every row (a host name is public DNS, but the pool and
-- application ids are not secret-free; this is the accepted exposure). Writing stays
-- tenant-scoped: pool_isolation applies to INSERT, UPDATE and DELETE, so a pool can
-- register and remove only its own applications' hosts.
ALTER TABLE application_hosts ENABLE ROW LEVEL SECURITY;
ALTER TABLE application_hosts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON application_hosts;
CREATE POLICY pool_isolation ON application_hosts
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);
DROP POLICY IF EXISTS host_lookup ON application_hosts;
CREATE POLICY host_lookup ON application_hosts FOR SELECT USING (true);

ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE invitations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pool_isolation ON invitations;
CREATE POLICY pool_isolation ON invitations
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);
