-- Optional hardening, not part of the numbered migrations: row-level security
-- by pool. Apply it with roles.Enable after the schema is migrated, and connect
-- the application as a role that is NOT the table owner and has no BYPASSRLS
-- (an owner skips the policies unless the table is FORCEd; a superuser and a
-- BYPASSRLS role always skip them, which is what the platform jobs use).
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

ALTER TABLE user_pools ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON user_pools
    USING (id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON users
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON accounts
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE applications ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON applications
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON audit_events
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE access_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON access_tokens
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON refresh_tokens
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE one_time_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON one_time_tokens
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE backup_codes ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON backup_codes
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE webauthn_credentials ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON webauthn_credentials
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE personal_access_tokens ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON personal_access_tokens
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE trusted_devices ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON trusted_devices
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE user_roles ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON user_roles
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE roles ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON roles
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE permissions ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON permissions
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE service_accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON service_accounts
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE app_memberships ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON app_memberships
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);

ALTER TABLE role_permissions ENABLE ROW LEVEL SECURITY;
CREATE POLICY pool_isolation ON role_permissions
    USING (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid)
    WITH CHECK (pool_id = nullif(current_setting('app.pool_id', true), '')::uuid);
