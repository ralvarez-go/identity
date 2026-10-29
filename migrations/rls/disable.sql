-- Undoes enable.sql. Safe to run when it was never applied.

DROP POLICY IF EXISTS pool_isolation ON user_pools;
ALTER TABLE user_pools DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON users;
ALTER TABLE users DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON accounts;
ALTER TABLE accounts DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON applications;
ALTER TABLE applications DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON audit_events;
ALTER TABLE audit_events DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON access_tokens;
ALTER TABLE access_tokens DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON refresh_tokens;
ALTER TABLE refresh_tokens DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON one_time_tokens;
ALTER TABLE one_time_tokens DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON backup_codes;
ALTER TABLE backup_codes DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON webauthn_credentials;
ALTER TABLE webauthn_credentials DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON personal_access_tokens;
ALTER TABLE personal_access_tokens DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON trusted_devices;
ALTER TABLE trusted_devices DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON user_roles;
ALTER TABLE user_roles DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON roles;
ALTER TABLE roles DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON permissions;
ALTER TABLE permissions DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON service_accounts;
ALTER TABLE service_accounts DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON app_memberships;
ALTER TABLE app_memberships DISABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS pool_isolation ON role_permissions;
ALTER TABLE role_permissions DISABLE ROW LEVEL SECURITY;
