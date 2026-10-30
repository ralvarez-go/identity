-- Optional hardening, not part of the numbered migrations: it needs the names of
-- the roles a deployment already uses, which a migration cannot know.
--
-- The application role may add and read audit events but not change or remove
-- them, so injected SQL or a bug in the application cannot rewrite history. The
-- platform role keeps the right to prune. Render it with roles.AuditAppendOnly,
-- which repeats these four statements for audit_events and for every table an
-- opt-in schema area adds. REVOKE and GRANT are idempotent, so it can run again.
REVOKE UPDATE, DELETE, TRUNCATE ON {{table}} FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON {{table}} FROM {{app_role}};
GRANT SELECT, INSERT ON {{table}} TO {{app_role}};
GRANT SELECT, INSERT, UPDATE, DELETE ON {{table}} TO {{platform_role}};
