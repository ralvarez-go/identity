-- Optional hardening, not part of the numbered migrations: it needs the names of
-- the roles a deployment already uses, which a migration cannot know.
--
-- The application role may add and read audit events but not change or remove
-- them, so injected SQL or a bug in the application cannot rewrite history. The
-- platform role keeps the right to prune. Render it with roles.AuditAppendOnly.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM {{app_role}};
GRANT SELECT, INSERT ON audit_events TO {{app_role}};
GRANT SELECT, INSERT, UPDATE, DELETE ON audit_events TO {{platform_role}};
