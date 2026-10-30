---
status: draft
project: identity
date: 2026-10-29
related: [designs/2026-10-29-tenants-above-pools.md, adr/0001-feature-modules-own-slice-ports-and-migrations.md, designs/2026-10-29-deployment-and-consumption-models.md]
---

# Organization memberships inside a shared pool (shelved)

One account that belongs to several organizations: members, invitations, teams and per-organization roles inside a shared pool. Shelved on 2026-10-29 because tenants are isolated and a person does not cross them ([tenants above pools](../designs/2026-10-29-tenants-above-pools.md)). It returns only if a consumer needs a structure **inside** one tenant, or a person in several tenants.

What was worked out, so it is not redone:

- **Where the active organization lives.** Identity providers (Auth0, Clerk, WorkOS) put `org_id` in the token and switch it with a refresh; products that own their data (GitHub, Slack) resolve it per request. For this library the edge-resolved option fits: no credential changes, and removing a member takes effect on the next request. A claim stays an option for remote verifiers that only have the JWKS.
- **Roles.** Reuse the application role catalog and give every role exactly one kind, application or organization, so the union-or-override question disappears. The organization side is enforced by a composite foreign key; the application side (`user_roles` is core) would be a Go check plus a `validate` finding.
- **Invitations.** A hashed token (`tokenhash`) rather than the invitation id in the link. Better Auth requires an existing, signed-in account whose email matches; an invitation that creates the account would be an extension, with its own sign-up path.
- **Better Auth has, we did not plan:** roles an organization creates at runtime (with a guard against granting what you do not hold), per-user and per-organization limits, hooks around every operation, slug, logo and metadata. **We have, it did not show:** the pool and application dimensions, a member status, hashed invitation tokens and an audit trail.
- **Module layout.** An opt-in slice with its own `migrate.Slice`, `rls.sql` and audit-grant list; `rls.Enable(slices...)` and `validate --multi-pool` compose them from the installed slices, and the SQL is repeatable and checked against the catalog rather than versioned.

## Open questions

- Which consumer needs a person in several tenants, or a structure inside one tenant?
- Row-level security by organization (`app.org_id`) for the slice's own tables, given that "list my organizations" needs more than one value.
- Wildcard hosts in the host map if organizations are addressed by subdomain.
