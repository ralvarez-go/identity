package deploycheck

import "context"

// platformChecks reads the platform credential: it must bypass the policies, be a different role
// from the application one, and be able to do the work the platform jobs do.
func platformChecks(ctx context.Context, d MultiPoolDeps) []Result {
	switch {
	case d.PlatformErr != nil:
		return []Result{{
			Name: checkPlatformRole, Status: StatusFailed,
			Detail: "read the platform catalog: " + d.PlatformErr.Error(),
		}}
	case d.Platform == nil:
		return []Result{{
			Name: checkPlatformRole, Status: StatusSkipped,
			Detail: "no --platform-dsn (or IDENTITY_PLATFORM_DSN): the platform role is not checked",
		}}
	}

	app, err := d.Catalog.Role(ctx)
	if err != nil {
		return []Result{{
			Name: checkPlatformSeparation, Status: StatusFailed,
			Detail: "read the application role for the separation check: " + err.Error(),
		}}
	}
	platform, err := d.Platform.Role(ctx)
	if err != nil {
		return []Result{{
			Name: checkPlatformRole, Status: StatusFailed,
			Detail: "read the platform role: " + err.Error(),
		}}
	}

	return []Result{
		platformRoleVerdict(platform),
		separationVerdict(ctx, d.Platform, app, platform),
		platformPrivilegeVerdict(ctx, d.Platform),
	}
}

// platformRoleVerdict proves the platform role bypasses the policies; a role that does not is the
// quiet failure the guide warns about: a retention job that deletes nothing and reports zero.
func platformRoleVerdict(role RoleState) Result {
	if role.Superuser || role.BypassRLS {
		return Result{
			Name: checkPlatformRole, Status: StatusOK,
			Detail: role.Name + " bypasses the policies",
		}
	}

	return Result{
		Name: checkPlatformRole, Status: StatusFailed,
		Detail: role.Name + " is subject to the policies: a cross-tenant job would affect no row",
	}
}

// separationVerdict proves the application role cannot reach the platform role: the same role, or
// a membership that a SET ROLE would use, is the isolation one statement away.
func separationVerdict(ctx context.Context, cat Catalog, app, platform RoleState) Result {
	if app.Name == platform.Name {
		return Result{
			Name: checkPlatformSeparation, Status: StatusFailed,
			Detail: "the application role and the platform role are the same (" + app.Name + ")",
		}
	}
	member, err := cat.IsMember(ctx, app.Name, platform.Name)
	if err != nil {
		return Result{Name: checkPlatformSeparation, Status: StatusFailed, Detail: err.Error()}
	}
	if member {
		return Result{
			Name: checkPlatformSeparation, Status: StatusFailed,
			Detail: app.Name + " inherits " + platform.Name +
				" (pg_has_role): the application role could SET ROLE into it",
		}
	}

	return Result{
		Name: checkPlatformSeparation, Status: StatusOK,
		Detail: app.Name + " cannot act as " + platform.Name,
	}
}

// platformPrivilegeVerdict proves the platform role can read the rows it administers and delete
// from the audit trail it prunes. BYPASSRLS skips the policies, not the grants.
func platformPrivilegeVerdict(ctx context.Context, cat Catalog) Result {
	states, err := cat.Tables(ctx, []string{tenantsTable, poolsTable, auditTable})
	if err != nil {
		return Result{
			Name: checkPlatformPrivilege, Status: StatusFailed,
			Detail: "read the platform tables: " + err.Error(),
		}
	}
	var unreadable, undeletable []string
	for _, st := range states {
		switch {
		case !st.Exists:
			unreadable = append(unreadable, st.Name+" (missing)")
			continue
		case !st.CanSelect:
			unreadable = append(unreadable, st.Name)
		}
		if st.Name == auditTable && !st.CanDelete {
			undeletable = append(undeletable, st.Name)
		}
	}
	if len(unreadable) > 0 {
		return Result{
			Name: checkPlatformPrivilege, Status: StatusFailed,
			Detail: "the platform role cannot SELECT from " + summarize(unreadable),
		}
	}
	if len(undeletable) > 0 {
		return Result{
			Name: checkPlatformPrivilege, Status: StatusFailed,
			Detail: "the platform role cannot DELETE from " + summarize(undeletable) +
				": the audit prune would delete nothing",
		}
	}

	return Result{
		Name: checkPlatformPrivilege, Status: StatusOK,
		Detail: "the platform role reads the administration tables and can prune the audit trail",
	}
}
