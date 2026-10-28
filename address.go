package identity

import (
	"github.com/ralvarezdev/identity/v2/user"
)

// canonicalEmail returns raw in the form identity stores when it is a
// well-formed address, so a lookup, a per-flow limit and a mail all use the
// same string as the account: trimmed, Unicode-composed and lower-cased (see
// user.NewEmail). The entry points of the use cases run it once, which keeps
// `Ana@Example.COM ` from missing an account whose email is `ana@example.com`
// and from charging a second per-flow budget.
//
// An address that fails the format check is returned as it came: it cannot match
// an account (every account is created through user.NewEmail), so the caller
// either rejects it (the email-change flow) or looks it up and finds nothing; a
// login must answer invalid credentials rather than a validation error that
// would reveal whether the account exists. Folding it here would only duplicate
// the kit's rule for a string that never reaches a row.
func canonicalEmail(raw string) string {
	if em, err := user.NewEmail(raw); err == nil {
		return em.String()
	}

	return raw
}
