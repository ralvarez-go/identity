package identity

import (
	"strings"

	"github.com/ralvarezdev/identity/v2/user"
)

// canonicalEmail returns raw in the form identity stores when it is a
// well-formed address, so a lookup, a per-flow limit and a mail all use the
// same string as the account: trimmed, Unicode-composed and lower-cased (see
// user.NewEmail). The entry points of the use cases run it once, which keeps
// `Ana@Example.COM ` from missing an account whose email is `ana@example.com`
// and from charging a second per-flow budget.
//
// An address that fails the format check is still trimmed and lower-cased and
// returned: the caller either rejects it (the email-change flow) or looks it
// up, and a login must answer invalid credentials rather than a validation
// error that would reveal whether the account exists.
func canonicalEmail(raw string) string {
	if em, err := user.NewEmail(raw); err == nil {
		return em.String()
	}

	return strings.ToLower(strings.TrimSpace(raw))
}
