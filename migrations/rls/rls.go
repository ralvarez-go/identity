// Package rls holds optional SQL that turns on row-level security by pool, the
// database half of tenant isolation. It is not applied by identity/migrate: a
// deployment opts in, after reading the roles it must connect with (see
// enable.sql). The stores set the pool parameter the policies read when they are
// built with the row-level-security option.
package rls

import _ "embed" // the SQL is embedded

//go:embed enable.sql
var enableSQL string

//go:embed disable.sql
var disableSQL string

// Enable returns the SQL that turns row-level security on for every tenant table
// and creates its pool_isolation policy. Run it once, after migrate up, as the
// table owner. Running it twice fails on the existing policies.
func Enable() string { return enableSQL }

// Disable returns the SQL that drops the policies and turns row-level security
// off. It is safe to run when Enable was never applied.
func Disable() string { return disableSQL }

const citextLeakproofSQL = `ALTER FUNCTION citext_eq(citext, citext) LEAKPROOF;
`

// CitextLeakproof returns the statement that marks citext's equality function
// LEAKPROOF. Run it as a superuser, once, in the database, and only if you accept
// the trade-off below.
//
// With the policies on, Postgres will not use an index for a condition whose
// operator is not leakproof, because such a condition could reveal rows the
// policy hides through an error message. users.email is citext and citext_eq is
// not leakproof, so the lookup by email falls back to scanning the pool's users:
// measured 5.8 ms against 41 µs with 20,000 users in the pool, and it grows with
// the pool. Marking the function leakproof restores the index (54 µs). It is a
// claim that comparing two addresses cannot leak either through an error, which
// holds for valid strings but is the DBA's call, and a managed database that does
// not give superuser cannot run it; there, keep the lookup off the policy or
// denormalise a text key.
func CitextLeakproof() string { return citextLeakproofSQL }
