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
