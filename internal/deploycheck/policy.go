package deploycheck

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ralvarezdev/identity/v2/migrations/rls"
)

// castPattern matches a type cast in a deparsed expression.
var castPattern = regexp.MustCompile(`::[a-z_]+(\[\])?`)

// normalize reduces a deparsed expression to what it says, so the form Postgres
// prints (extra parentheses, explicit casts, case) does not matter.
func normalize(expr string) string {
	expr = strings.ToLower(castPattern.ReplaceAllString(expr, ""))
	expr = strings.NewReplacer(" ", "", "\n", "", "\t", "", "(", "", ")", "").Replace(expr)

	return expr
}

// policyProblems lists what is wrong with the policies on tables: a missing isolation policy, one
// that is not the expected predicate (or is not for every command, or is restrictive), and any
// other policy the area does not declare, which could widen it.
func policyProblems(areas []rls.Area, tables []string, policies []PolicyState) []string {
	isolation := map[string]rls.PolicySpec{}
	extras := map[string][]rls.PolicySpec{}
	for _, a := range areas {
		for _, table := range a.Tables {
			isolation[table] = a.IsolationPolicy(table)
			extras[table] = a.ExtraPolicies[table]
		}
	}
	byTable := map[string][]PolicyState{}
	for _, p := range policies {
		byTable[p.Table] = append(byTable[p.Table], p)
	}

	var problems []string
	for _, table := range tables {
		want := isolation[table]
		var found bool
		for _, p := range byTable[table] {
			if p.Name != want.Name {
				if !isDeclaredExtra(p, extras[table]) {
					problems = append(problems, fmt.Sprintf("%s has another policy %q", table, p.Name))
				}
				continue
			}
			found = true
			if !matchesIsolation(p, want) {
				problems = append(
					problems,
					fmt.Sprintf("%s: policy %s differs from the expected one", table, want.Name),
				)
			}
		}
		if !found {
			problems = append(problems, table+" has no "+want.Name+" policy")
		}
	}
	slices.Sort(problems)

	return problems
}

// matchesIsolation reports whether p is the isolation policy the area declares: for every
// command, permissive, with the expected predicate as both USING and WITH CHECK.
func matchesIsolation(p PolicyState, want rls.PolicySpec) bool {
	expected := normalize(want.Predicate)

	return p.Command == want.Command && p.Permissive &&
		normalize(p.Using) == expected && normalize(p.WithCheck) == expected
}

// isDeclaredExtra reports whether p is one of the extra policies its area creates
// on purpose: same name, command and predicate, and permissive.
func isDeclaredExtra(p PolicyState, specs []rls.PolicySpec) bool {
	for _, spec := range specs {
		if p.Name == spec.Name && p.Command == spec.Command && p.Permissive &&
			normalize(p.Using) == normalize(spec.Predicate) {
			return true
		}
	}

	return false
}
