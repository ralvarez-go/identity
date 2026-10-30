package deploycheck

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ralvarezdev/identity/v2/migrations/rls"
)

// poolSetting is the setting the policies read.
const poolSetting = "app.pool_id"

// castPattern matches a type cast in a deparsed expression.
var castPattern = regexp.MustCompile(`::[a-z_]+(\[\])?`)

// expectedPredicate is the policy expression for a table that compares column to
// the pool setting, in the form the policies in enable.sql are written.
func expectedPredicate(column string) string {
	return fmt.Sprintf("(%s = nullif(current_setting('%s', true), '')::uuid)", column, poolSetting)
}

// normalize reduces a deparsed expression to what it says, so the form Postgres
// prints (extra parentheses, explicit casts, case) does not matter.
func normalize(expr string) string {
	expr = strings.ToLower(castPattern.ReplaceAllString(expr, ""))
	expr = strings.NewReplacer(" ", "", "\n", "", "\t", "", "(", "", ")", "").Replace(expr)

	return expr
}

// policyProblems lists what is wrong with the policies on tables: a missing
// pool_isolation, one that is not the pool equality (or is not for every
// command, or is restrictive), and any other policy, which could widen it.
func policyProblems(areas []rls.Area, tables []string, policies []PolicyState) []string {
	column := map[string]string{}
	extras := map[string][]rls.PolicySpec{}
	for _, a := range areas {
		for _, table := range a.Tables {
			column[table] = a.PoolColumn(table)
			extras[table] = a.ExtraPolicies[table]
		}
	}
	byTable := map[string][]PolicyState{}
	for _, p := range policies {
		byTable[p.Table] = append(byTable[p.Table], p)
	}

	var problems []string
	for _, table := range tables {
		var found bool
		for _, p := range byTable[table] {
			if p.Name != rls.PolicyName {
				if !isDeclaredExtra(p, extras[table]) {
					problems = append(problems, fmt.Sprintf("%s has another policy %q", table, p.Name))
				}
				continue
			}
			found = true
			if !matchesPoolEquality(p, column[table]) {
				problems = append(
					problems,
					fmt.Sprintf("%s: policy %s differs from the expected one", table, rls.PolicyName),
				)
			}
		}
		if !found {
			problems = append(problems, table+" has no "+rls.PolicyName+" policy")
		}
	}
	slices.Sort(problems)

	return problems
}

// matchesPoolEquality reports whether p is the policy enable.sql creates.
func matchesPoolEquality(p PolicyState, column string) bool {
	want := normalize(expectedPredicate(column))

	return p.Command == "ALL" && p.Permissive && normalize(p.Using) == want && normalize(p.WithCheck) == want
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
