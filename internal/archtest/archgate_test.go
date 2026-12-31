package archtest

import (
	goslices "slices"
	"strings"
	"testing"

	"go.ralva.dev/repokit/archgate"
)

const (
	// agModulePath is the module's import path.
	agModulePath = "go.ralva.dev/identity/v3"
	// moduleRoot is the module root relative to this package.
	moduleRoot = "../.."
	// agTestSupport is the test-support package.
	agTestSupport = "identitytest"
)

// agSlices are the bounded contexts.
var agSlices = []string{"user", "auth", "pat", "org", "serviceaccount", "oauth", "invitation"}

// agDriverPrefixes are imports a slice root or tokenhash must never take.
var agDriverPrefixes = []string{
	"database/sql", "net/http", "github.com/jackc/", "github.com/valkey-io/", "github.com/redis/",
	"github.com/go-webauthn/", "github.com/golang-jwt/", "github.com/pressly/goose",
	"golang.org/x/crypto/",
}

// agRank is the rank of a package, lowest first: the leaves, a slice root, the
// root package, an adapter, and test support last. An unranked package is
// outside the architecture and is not read.
func agRank(pkg string) (int, bool) {
	switch {
	case pkg == "tokenhash" || agIsMigrations(pkg):
		return 0, true
	case goslices.Contains(agSlices, pkg):
		return 1, true
	case pkg == ".":
		return 2, true
	case agIsAdapter(pkg):
		return 3, true
	case pkg == agTestSupport || strings.HasPrefix(pkg, agTestSupport+"/"):
		return 5, true
	default:
		return 0, false
	}
}

// agSliceOf returns the slice a package belongs to, or "".
func agSliceOf(pkg string) string {
	first, _, _ := strings.Cut(pkg, "/")
	if goslices.Contains(agSlices, first) {
		return first
	}

	return ""
}

// agIsMigrations reports whether pkg is a migrations package: the core one or
// a slice's.
func agIsMigrations(pkg string) bool {
	return pkg == "migrations" || strings.HasSuffix(pkg, "/migrations")
}

// agIsAdapter reports whether pkg is below a slice root.
func agIsAdapter(pkg string) bool {
	return agSliceOf(pkg) != "" && !goslices.Contains(agSlices, pkg)
}

// agRules is the import-direction table.
func agRules() []archgate.Rule {
	var rules []archgate.Rule
	for _, from := range agSlices {
		for _, to := range agSlices {
			if from == to {
				continue
			}
			rules = append(rules, archgate.Rule{
				Name: "slice:" + from + "->" + to, From: from + "/**", To: to + "/**",
				Reason: "slices do not import each other; declare a port",
			})
		}
	}
	for _, s := range agSlices {
		rules = append(rules, archgate.Rule{
			Name: "adapter:" + s, From: s + "/*", To: s + "/*",
			Reason: "an adapter imports its own slice only",
		})
	}
	for _, root := range append(goslices.Clone(agSlices), "tokenhash") {
		for _, prefix := range agDriverPrefixes {
			rules = append(rules, archgate.Rule{
				Name: "driver:" + root, From: root, To: agPrefixPattern(prefix),
				Reason: "a slice root must not import a driver or transport",
			})
		}
	}
	rules = append(rules,
		archgate.Rule{
			Name: "core-migrations", From: "**", To: "migrations",
			Reason: "a slice must not import the core migrations; each slice ships its own",
		},
		archgate.Rule{
			Name: "outbox", From: "**", To: "go.ralva.dev/lib/outbox/**",
			Reason: "only outboxevents (and test support) may import the outbox kit",
		},
	)

	return rules
}

// agPrefixPattern turns an import prefix into a pattern that matches the path
// and everything below it.
func agPrefixPattern(prefix string) string {
	return strings.TrimSuffix(prefix, "/") + "/**"
}

// agExceptions is the baseline: it may only shrink.
func agExceptions() map[archgate.Edge]string {
	return map[archgate.Edge]string{
		{From: "migrate", To: "migrations"}:                          "the migration command applies the core migrations",
		{From: "outboxevents", To: "go.ralva.dev/lib/outbox"}:        "the events writer is the one outbox consumer",
		{From: "identitytest", To: "go.ralva.dev/lib/outbox/memory"}: "test support wires the in-memory outbox",
	}
}

// TestArchgate runs the import-direction table over the module.
func TestArchgate(t *testing.T) {
	t.Parallel()

	cfg := archgate.Config{
		ModulePath: agModulePath,
		Root:       moduleRoot,
		Rules:      agRules(),
		Rank:       agRank,
		Exceptions: agExceptions(),
	}
	findings, err := archgate.Check(cfg)
	if err != nil {
		t.Fatalf("archgate: %v", err)
	}
	for _, f := range findings {
		t.Errorf("%s [%s]: %s", f.Edge, f.Rule, f.Reason)
	}
}
