// Package archtest holds the import-direction gate for the identity module. It
// reads each package's direct imports with go/build, so it needs no module
// resolution and runs as part of the unit tests.
package archtest

import (
	"fmt"
	"go/build"
	"io/fs"
	"path/filepath"
	slices0 "slices"
	"sort"
	"strings"
	"testing"
)

const (
	// modulePath is the module's import path.
	modulePath = "go.ralva.dev/identity/v3"
	// moduleRoot is the module root relative to this package's directory.
	moduleRoot = "../.."
	// testSupport is the package that wires the in-memory adapters for
	// consumers' tests. Production packages must not import it.
	testSupport = "identitytest"
)

// slices are the bounded contexts. Each owns its model, ports and use cases in
// its root package; adapters are subpackages named for their technology.
var slices = []string{"user", "auth", "pat", "org", "serviceaccount", "oauth"}

// driverPrefixes are imports a slice root or tokenhash must never take: a
// driver, a cache client, a crypto library or a transport.
var driverPrefixes = []string{
	"database/sql", "net/http", "github.com/jackc/", "github.com/valkey-io/", "github.com/redis/",
	"github.com/go-webauthn/", "github.com/golang-jwt/", "github.com/pressly/goose",
	"golang.org/x/crypto/",
}

// knownViolations is the recorded baseline: it may only shrink, and an entry
// that no longer matches a real edge fails the test.
var knownViolations = map[edge]string{}

// edge is one package-to-import dependency, relative to the module root. The
// module root package is ".".
type edge struct {
	from string
	to   string
}

// TestImportDirection enforces, across the whole module:
//   - a slice root imports no adapter package and no driver;
//   - slices do not import each other (auth declares the ports it needs; the
//     root package wires them);
//   - an adapter imports its own slice and nothing from another adapter;
//   - tokenhash imports nothing from the module;
//   - a migrations package (core's or a slice's) is a leaf: it embeds SQL and
//     imports nothing from the module;
//   - a slice does not import the core migrations; each slice owns its own;
//   - the module root (package identity) imports slice roots, never an adapter;
//   - only tests import identitytest, the test-support package.
func TestImportDirection(t *testing.T) {
	t.Parallel()

	found := make(map[edge]string)
	for _, dir := range packageDirs(t) {
		info, err := build.ImportDir(filepath.Join(moduleRoot, dir), 0)
		if err != nil {
			t.Fatalf("import %s: %v", dir, err)
		}
		for _, imp := range info.Imports {
			to, ok := strings.CutPrefix(imp, modulePath)
			if !ok {
				if reason := externalViolation(dir, imp); reason != "" {
					found[edge{dir, imp}] = reason
				}
				continue
			}
			to = strings.TrimPrefix(to, "/")
			if to == "" {
				to = "."
			}
			if reason := internalViolation(dir, to); reason != "" {
				found[edge{dir, to}] = reason
			}
		}
	}

	for _, e := range sortedEdges(found) {
		if _, known := knownViolations[e]; !known {
			t.Errorf("%s imports %s: %s", e.from, e.to, found[e])
		}
	}
	for _, e := range sortedEdges(knownViolations) {
		if _, still := found[e]; !still {
			t.Errorf("stale baseline entry %s -> %s: remove it from knownViolations", e.from, e.to)
		}
	}
}

// externalViolation reports why a package may not import a third-party path.
func externalViolation(from, imp string) string {
	// The outbox kit is imported by one adapter only: the root names its own
	// EventWriter port, so every consumer does not inherit the kit.
	if strings.HasPrefix(imp, "go.ralva.dev/lib/outbox") &&
		from != "outboxevents" && from != testSupport && !strings.HasPrefix(from, testSupport+"/") {
		return "only outboxevents (and test support) may import go.ralva.dev/lib/outbox"
	}
	if !isSliceRoot(from) && from != "tokenhash" {
		return ""
	}
	for _, p := range driverPrefixes {
		if strings.HasPrefix(imp, p) {
			return "a slice root must not import a driver or transport"
		}
	}
	return ""
}

// internalViolation reports why from may not import another package of this
// module, or "" when the edge is allowed.
func internalViolation(from, to string) string {
	fromSlice := sliceOf(from)
	toSlice := sliceOf(to)
	switch {
	case from == "tokenhash":
		return "tokenhash is a leaf and imports nothing from the module"
	case isMigrations(from):
		return "a migrations package is a leaf: it embeds SQL and imports nothing from the module"
	case from != testSupport && (to == testSupport || strings.HasPrefix(to, testSupport+"/")):
		return "identitytest is test support; production packages must not import it"
	case to == "migrations" && fromSlice != "":
		return "a slice must not import the core migrations; each slice ships its own"
	case from == ".":
		if isAdapter(to) {
			return "the root package wires slice roots and must not import an adapter"
		}
	case isSliceRoot(from):
		if isAdapter(to) {
			return "a slice root must not import an adapter"
		}
		if toSlice != "" && toSlice != fromSlice {
			return "slices do not import each other; declare a port"
		}
	case fromSlice != "" && isAdapter(from):
		if toSlice != "" && toSlice != fromSlice {
			return "an adapter imports its own slice only"
		}
		if isAdapter(to) && to != from && !strings.HasPrefix(from, to+"/") && !strings.HasPrefix(to, from+"/") {
			return "an adapter must not import another adapter"
		}
	}
	return ""
}

// TestInternalViolation_IdentitytestIsTestOnly covers the rule the directory
// walk cannot see directly: build.ImportDir lists production imports only, so
// this asserts the reason for a production package, including an adapter.
func TestInternalViolation_IdentitytestIsTestOnly(t *testing.T) {
	t.Parallel()

	for _, from := range []string{".", "user", "user/postgres", "auth/valkey"} {
		if reason := internalViolation(from, testSupport); reason == "" {
			t.Errorf("%s may import %s", from, testSupport)
		}
		if reason := internalViolation(from, testSupport+"/helper"); reason == "" {
			t.Errorf("%s may import a %s subpackage", from, testSupport)
		}
	}
	if reason := internalViolation(testSupport, "user"); reason != "" {
		t.Errorf("identitytest must be able to import a slice root: %s", reason)
	}
	if reason := internalViolation(testSupport, "."); reason != "" {
		t.Errorf("identitytest must be able to import the root: %s", reason)
	}
}

// TestInternalViolation_MigrationsAreLeaves covers the migration rules a slice
// and the core add (ADR 0001): a migrations package holds only embedded SQL, and
// a slice ships its own instead of importing the core's.
func TestInternalViolation_MigrationsAreLeaves(t *testing.T) {
	t.Parallel()

	for _, from := range []string{"migrations", "user/migrations"} {
		if reason := internalViolation(from, "user"); reason == "" {
			t.Errorf("%s may import a slice root", from)
		}
		if reason := internalViolation(from, "."); reason == "" {
			t.Errorf("%s may import the module root", from)
		}
	}
	for _, from := range []string{"user", "user/postgres", "auth"} {
		if reason := internalViolation(from, "migrations"); reason == "" {
			t.Errorf("%s may import the core migrations", from)
		}
	}
	if reason := internalViolation("migrate", "migrations"); reason != "" {
		t.Errorf("migrate must be able to import the core migrations: %s", reason)
	}
	if reason := internalViolation(".", "user/migrations"); reason == "" {
		t.Error("the root may import a slice's migrations; the consumer wires them")
	}
}

// sliceOf returns the slice a package belongs to, or "".
func sliceOf(pkg string) string {
	first, _, _ := strings.Cut(pkg, "/")
	for _, s := range slices {
		if first == s {
			return s
		}
	}
	return ""
}

// isSliceRoot reports whether pkg is exactly a slice's root package.
func isSliceRoot(pkg string) bool {
	return slices0.Contains(slices, pkg)
}

// isAdapter reports whether pkg is a package below a slice root.
func isAdapter(pkg string) bool {
	return sliceOf(pkg) != "" && !isSliceRoot(pkg)
}

// isMigrations reports whether pkg is a migrations package: core's or a slice's.
func isMigrations(pkg string) bool {
	return pkg == "migrations" || strings.HasSuffix(pkg, "/migrations")
}

// packageDirs lists every Go package directory of the module, relative to the
// module root, excluding internal and generated tooling.
func packageDirs(t *testing.T) []string {
	t.Helper()

	var dirs []string
	err := filepath.WalkDir(moduleRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		name := d.Name()
		if path != moduleRoot &&
			(strings.HasPrefix(name, ".") || name == "internal" || name == "cmd" || name == "docs") {
			return filepath.SkipDir
		}
		if _, berr := build.ImportDir(path, 0); berr != nil {
			return nil //nolint:nilerr // a directory without Go files is not a package
		}
		rel, rerr := filepath.Rel(moduleRoot, path)
		if rerr != nil {
			return fmt.Errorf("relative path %s: %w", path, rerr)
		}
		dirs = append(dirs, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(dirs) < 10 {
		t.Fatalf("found %d packages; the check would pass vacuously", len(dirs))
	}
	return dirs
}

// sortedEdges returns the keys of m in a stable order.
func sortedEdges[V any](m map[edge]V) []edge {
	out := make([]edge, 0, len(m))
	for e := range m {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].from != out[j].from {
			return out[i].from < out[j].from
		}
		return out[i].to < out[j].to
	})
	return out
}
