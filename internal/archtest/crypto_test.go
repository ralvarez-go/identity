package archtest

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	stdslices "slices"
	"strconv"
	"strings"
	"testing"
)

// cryptoPrefixes are the import paths that bring in a cryptographic primitive or
// a library that chooses one.
var cryptoPrefixes = []string{
	"crypto",
	"golang.org/x/crypto",
	"filippo.io/",
	"github.com/cloudflare/circl",
	"github.com/golang-jwt/",
	"github.com/go-jose/",
	"github.com/go-webauthn/",
	"github.com/pquerna/otp",
}

// cryptoHomes are the packages that may import them: the adapters that implement
// a scheme, and tokenhash, which defines one. Replacing an algorithm should mean
// changing one of these (ADR 0012).
var cryptoHomes = []string{
	"auth/argon2id", "auth/hibp", "auth/jwt", "auth/password", "auth/totp", "auth/webauthn", "tokenhash",
}

// cryptoExceptions are the crypto imports elsewhere that exist today. The list
// may only shrink: remove a line when its import goes, and put a new need in a
// package of cryptoHomes behind a port instead of adding one.
var cryptoExceptions = []string{
	". crypto/rand",
	". crypto/sha256",
	". crypto/subtle",
	"auth crypto/hmac",
	"auth crypto/rand",
	"auth crypto/sha256",
	"auth/postgres crypto/sha256",
	"identitytest crypto/ecdsa",
	"identitytest crypto/elliptic",
	"identitytest crypto/rand",
	"identitytest crypto/sha256",
	"identitytest github.com/pquerna/otp/totp",
	"identitytest golang.org/x/crypto/bcrypt",
	"internal/cli crypto/ed25519",
	"internal/cli crypto/rand",
	"oauth crypto/rand",
	"pat crypto/rand",
	"serviceaccount crypto/rand",
}

// TestCryptoImports_StayInTheirAdapters fails on a crypto import outside
// cryptoHomes that is not recorded, and on a record that no longer matches.
func TestCryptoImports_StayInTheirAdapters(t *testing.T) {
	t.Parallel()

	found := cryptoImportsOutsideHomes(t)
	for _, use := range found {
		if !stdslices.Contains(cryptoExceptions, use) {
			t.Errorf("new crypto import outside the crypto packages: %s", use)
		}
	}
	for _, recorded := range cryptoExceptions {
		if !stdslices.Contains(found, recorded) {
			t.Errorf("exception no longer needed, delete it: %s", recorded)
		}
	}
}

func TestIsCryptoImport(t *testing.T) {
	t.Parallel()

	for imp, want := range map[string]bool{
		"crypto": true, "crypto/sha256": true, "crypto/mldsa": true, "golang.org/x/crypto/argon2": true,
		"github.com/golang-jwt/jwt/v5": true, "cryptography": false, "go.ralva.dev/identity/v3/tokenhash": false,
	} {
		if got := isCryptoImport(imp); got != want {
			t.Errorf("isCryptoImport(%q) = %t", imp, got)
		}
	}
}

// isCryptoImport reports whether imp is a prefix of cryptoPrefixes or below one.
func isCryptoImport(imp string) bool {
	return stdslices.ContainsFunc(cryptoPrefixes, func(prefix string) bool {
		if strings.HasSuffix(prefix, "/") {
			return strings.HasPrefix(imp, prefix)
		}

		return imp == prefix || strings.HasPrefix(imp, prefix+"/")
	})
}

// cryptoImportsOutsideHomes lists "<package> <import>" for every crypto import of
// a non-test file of this module outside cryptoHomes, internal and cmd included.
// Every file counts, whatever its build constraints.
func cryptoImportsOutsideHomes(t *testing.T) []string {
	t.Helper()

	var uses []string
	files := token.NewFileSet()
	scanned := 0
	err := filepath.WalkDir(moduleRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == moduleRoot {
				return nil
			}
			// A directory with its own go.mod is another module.
			_, statErr := os.Stat(filepath.Join(path, "go.mod"))
			if statErr == nil || strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" {
				return filepath.SkipDir
			}

			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(moduleRoot, filepath.Dir(path))
		if err != nil {
			return fmt.Errorf("relative path %s: %w", path, err)
		}
		pkg := filepath.ToSlash(rel)
		file, err := parser.ParseFile(files, path, nil, parser.ImportsOnly)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		scanned++
		if stdslices.Contains(cryptoHomes, pkg) {
			return nil
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return fmt.Errorf("import of %s: %w", path, err)
			}
			if use := pkg + " " + imp; isCryptoImport(imp) && !stdslices.Contains(uses, use) {
				uses = append(uses, use)
			}
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if scanned < 100 {
		t.Fatalf("scanned %d files; the check would pass vacuously", scanned)
	}
	stdslices.Sort(uses)

	return uses
}
