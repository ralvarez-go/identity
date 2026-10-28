package argon2id_test

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/password"
	"github.com/ralvarezdev/identity/v2/identitytest"
)

// TestLoginMovesABcryptUserToArgon2id walks the migration the package exists for:
// a user whose hash is bcrypt signs in under the Argon2id hasher and ends up with
// an Argon2id hash.
func TestLoginMovesABcryptUserToArgon2id(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t, identitytest.WithHasher(fast(t, nil)))

	// A user created before the move: their stored hash is bcrypt.
	u := svc.CreateUser(t, "mover@example.com")
	legacy, err := password.New(bcrypt.MinCost).Hash(svc.Password)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.Users.SetPasswordHash(ctx, u.ID, legacy, time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err = svc.Login(ctx, "mover@example.com", svc.Password, auth.DeviceInfo{}); err != nil {
		t.Fatalf("login with a bcrypt hash: %v", err)
	}
	stored, err := svc.Users.FindByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored.PasswordHash, "$argon2id$") {
		t.Fatalf("hash after login = %.12q, want it re-hashed with Argon2id", stored.PasswordHash)
	}
	if _, err = svc.Login(ctx, "mover@example.com", svc.Password, auth.DeviceInfo{}); err != nil {
		t.Errorf("login after the rehash: %v", err)
	}
}

// TestAServiceOnArgon2idAcceptsLongPasswords checks the service lifts bcrypt's
// 72-byte cap when the hasher says it can, and that a prefix does not match.
func TestAServiceOnArgon2idAcceptsLongPasswords(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	svc := identitytest.NewTestService(t, identitytest.WithHasher(fast(t, nil)))
	long := strings.Repeat("long passphrase ", 8) // 128 bytes
	if _, err := svc.Service.CreateUser(ctx, "verbose@example.com", long, "N"); err != nil {
		t.Fatalf("a %d-byte password: %v", len(long), err)
	}
	if _, err := svc.Login(ctx, "verbose@example.com", long, auth.DeviceInfo{}); err != nil {
		t.Errorf("login with the long password: %v", err)
	}
	if _, err := svc.Login(ctx, "verbose@example.com", long[:72], auth.DeviceInfo{}); err == nil {
		t.Error("the first 72 bytes of the password must not log in")
	}
	if _, err := svc.Service.CreateUser(ctx, "huge@example.com", strings.Repeat("x", 2000), "Huge"); err == nil {
		t.Error("a password past the hasher's limit must be refused")
	}
}
