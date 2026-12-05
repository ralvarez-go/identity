package totp_test

import (
	"errors"
	"strings"
	"testing"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/totp"
)

// newSealer returns a sealer over a fresh single-key box.
func newSealer(t *testing.T) *auth.TOTPSealer {
	t.Helper()
	box, err := totp.NewSecretBox([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("new box: %v", err)
	}

	return auth.NewTOTPSealer(box)
}

func TestBoundSecretOpensOnlyForItsOwner(t *testing.T) {
	t.Parallel()
	sealer := newSealer(t)
	owner := auth.SecretBinding{Purpose: auth.PurposeTOTPSecret, PoolID: "pool-a", UserID: "alice"}
	sealed, err := sealer.SealFor(owner, "JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("SealFor: %v", err)
	}
	if !strings.HasPrefix(sealed, "enc:v1:gcm-aad:") {
		t.Fatalf("sealed = %q, want the labelled scheme", sealed)
	}
	if plain, openErr := sealer.OpenFor(owner, sealed); openErr != nil || plain != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("OpenFor its owner = %q, %v", plain, openErr)
	}

	others := map[string]auth.SecretBinding{
		"another user":    {Purpose: owner.Purpose, PoolID: owner.PoolID, UserID: "mallory"},
		"another pool":    {Purpose: owner.Purpose, PoolID: "pool-b", UserID: owner.UserID},
		"another purpose": {Purpose: auth.PurposeOAuthTokens, PoolID: owner.PoolID, UserID: owner.UserID},
	}
	for name, other := range others {
		if _, openErr := sealer.OpenFor(other, sealed); openErr == nil {
			t.Errorf("OpenFor %s succeeded", name)
		}
	}
	if _, err = sealer.Open(sealed); !errors.Is(err, auth.ErrSecretBindingRequired) {
		t.Errorf("Open = %v, want ErrSecretBindingRequired", err)
	}
	// Dropping the label must not turn it into a value of the first scheme.
	if _, err = sealer.Open(strings.Replace(sealed, "gcm-aad:", "", 1)); err == nil {
		t.Error("a bound ciphertext opened as unbound")
	}
}

func TestResealForMovesOldValuesToTheBoundScheme(t *testing.T) {
	t.Parallel()
	sealer := newSealer(t)
	owner := auth.SecretBinding{Purpose: auth.PurposeTOTPSecret, PoolID: "pool-a", UserID: "alice"}
	unbound, err := sealer.Seal("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	for name, old := range map[string]string{"unbound": unbound, "plain": "JBSWY3DPEHPK3PXP"} {
		if plain, openErr := sealer.OpenFor(owner, old); openErr != nil || plain != "JBSWY3DPEHPK3PXP" {
			t.Errorf("%s: OpenFor = %q, %v", name, plain, openErr)
		}
		moved, changed, resealErr := sealer.ResealFor(owner, old)
		if resealErr != nil || !changed || !strings.Contains(moved, ":gcm-aad:") {
			t.Fatalf("%s: ResealFor = %q, %v, %v", name, moved, changed, resealErr)
		}
		if _, again, againErr := sealer.ResealFor(owner, moved); againErr != nil || again {
			t.Errorf("%s: second ResealFor changed %v, %v", name, again, againErr)
		}
	}
}
