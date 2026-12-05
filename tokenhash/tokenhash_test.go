package tokenhash_test

import (
	"errors"
	"strings"
	"testing"

	"go.ralva.dev/identity/v3/tokenhash"
)

func TestSum_KnownVector(t *testing.T) {
	t.Parallel()

	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := tokenhash.Sum("abc"); got != want {
		t.Errorf("Sum(abc) = %s, want %s", got, want)
	}
	if tokenhash.Sum("a") == tokenhash.Sum("b") {
		t.Error("distinct inputs hashed to the same digest")
	}
}

// A digest that names no scheme is the first one, and an unknown one never
// matches: a later scheme can be written beside the rows of this one.
func TestSchemeOfAndMatches(t *testing.T) {
	t.Parallel()
	stored := tokenhash.Sum("secret")
	for _, value := range []string{stored, "sha256:" + stored} {
		scheme, err := tokenhash.SchemeOf(value)
		if err != nil || scheme != tokenhash.SHA256 {
			t.Errorf("SchemeOf(%.10q) = %q, %v", value, scheme, err)
		}
		if !tokenhash.Matches("secret", value) {
			t.Errorf("Matches(%.10q) = false", value)
		}
		if tokenhash.Matches("other", value) {
			t.Errorf("Matches of another secret against %.10q", value)
		}
	}
	for _, value := range []string{"", "secret", "sha3:" + stored, "sha256:", stored[:63], strings.ToUpper(stored)} {
		if _, err := tokenhash.SchemeOf(value); !errors.Is(err, tokenhash.ErrUnknownScheme) {
			t.Errorf("SchemeOf(%.10q) = %v, want ErrUnknownScheme", value, err)
		}
		if tokenhash.Matches("secret", value) {
			t.Errorf("Matches(%.10q) = true", value)
		}
	}
}
