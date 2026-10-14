package tokenhash_test

import (
	"testing"

	"github.com/ralvarezdev/identity/v2/tokenhash"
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
