package password

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestNeedsRehash(t *testing.T) {
	t.Parallel()
	low, err := New(bcrypt.MinCost).Hash("pw")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	current := New(bcrypt.MinCost + 1)

	if !current.NeedsRehash(low) {
		t.Error("NeedsRehash(lower-cost hash) = false, want true")
	}
	fresh, err := current.Hash("pw")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if current.NeedsRehash(fresh) {
		t.Error("NeedsRehash(current-cost hash) = true, want false")
	}
	if !current.NeedsRehash("not-a-bcrypt-hash") {
		t.Error("NeedsRehash(malformed hash) = false, want true")
	}
}
