package auth

import (
	"testing"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

func TestNewTrustedDeviceToken(t *testing.T) {
	t.Parallel()
	raw, hash := NewTrustedDeviceToken()
	if len(raw) != 43 {
		t.Errorf("raw length = %d, want 43", len(raw))
	}
	if hash != tokenhash.Sum(raw) {
		t.Errorf("hash does not match the raw token")
	}
	raw2, _ := NewTrustedDeviceToken()
	if raw2 == raw {
		t.Error("two tokens are identical")
	}
}
