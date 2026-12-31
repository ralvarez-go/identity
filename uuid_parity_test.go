package identity_test

import (
	"strings"
	"testing"
	"uuid"
)

// TestUUIDStdlibParity pins the stdlib uuid behavior the invitation code
// relies on after migrating off github.com/google/uuid: NewV7 yields an
// RFC 9562 version 7 UUID whose canonical lowercase String form round-trips
// through Parse, and Parse rejects malformed input the way
// validateInvitationRoles expects.
func TestUUIDStdlibParity(t *testing.T) {
	t.Parallel()
	id := uuid.NewV7()
	s := id.String()
	if len(s) != 36 {
		t.Fatalf("String() length = %d, want 36: %q", len(s), s)
	}
	if s != strings.ToLower(s) {
		t.Errorf("String() not lowercase: %q", s)
	}
	if v := id[6] >> 4; v != 7 {
		t.Errorf("version = %d, want 7 (RFC 9562)", v)
	}
	if vv := id[8] & 0xc0; vv != 0x80 {
		t.Errorf("variant = %#08b, want RFC 4122 (10xxxxxx)", id[8]&0xc0)
	}
	got, err := uuid.Parse(s)
	if err != nil {
		t.Fatalf("Parse(%q): %v", s, err)
	}
	if got != id {
		t.Errorf("Parse round-trip = %v, want %v", got, id)
	}
	if _, err := uuid.Parse("not-a-uuid"); err == nil {
		t.Error("Parse accepted malformed input, want error")
	}
}
