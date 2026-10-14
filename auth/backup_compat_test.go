package auth

import (
	"context"
	"regexp"
	"testing"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

var newBackupCodeRE = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$`)

func TestRegenerateBackupCodes_NewFormat(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser(userA))
	codes, err := r.svc.RegenerateBackupCodes(context.Background(), userA)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != DefaultBackupCodeCount {
		t.Fatalf("got %d codes", len(codes))
	}
	for _, c := range codes {
		if !newBackupCodeRE.MatchString(c) {
			t.Fatalf("code %q is not xxxx-xxxx-xxxx-xxxx over the 32-char alphabet", c)
		}
	}
}

func TestValidateBackupCode_LegacyEightCharStillWorks(t *testing.T) {
	t.Parallel()
	r := newRig(Config{}, totpUser(userA))
	ctx := context.Background()
	if err := r.backup.SaveBackupCodes(ctx, userA, []string{tokenhash.Sum("ABCD2345")}); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.ValidateBackupCode(ctx, userA, "abcd-2345"); err != nil {
		t.Fatalf("legacy code rejected: %v", err)
	}
	if err := r.svc.ValidateBackupCode(ctx, userA, "ABCD2345"); err == nil {
		t.Fatal("legacy code reusable")
	}
}
