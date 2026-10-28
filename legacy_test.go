package identity_test

import (
	"context"
	"testing"
	"time"

	"github.com/ralvarezdev/identity/v2/identitytest"
)

func TestLegacyDataReport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc := identitytest.NewTestService(t)
	u := svc.CreateUser(t, "legacy@example.com")
	now := time.Now()
	if err := svc.Users.SetTOTPSecret(ctx, u.ID, "JBSWY3DPEHPK3PXP", now); err != nil {
		t.Fatal(err)
	}
	if err := svc.Users.EnableTOTP(ctx, u.ID, now); err != nil {
		t.Fatal(err)
	}
	// No pepper is configured, so these are the legacy hashes a deployment
	// migrating to a keyring still holds.
	if err := svc.Store.SaveBackupCodes(ctx, u.ID, []string{"h2:abc", "deadbeef"}); err != nil {
		t.Fatal(err)
	}

	report, err := svc.LegacyDataReport(ctx)
	if err != nil {
		t.Fatalf("LegacyDataReport: %v", err)
	}
	if report.PlaintextTOTPSecrets != 1 {
		t.Errorf("PlaintextTOTPSecrets = %d, want 1", report.PlaintextTOTPSecrets)
	}
	if report.LegacyBackupCodes != 2 {
		t.Errorf("LegacyBackupCodes = %d, want 2", report.LegacyBackupCodes)
	}
	if report.PasswordHashes.Bcrypt != 1 {
		t.Errorf("PasswordHashes = %+v, want one bcrypt", report.PasswordHashes)
	}
}
