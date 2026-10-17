package auth

import "testing"

func TestTOTPSealer_SealsOpensAndIsIdempotent(t *testing.T) {
	t.Parallel()
	sealer := NewTOTPSealer(xorBox{})

	sealed, err := sealer.Seal("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !IsSealedTOTPSecret(sealed) || sealed == "JBSWY3DPEHPK3PXP" {
		t.Fatalf("sealed = %q, want a prefixed value that differs from the secret", sealed)
	}
	again, err := sealer.Seal(sealed)
	if err != nil || again != sealed {
		t.Errorf("sealing a sealed value = %q, %v; want it unchanged", again, err)
	}
	if empty, err := sealer.Seal(""); err != nil || empty != "" {
		t.Errorf("empty = %q, %v; want empty", empty, err)
	}
	plain, err := sealer.Open(sealed)
	if err != nil || plain != "JBSWY3DPEHPK3PXP" {
		t.Errorf("open = %q, %v; want the secret back", plain, err)
	}
	if legacy, err := sealer.Open("PLAINSECRET"); err != nil || legacy != "PLAINSECRET" {
		t.Errorf("open plain = %q, %v; want it as it is", legacy, err)
	}
	if _, err := NewTOTPSealer(nil).Open(sealed); err == nil {
		t.Error("opening a sealed secret without a box must fail")
	}
}

func TestTOTPSealer_MatchesTheServicesStoredForm(t *testing.T) {
	t.Parallel()
	r := newRig(Config{})
	svc := r.svc.WithExtensions(Extensions{SecretBox: xorBox{}})

	fromService, err := svc.SealTOTPSecret("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("service seal: %v", err)
	}
	fromSealer, err := NewTOTPSealer(xorBox{}).Seal("JBSWY3DPEHPK3PXP")
	if err != nil || fromSealer != fromService {
		t.Errorf("sealer = %q, service = %q; the stored form must be the same", fromSealer, fromService)
	}
}
