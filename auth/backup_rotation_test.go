package auth

import (
	"errors"
	"strings"
	"testing"

	"github.com/ralvarezdev/identity/v2/tokenhash"
)

// backup keys are exactly MinSecretKeyBytes long; their content is irrelevant.
const (
	backupKeyV1 = "0123456789abcdef0123456789abcdef"
	backupKeyV2 = "fedcba9876543210fedcba9876543210"
)

// backupPepperCase is one row of TestValidate_BackupCodePeppers.
type backupPepperCase struct {
	wantErr error
	name    string
	cfg     Config
}

func TestBackupCodePeppers_RotateWithoutLosingOldCodes(t *testing.T) {
	t.Parallel()
	r := newRig(Config{
		BackupCodePeppers:       map[int][]byte{1: []byte(backupKeyV1)},
		BackupCodePepperVersion: 1,
	}, activeUser("u"))
	codes := []string{"K3M9-0XQ7-VH2B-P8TD", "J5N2-8RTW-4CXP-Q6YZ"}
	if err := r.svc.StoreBackupCodes(ctx, "u", codes); err != nil {
		t.Fatal(err)
	}
	if h := r.svc.hashBackupCode(normalizeBackupCode(codes[0])); !strings.HasPrefix(h, "h3:v1:") {
		t.Fatalf("hash = %q, want the v1 versioned form", h)
	}

	// Rotate: new codes use v2, and v1 stays in the ring for the stored ones.
	r.svc.cfg.BackupCodePeppers = map[int][]byte{
		1: []byte(backupKeyV1),
		2: []byte(backupKeyV2),
	}
	r.svc.cfg.BackupCodePepperVersion = 2
	if h := r.svc.hashBackupCode(normalizeBackupCode(codes[1])); !strings.HasPrefix(h, "h3:v2:") {
		t.Fatalf("hash = %q, want the v2 versioned form", h)
	}
	if err := r.svc.ValidateBackupCode(ctx, "u", codes[0]); err != nil {
		t.Fatalf("a v1 code after rotating to v2: %v", err)
	}

	// Retiring v1 makes the remaining v1 code unusable, as documented.
	delete(r.svc.cfg.BackupCodePeppers, 1)
	if err := r.svc.ValidateBackupCode(ctx, "u", codes[1]); !errors.Is(err, ErrBackupCodeInvalid) {
		t.Errorf("a code whose key was retired = %v, want ErrBackupCodeInvalid", err)
	}
}

func TestBackupCodePepper_LegacyFormsStillValidate(t *testing.T) {
	t.Parallel()
	const code = "K3M9-0XQ7-VH2B-P8TD"

	peppered := newRig(Config{BackupCodePepper: []byte(backupKeyV1)}, activeUser("h2"))
	if err := peppered.svc.StoreBackupCodes(ctx, "h2", []string{code}); err != nil {
		t.Fatal(err)
	}
	if h := peppered.svc.hashBackupCode(normalizeBackupCode(code)); !strings.HasPrefix(h, "h2:") {
		t.Fatalf("hash = %q, want the unversioned peppered form", h)
	}
	if err := peppered.svc.ValidateBackupCode(ctx, "h2", code); err != nil {
		t.Errorf("an h2 code = %v", err)
	}

	plain := newRig(Config{}, activeUser("plain"))
	if err := plain.svc.StoreBackupCodes(ctx, "plain", []string{code}); err != nil {
		t.Fatal(err)
	}
	if h := plain.svc.hashBackupCode(normalizeBackupCode(code)); h != tokenhash.Sum(normalizeBackupCode(code)) {
		t.Fatalf("hash = %q, want the legacy SHA-256", h)
	}
	if err := plain.svc.ValidateBackupCode(ctx, "plain", code); err != nil {
		t.Errorf("a legacy code = %v", err)
	}
}

func TestValidate_BackupCodePeppers(t *testing.T) {
	t.Parallel()

	cases := []backupPepperCase{
		{
			name:    "short key",
			cfg:     Config{BackupCodePeppers: map[int][]byte{1: []byte("short")}, BackupCodePepperVersion: 1},
			wantErr: ErrKeyTooShort,
		},
		{
			name:    "version zero",
			cfg:     Config{BackupCodePeppers: map[int][]byte{0: []byte(backupKeyV1)}},
			wantErr: ErrUnknownKeyVersion,
		},
		{
			name: "missing current version",
			cfg: Config{
				BackupCodePeppers:       map[int][]byte{1: []byte(backupKeyV1)},
				BackupCodePepperVersion: 2,
			},
			wantErr: ErrUnknownKeyVersion,
		},
		{
			name: "valid",
			cfg: Config{
				BackupCodePeppers:       map[int][]byte{1: []byte(backupKeyV1)},
				BackupCodePepperVersion: 1,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(tc.cfg, activeUser("u"))

			err := r.svc.Validate()
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}

				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Validate() = %v, want it to wrap %v", err, tc.wantErr)
			}
		})
	}
}
