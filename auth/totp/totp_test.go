package totp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/ralvarezdev/identity/v2/auth"
)

func TestAdapter_GenerateAndValidate(t *testing.T) {
	t.Parallel()
	a := New()
	secret, url, err := a.GenerateKey("issuer", "user@example.com")
	if err != nil || secret == "" || !strings.HasPrefix(url, "otpauth://") {
		t.Fatalf("GenerateKey = %q, %q, %v", secret, url, err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !a.ValidateCode(secret, code) {
		t.Error("current code rejected")
	}
	if a.ValidateCode(secret, "000000") && code != "000000" {
		t.Error("wrong code accepted")
	}
}

func TestAdapter_GenerateBackupCodes(t *testing.T) {
	t.Parallel()
	codes, err := New().GenerateBackupCodes(10)
	if err != nil || len(codes) != 10 {
		t.Fatalf("got %d codes, err %v", len(codes), err)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != BackupCodeLength || strings.Trim(c, BackupCodeAlphabet) != "" || seen[c] {
			t.Errorf("bad or duplicate code %q", c)
		}
		seen[c] = true
	}
}

func TestSecretBox_RoundTripAndTamper(t *testing.T) {
	t.Parallel()
	box, err := NewSecretBox(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := box.Seal("JBSWY3DPEHPK3PXP")
	b, _ := box.Seal("JBSWY3DPEHPK3PXP")
	if a == b {
		t.Error("nonce reused: identical ciphertexts")
	}
	got, err := box.Open(a)
	if err != nil || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	for name, in := range map[string]string{"garbage": "!!", "short": "AAAA", "tampered": a[:len(a)-2] + "AA"} {
		if _, err := box.Open(in); !errors.Is(err, ErrInvalidCiphertext) {
			t.Errorf("%s: Open err = %v, want ErrInvalidCiphertext", name, err)
		}
	}
	if _, err := NewSecretBox([]byte("short")); err == nil {
		t.Error("bad key length accepted")
	}
}

func TestSecretBox_KeyringRotation(t *testing.T) {
	t.Parallel()
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	legacy, err := NewSecretBox(k1)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := legacy.Seal("SECRET")

	ring, err := NewKeyringSecretBox(2, map[int][]byte{1: k1, 2: k2})
	if err != nil {
		t.Fatal(err)
	}
	if ring.CurrentVersion() != 2 {
		t.Fatalf("current = %d, want 2", ring.CurrentVersion())
	}
	if got, err := ring.OpenVersion(1, old); err != nil || got != "SECRET" {
		t.Fatalf("legacy v1 = %q, %v", got, err)
	}
	fresh, _ := ring.Seal("SECRET")
	if got, err := ring.Open(fresh); err != nil || got != "SECRET" {
		t.Fatalf("new write = %q, %v", got, err)
	}
	if _, err := ring.OpenVersion(1, fresh); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("a v2 value opened as v1: err = %v, want ErrInvalidCiphertext", err)
	}
	if _, err := ring.OpenVersion(2, fresh[:len(fresh)-2]+"AA"); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("tampered: err = %v, want ErrInvalidCiphertext", err)
	}

	retired, _ := NewKeyringSecretBox(2, map[int][]byte{2: k2})
	if _, err := retired.OpenVersion(1, old); !errors.Is(err, auth.ErrUnknownKeyVersion) {
		t.Errorf("retired v1: err = %v, want ErrUnknownKeyVersion", err)
	}
	if _, err := ring.OpenVersion(9, old); !errors.Is(err, auth.ErrUnknownKeyVersion) {
		t.Errorf("unknown v9: err = %v, want ErrUnknownKeyVersion", err)
	}
	for name, cfg := range map[string]struct {
		keys    map[int][]byte
		current int
	}{
		"current missing": {map[int][]byte{1: k1}, 2},
		"version zero":    {map[int][]byte{0: k1}, 0},
		"short key":       {map[int][]byte{1: []byte("short")}, 1},
	} {
		if _, err := NewKeyringSecretBox(cfg.current, cfg.keys); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestTOTPSealer_RotatesLazily(t *testing.T) {
	t.Parallel()
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	v1, _ := NewSecretBox(k1)
	stored, err := auth.NewTOTPSealer(v1).Seal("SECRET")
	if err != nil || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("legacy stored = %q, %v", stored, err)
	}

	ring, _ := NewKeyringSecretBox(2, map[int][]byte{1: k1, 2: k2})
	sealer := auth.NewTOTPSealer(ring)
	if got, err := sealer.Open(stored); err != nil || got != "SECRET" {
		t.Fatalf("open legacy = %q, %v", got, err)
	}
	fresh, _ := sealer.Seal("OTHER")
	if !strings.HasPrefix(fresh, "enc:v2:") {
		t.Fatalf("new write = %q, want enc:v2:", fresh)
	}
	resealed, changed, err := sealer.Reseal(stored)
	if err != nil || !changed || !strings.HasPrefix(resealed, "enc:v2:") {
		t.Fatalf("reseal = %q, %v, %v", resealed, changed, err)
	}
	if got, _ := sealer.Open(resealed); got != "SECRET" {
		t.Errorf("resealed opens as %q", got)
	}
	if again, changed, _ := sealer.Reseal(resealed); changed || again != resealed {
		t.Error("a current-version secret must come back unchanged")
	}
	if plain, changed, _ := sealer.Reseal("PLAINSECRET"); !changed || !strings.HasPrefix(plain, "enc:v2:") {
		t.Errorf("plain reseal = %q, %v", plain, changed)
	}

	retired, _ := NewKeyringSecretBox(2, map[int][]byte{2: k2})
	if _, err := auth.NewTOTPSealer(retired).Open(stored); !errors.Is(err, auth.ErrUnknownKeyVersion) {
		t.Errorf("retired: err = %v, want ErrUnknownKeyVersion", err)
	}
	if _, _, err := auth.NewTOTPSealer(retired).Reseal(stored); !errors.Is(err, auth.ErrUnknownKeyVersion) {
		t.Errorf("reseal retired: err = %v, want ErrUnknownKeyVersion", err)
	}
	// A box without versions reads only v1 and fails closed on the rest.
	if _, err := auth.NewTOTPSealer(v1).Open(fresh); !errors.Is(err, auth.ErrUnknownKeyVersion) {
		t.Errorf("plain box reading v2: err = %v, want ErrUnknownKeyVersion", err)
	}
	for _, bad := range []string{"enc:v", "enc:vx:abc", "enc:v0:abc", "enc:v2"} {
		if _, err := sealer.Open(bad); !errors.Is(err, auth.ErrUnknownKeyVersion) {
			t.Errorf("%q: err = %v, want ErrUnknownKeyVersion", bad, err)
		}
	}
	if _, err := sealer.Open(stored[:len(stored)-2] + "AA"); !errors.Is(err, ErrInvalidCiphertext) {
		t.Errorf("tampered: err = %v, want ErrInvalidCiphertext", err)
	}
}
