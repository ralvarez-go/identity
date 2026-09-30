package totp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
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
