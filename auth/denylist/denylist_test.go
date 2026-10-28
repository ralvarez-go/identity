package denylist_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/auth/denylist"
)

var _ auth.PasswordPolicy = (*denylist.Policy)(nil)

func TestPolicy(t *testing.T) {
	t.Parallel()
	p := denylist.New(denylist.Config{
		Words:    []string{"Welcome1", "  ", ""},
		Contains: []string{"ACME", "ab", ""}, // "ab" is too short to honor
	})
	for plain, want := range map[string]error{
		"welcome1":            auth.ErrPasswordDenied,
		"my-acme-pass":        auth.ErrPasswordDenied,
		"AcMeCorp2026":        auth.ErrPasswordDenied,
		"welcome12":           nil, // a word matches only whole
		"table-abacus-quartz": nil, // "ab" was dropped
		"":                    nil,
	} {
		if err := p.CheckPassword(context.Background(), plain); !errors.Is(err, want) && (want != nil || err != nil) {
			t.Errorf("%q: %v, want %v", plain, err, want)
		}
	}
}

func TestPolicy_IgnoresSurroundingSpaces(t *testing.T) {
	t.Parallel()
	p := denylist.New(denylist.Config{Words: []string{"Welcome1"}})
	if err := p.CheckPassword(context.Background(), "  WELCOME1 "); !errors.Is(err, auth.ErrPasswordDenied) {
		t.Errorf("err = %v, want ErrPasswordDenied", err)
	}
}

func TestPolicies_FirstErrorWins(t *testing.T) {
	t.Parallel()
	deny := denylist.New(denylist.Config{Words: []string{"x"}})
	err := auth.PasswordPolicies{nil, deny}.CheckPassword(context.Background(), "x")
	if !errors.Is(err, auth.ErrPasswordDenied) {
		t.Errorf("err = %v", err)
	}
	if err := (auth.PasswordPolicies{}).CheckPassword(context.Background(), "x"); err != nil {
		t.Errorf("empty: %v", err)
	}
}
