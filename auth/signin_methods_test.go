package auth

import (
	"context"
	"errors"
	"testing"
)

// stubAccounts serves the linked-account half of the sign-in-methods view.
type stubAccounts struct {
	err  error
	list []Account
}

func (s *stubAccounts) SaveAccount(context.Context, Account) (Account, error) {
	return Account{}, nil
}

func (s *stubAccounts) FindAccountBySubject(context.Context, string, string) (Account, error) {
	return Account{}, ErrAccountNotFound
}

func (s *stubAccounts) ListAccountsByUser(context.Context, string) ([]Account, error) {
	return s.list, s.err
}

func (s *stubAccounts) DeleteAccount(context.Context, string, string) error {
	return ErrAccountNotFound
}

func (s *stubAccounts) TouchAccountLastUsed(context.Context, string) error {
	return nil
}

func TestSignInMethods_ReportsPasswordPasskeysAndProviders(t *testing.T) {
	t.Parallel()

	r := newRig(Config{}, activeUser("u"))
	r.svc.credentials = &memCreds{list: []Credential{{ID: "c1", UserID: "u"}}}
	r.svc.accounts = &stubAccounts{list: []Account{
		{Provider: "github"}, {Provider: "google"}, {Provider: "github"},
	}}

	got, err := r.svc.SignInMethods(context.Background(), "u")
	if err != nil {
		t.Fatalf("SignInMethods: %v", err)
	}
	if !got.Password || got.Passkeys != 1 || got.Accounts != 3 {
		t.Errorf("SignInMethods = %+v; want a password, one passkey and three accounts", got)
	}
	if got.Total() != 5 {
		t.Errorf("Total = %d, want 5: the password, the passkey and three accounts", got.Total())
	}
	if len(got.Providers) != 2 || got.Providers[0] != "github" || got.Providers[1] != "google" {
		t.Errorf("Providers = %v, want [github google] (distinct and sorted)", got.Providers)
	}
}

func TestSignInMethods_WithoutAccountsOrPassword(t *testing.T) {
	t.Parallel()

	r := newRig(Config{})
	r.lookup.byID["u"] = UserIdentity{ID: "u"} // no password hash
	r.svc.credentials = &memCreds{}

	got, err := r.svc.SignInMethods(context.Background(), "u")
	if err != nil {
		t.Fatalf("SignInMethods: %v", err)
	}
	if got.Password || got.Passkeys != 0 || len(got.Providers) != 0 {
		t.Errorf("SignInMethods = %+v; want no methods and no error", got)
	}
}

func TestSignInMethods_PropagatesLookupAndStoreErrors(t *testing.T) {
	t.Parallel()

	r := newRig(Config{})
	if _, err := r.svc.SignInMethods(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user = %v, want ErrNotFound", err)
	}

	r.lookup.byID["u"] = activeUser("u")
	r.svc.accounts = &stubAccounts{err: errBoom}
	r.svc.credentials = &memCreds{}
	if _, err := r.svc.SignInMethods(context.Background(), "u"); !errors.Is(err, errBoom) {
		t.Errorf("account store error = %v, want it propagated", err)
	}
}

func TestSignInMethods_TotalCountsEveryWayIn(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		m    SignInMethods
		want int
	}{
		"nothing":             {SignInMethods{}, 0},
		"password only":       {SignInMethods{Password: true}, 1},
		"one passkey":         {SignInMethods{Passkeys: 1}, 1},
		"one account":         {SignInMethods{Accounts: 1, Providers: []string{"g"}}, 1},
		"two at one provider": {SignInMethods{Accounts: 2, Providers: []string{"g"}}, 2},
		"everything":          {SignInMethods{Password: true, Passkeys: 2, Accounts: 1}, 4},
	} {
		if got := tc.m.Total(); got != tc.want {
			t.Errorf("%s: Total = %d, want %d", name, got, tc.want)
		}
	}
}
