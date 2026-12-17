package mirror_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/client"
	"go.ralva.dev/identity/v3/mirror"
	"go.ralva.dev/identity/v3/user"
)

// fakeService implements only the methods the tests drive; the embedded nil
// interface panics on anything else, which is what a test wants.
type fakeService struct {
	client.Service
	claims  auth.Claims
	deleted string
	account user.User
}

// fakeStore records what the mirror writes.
type fakeStore struct {
	err       error
	ensured   []mirror.Account
	forgotten []string
	mu        sync.Mutex
}

func (f *fakeService) ValidateAccessToken(context.Context, string) (auth.Claims, error) {
	return f.claims, nil
}

func (f *fakeService) GetUser(context.Context, string) (user.User, error) {
	return f.account, nil
}

func (f *fakeService) AdminDeleteUser(_ context.Context, id string) error {
	f.deleted = id

	return nil
}

func (s *fakeStore) Ensure(_ context.Context, a mirror.Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.ensured = append(s.ensured, a)

	return nil
}

func (s *fakeStore) Forget(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgotten = append(s.forgotten, id)

	return nil
}

func (s *fakeStore) counts() (ensured, forgotten int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.ensured), len(s.forgotten)
}

func newAccount() user.User {
	email, err := user.NewEmail("someone@example.com")
	if err != nil {
		panic(err)
	}

	return user.User{ID: "user-1", Email: email, Name: "Someone"}
}

func TestValidateAccessTokenMirrorsOnce(t *testing.T) {
	t.Parallel()

	account := newAccount()
	svc := &fakeService{account: account, claims: auth.Claims{UserID: account.ID}}
	store := &fakeStore{}
	m := mirror.New(svc, store, nil)

	for range 2 {
		if _, err := m.ValidateAccessToken(context.Background(), "token"); err != nil {
			t.Fatalf("ValidateAccessToken: %v", err)
		}
	}

	ensured, _ := store.counts()
	if ensured != 1 {
		t.Errorf("ensured = %d, want 1 (the second sighting is deduplicated)", ensured)
	}
	if store.ensured[0].ID != account.ID || store.ensured[0].Email != account.Email.String() {
		t.Errorf("mirrored %+v, want id and email of the account", store.ensured[0])
	}
}

func TestServiceAccountClaimsAreNotMirrored(t *testing.T) {
	t.Parallel()

	store := &fakeStore{}
	m := mirror.New(&fakeService{claims: auth.Claims{}}, store, nil)

	if _, err := m.ValidateAccessToken(context.Background(), "token"); err != nil {
		t.Fatalf("ValidateAccessToken: %v", err)
	}
	if ensured, _ := store.counts(); ensured != 0 {
		t.Errorf("ensured = %d, want 0 for claims without a user", ensured)
	}
}

func TestStoreFailureDoesNotFailTheRequest(t *testing.T) {
	t.Parallel()

	account := newAccount()
	svc := &fakeService{account: account, claims: auth.Claims{UserID: account.ID}}
	m := mirror.New(svc, &fakeStore{err: errors.New("db down")}, nil)

	if _, err := m.ValidateAccessToken(context.Background(), "token"); err != nil {
		t.Fatalf("ValidateAccessToken: %v, want the store failure to stay in the log", err)
	}
}

func TestAdminDeleteUserForgets(t *testing.T) {
	t.Parallel()

	account := newAccount()
	svc := &fakeService{account: account, claims: auth.Claims{UserID: account.ID}}
	store := &fakeStore{}
	m := mirror.New(svc, store, nil)

	if _, err := m.GetUser(context.Background(), account.ID); err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if err := m.AdminDeleteUser(context.Background(), account.ID); err != nil {
		t.Fatalf("AdminDeleteUser: %v", err)
	}

	_, forgotten := store.counts()
	if forgotten != 1 || store.forgotten[0] != account.ID {
		t.Errorf("forgotten = %v, want the deleted id", store.forgotten)
	}
	if svc.deleted != account.ID {
		t.Errorf("backend deleted %q, want %q", svc.deleted, account.ID)
	}
}

func TestUnwrapReturnsTheWrappedService(t *testing.T) {
	t.Parallel()

	svc := &fakeService{}
	if got := mirror.New(svc, &fakeStore{}, nil).Unwrap(); got != svc {
		t.Errorf("Unwrap() = %v, want the wrapped service", got)
	}
}
