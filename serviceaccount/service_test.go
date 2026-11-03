package serviceaccount_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"go.ralvarez.dev/identity/v3/serviceaccount"
)

// memRepo is a minimal in-memory Repository. The service authenticates from
// several goroutines in the tests, so every field is behind the mutex.
type memRepo struct {
	byClient map[string]serviceaccount.Record
	mu       sync.Mutex
	touched  int
}

func newMemRepo() *memRepo { return &memRepo{byClient: map[string]serviceaccount.Record{}} }

func (m *memRepo) Insert(_ context.Context, rec serviceaccount.Record) (serviceaccount.Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.byClient[rec.ClientID] = rec

	return rec.Account, nil
}

func (m *memRepo) GetByClientID(_ context.Context, clientID string) (serviceaccount.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.byClient[clientID]
	if !ok {
		return serviceaccount.Record{}, serviceaccount.ErrNotFound
	}

	return rec, nil
}

func (m *memRepo) List(_ context.Context, appID string, page serviceaccount.Page) ([]serviceaccount.Account, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []serviceaccount.Account
	for _, rec := range m.byClient {
		if rec.AppID == appID && rec.RevokedAt == nil {
			out = append(out, rec.Account)
		}
	}
	// Order by id so paging is deterministic.
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j].ID < out[i].ID {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	var page2 []serviceaccount.Account
	for _, a := range out {
		if page.After != "" && a.ID <= page.After {
			continue
		}
		page2 = append(page2, a)
		if len(page2) == page.Limit {
			break
		}
	}

	return page2, nil
}

func (m *memRepo) SetSecretHash(_ context.Context, id, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for k, rec := range m.byClient {
		if rec.ID == id {
			rec.SecretHash = hash
			m.byClient[k] = rec

			return nil
		}
	}

	return serviceaccount.ErrNotFound
}

func (m *memRepo) Revoke(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	for k, rec := range m.byClient {
		if rec.ID == id {
			now := time.Now()
			rec.RevokedAt = &now
			m.byClient[k] = rec

			return nil
		}
	}

	return serviceaccount.ErrNotFound
}

func (m *memRepo) TouchLastUsed(context.Context, string, time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.touched++

	return nil
}

func TestCreateReturnsTheSecretOnceAndStoresOnlyItsDigest(t *testing.T) {
	t.Parallel()

	repo := newMemRepo()
	svc := serviceaccount.NewService(repo)

	account, secret, err := svc.Create(context.Background(), "app-1", "  ci  ")
	require.NoError(t, err)
	require.Equal(t, "ci", account.Name)
	_, prefixed := serviceaccount.ParseClientID(account.ClientID)
	require.True(t, prefixed, "the generated id %q must carry the pool prefix", account.ClientID)
	require.NotEmpty(t, secret)

	stored := repo.byClient[account.ClientID]
	require.NotEmpty(t, stored.SecretHash)
	require.NotEqual(t, secret, stored.SecretHash, "only a digest is stored")

	_, _, err = svc.Create(context.Background(), "app-1", "   ")
	require.ErrorIs(t, err, serviceaccount.ErrInvalidName)
}

func TestAuthenticateHidesWhyItFailed(t *testing.T) {
	t.Parallel()

	repo := newMemRepo()
	svc := serviceaccount.NewService(repo)
	account, secret, err := svc.Create(context.Background(), "app-1", "ci")
	require.NoError(t, err)

	got, err := svc.Authenticate(context.Background(), account.ClientID, secret)
	require.NoError(t, err)
	require.Equal(t, account.ID, got.ID)
	require.Equal(t, 1, repo.touched)

	for name, args := range map[string][2]string{
		"wrong secret": {account.ClientID, "nope"},
		"unknown id":   {"sa_unknown", secret},
	} {
		_, err := svc.Authenticate(context.Background(), args[0], args[1])
		require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials, name)
	}

	require.NoError(t, svc.Revoke(context.Background(), account.ID))
	_, err = svc.Authenticate(context.Background(), account.ClientID, secret)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials, "a revoked account")
}

func TestRotateSecretInvalidatesTheOldOne(t *testing.T) {
	t.Parallel()

	svc := serviceaccount.NewService(newMemRepo())
	account, oldSecret, err := svc.Create(context.Background(), "app-1", "ci")
	require.NoError(t, err)

	newSecret, err := svc.RotateSecret(context.Background(), account.ID)
	require.NoError(t, err)
	require.NotEqual(t, oldSecret, newSecret)

	_, err = svc.Authenticate(context.Background(), account.ClientID, oldSecret)
	require.ErrorIs(t, err, serviceaccount.ErrInvalidCredentials)
	_, err = svc.Authenticate(context.Background(), account.ClientID, newSecret)
	require.NoError(t, err)

	_, err = svc.RotateSecret(context.Background(), "missing")
	require.ErrorIs(t, err, serviceaccount.ErrNotFound)
}

func TestListPaginates(t *testing.T) {
	t.Parallel()

	svc := serviceaccount.NewService(newMemRepo())
	for _, n := range []string{"a", "b", "c"} {
		_, _, err := svc.Create(context.Background(), "app-1", n)
		require.NoError(t, err)
	}

	first, next, err := svc.List(context.Background(), "app-1", serviceaccount.Page{Limit: 2})
	require.NoError(t, err)
	require.Len(t, first, 2)
	require.NotEmpty(t, next)

	second, next, err := svc.List(context.Background(), "app-1", serviceaccount.Page{After: next, Limit: 2})
	require.NoError(t, err)
	require.Len(t, second, 1)
	require.Empty(t, next)
}
