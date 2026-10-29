package memory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// SaveCredential implements auth.CredentialStore. The creation time is
// stamped here, as the table's default does; a caller's value is ignored.
func (s *Store) SaveCredential(ctx context.Context, c auth.Credential) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.credentials[c.ID]; ok {
		return fmt.Errorf("memory: save credential: %w", errDuplicateID)
	}
	c.CreatedAt = time.Now()
	s.credentials[c.ID] = credentialRecord{credential: cloneCredential(c), poolID: scope.Pool(ctx)}

	return nil
}

// FindCredentialsByUserID implements auth.CredentialStore, oldest first as the
// SQL orders by created_at.
func (s *Store) FindCredentialsByUserID(ctx context.Context, userID string) ([]auth.Credential, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	pool := scope.Pool(ctx)
	out := make([]auth.Credential, 0, len(s.credentials))
	for _, rec := range s.credentials {
		if rec.poolID == pool && rec.credential.UserID == userID {
			out = append(out, cloneCredential(rec.credential))
		}
	}
	slices.SortFunc(out, func(a, b auth.Credential) int {
		return cmp.Or(
			a.CreatedAt.Compare(b.CreatedAt),
			cmp.Compare(a.ID, b.ID),
		)
	})

	return out, nil
}

// UpdateCredentialSignCount implements auth.CredentialStore. The counter only
// moves forward: a lower or equal count is ignored, except that 0 over 0 is a
// no-op success, as the SQL's guard does. An unknown credential is a no-op.
func (s *Store) UpdateCredentialSignCount(ctx context.Context, id string, count uint32) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.credentials[id]
	if !ok || rec.poolID != scope.Pool(ctx) {
		return nil
	}
	c := rec.credential
	if c.SignCount < count || (count == 0 && c.SignCount == 0) {
		c.SignCount = count
		rec.credential = c
		s.credentials[id] = rec
	}

	return nil
}

// DeleteCredential implements auth.CredentialStore, scoped to the user so a
// caller cannot remove another user's credential by guessing its id.
func (s *Store) DeleteCredential(ctx context.Context, userID, credentialID string) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if rec, ok := s.credentials[credentialID]; ok && rec.poolID == scope.Pool(ctx) &&
		rec.credential.UserID == userID {
		delete(s.credentials, credentialID)
	}

	return nil
}

// cloneCredential copies the slices so callers cannot mutate stored state.
func cloneCredential(c auth.Credential) auth.Credential {
	c.PublicKey = append([]byte(nil), c.PublicKey...)
	c.Transports = append([]string(nil), c.Transports...)

	return c
}
