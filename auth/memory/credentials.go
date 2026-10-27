package memory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
)

// SaveCredential implements auth.CredentialStore. The creation time is
// stamped here, as the table's default does; a caller's value is ignored.
func (s *Store) SaveCredential(_ context.Context, c auth.Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.credentials[c.ID]; ok {
		return fmt.Errorf("memory: save credential: %w", errDuplicateID)
	}
	c.CreatedAt = time.Now()
	s.credentials[c.ID] = cloneCredential(c)

	return nil
}

// FindCredentialsByUserID implements auth.CredentialStore, oldest first as the
// SQL orders by created_at.
func (s *Store) FindCredentialsByUserID(_ context.Context, userID string) ([]auth.Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]auth.Credential, 0, len(s.credentials))
	for _, c := range s.credentials {
		if c.UserID == userID {
			out = append(out, cloneCredential(c))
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
func (s *Store) UpdateCredentialSignCount(_ context.Context, id string, count uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.credentials[id]
	if !ok {
		return nil
	}
	if c.SignCount < count || (count == 0 && c.SignCount == 0) {
		c.SignCount = count
		s.credentials[id] = c
	}

	return nil
}

// DeleteCredential implements auth.CredentialStore, scoped to the user so a
// caller cannot remove another user's credential by guessing its id.
func (s *Store) DeleteCredential(_ context.Context, userID, credentialID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if c, ok := s.credentials[credentialID]; ok && c.UserID == userID {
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
