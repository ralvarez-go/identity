// Package memory implements the user store ports in process, for tests and
// for consumers that want a service without a database. It mirrors
// user/postgres: emails are unique per pool among live users, soft-deleted
// users are invisible to lookups, and the field updaters guard on state as the
// SQL does. The shared suite in user/storetest holds both to the same
// behavior.
package memory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/user"
)

// Compile-time checks: Store offers every port user/postgres.Store does.
var (
	_ user.Store                  = (*Store)(nil)
	_ user.FieldUpdater           = (*Store)(nil)
	_ user.DeleteFieldUpdater     = (*Store)(nil)
	_ user.SuspensionFieldUpdater = (*Store)(nil)
	_ user.SuspensionSweeper      = (*Store)(nil)
	_ user.FilteredLister         = (*Store)(nil)
	_ user.PasswordHashCounter    = (*Store)(nil)
)

// Store is a concurrency-safe in-memory user store. The zero value is not
// usable; construct it with NewStore.
type Store struct {
	users    map[string]user.User
	mu       sync.RWMutex
	required bool
}

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every call fail with scope.ErrNoPool when its context
// carries no pool, as the Postgres store does with the same option.
func WithRequiredPool() Option {
	return func(s *Store) {
		s.required = true
	}
}

// RequiresPool reports whether WithRequiredPool was set. identity.New checks it
// in multi-pool mode.
func (s *Store) RequiresPool() bool {
	return s.required
}

// guard rejects a call without a pool when the store requires one.
func (s *Store) guard(ctx context.Context) error {
	if s.required && !scope.HasPool(ctx) {
		return scope.ErrNoPool
	}
	return nil
}

// NewStore returns an empty Store.
func NewStore(opts ...Option) *Store {
	s := &Store{users: make(map[string]user.User)}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Save implements user.RecordWriter. Like the Postgres store it persists the
// identity columns only and puts the user in the context's pool.
func (s *Store) Save(ctx context.Context, u user.User) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	pool := scope.Pool(ctx)
	if _, exists := s.users[u.ID]; exists || s.emailTaken(pool, u.Email.String(), u.ID) {
		return user.ErrEmailTaken
	}
	s.users[u.ID] = user.User{
		ID: u.ID, Email: u.Email, Name: u.Name, PasswordHash: u.PasswordHash,
		Status: u.Status, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt, PoolID: pool,
	}

	return nil
}

// Update implements user.RecordWriter. The pool never changes; an unknown id
// is a no-op, as an UPDATE that matches no row is; so is an id of another pool.
func (s *Store) Update(ctx context.Context, u user.User) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.users[u.ID]
	if !ok || cur.PoolID != scope.Pool(ctx) {
		return nil
	}
	if u.DeletedAt == nil && s.emailTaken(cur.PoolID, u.Email.String(), u.ID) {
		return user.ErrEmailTaken
	}
	u.PoolID = cur.PoolID
	s.users[u.ID] = clone(u)

	return nil
}

// FindByID implements user.RecordReader.
func (s *Store) FindByID(ctx context.Context, id string) (user.User, error) {
	if err := s.guard(ctx); err != nil {
		return user.User{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	u, ok := s.users[id]
	if !ok || u.DeletedAt != nil || u.PoolID != scope.Pool(ctx) {
		return user.User{}, user.ErrNotFound
	}

	return clone(u), nil
}

// FindByEmail implements user.RecordReader, within the context's pool.
func (s *Store) FindByEmail(ctx context.Context, email string) (user.User, error) {
	if err := s.guard(ctx); err != nil {
		return user.User{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	pool := scope.Pool(ctx)
	for _, u := range s.users {
		if u.DeletedAt == nil && u.PoolID == pool && u.Email.String() == email {
			return clone(u), nil
		}
	}

	return user.User{}, user.ErrNotFound
}

// FindByIDs implements user.RecordReader.
func (s *Store) FindByIDs(ctx context.Context, ids []string) ([]user.User, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	pool := scope.Pool(ctx)
	out := make([]user.User, 0, len(ids))
	for _, id := range ids {
		if u, ok := s.users[id]; ok && u.DeletedAt == nil && u.PoolID == pool {
			out = append(out, clone(u))
		}
	}

	return out, nil
}

// ListUsers implements user.RecordQuery: newest first by (CreatedAt, ID).
func (s *Store) ListUsers(ctx context.Context, limit int, after user.Cursor) ([]user.User, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	return page(s.live(scope.Pool(ctx)), limit, after), nil
}

// ListFiltered implements user.FilteredLister.
func (s *Store) ListFiltered(
	ctx context.Context, filter user.ListFilter, limit int, after user.Cursor,
) ([]user.User, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	live := s.live(scope.Pool(ctx))
	matching := make([]user.User, 0, len(live))
	for _, u := range live {
		if filter.ExpiredSuspensions {
			if u.SuspensionExpired(now) {
				matching = append(matching, u)
			}

			continue
		}
		if filter.Status == "" || u.Status == filter.Status {
			matching = append(matching, u)
		}
	}

	return page(matching, limit, after), nil
}

// page sorts users newest-first and returns the page that starts after after.
func page(users []user.User, limit int, after user.Cursor) []user.User {
	slices.SortFunc(users, func(a, b user.User) int {
		if c := b.CreatedAt.Compare(a.CreatedAt); c != 0 {
			return c
		}

		return cmp.Compare(b.ID, a.ID)
	})
	out := make([]user.User, 0, min(limit, len(users)))
	for _, u := range users {
		if len(out) >= limit {
			break
		}
		if !after.IsZero() && !before(u, after) {
			continue
		}
		out = append(out, clone(u))
	}

	return out
}

// ReactivateExpired implements user.SuspensionSweeper.
func (s *Store) ReactivateExpired(ctx context.Context, now time.Time) (int, error) {
	if err := s.guard(ctx); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	pool := scope.Pool(ctx)
	lifted := 0
	for id, u := range s.users {
		if u.PoolID != pool || !u.SuspensionExpired(now) {
			continue
		}
		u.Status = user.StatusActive
		u.Suspension = nil
		u.UpdatedAt = now
		s.users[id] = u
		lifted++
	}

	return lifted, nil
}

// CountUsers implements user.RecordQuery.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	if err := s.guard(ctx); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.live(scope.Pool(ctx))), nil
}

// CountPlaintextTOTPSecrets implements user.PlaintextTOTPSecretCounter.
func (s *Store) CountPlaintextTOTPSecrets(ctx context.Context) (int, error) {
	if err := s.guard(ctx); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	n := 0
	for _, u := range s.live(scope.Pool(ctx)) {
		if u.TOTPEnabled && u.TOTPSecret != "" && !strings.HasPrefix(u.TOTPSecret, "enc:v") {
			n++
		}
	}

	return n, nil
}

// CountPasswordHashes implements user.PasswordHashCounter.
func (s *Store) CountPasswordHashes(ctx context.Context) (user.PasswordHashReport, error) {
	if err := s.guard(ctx); err != nil {
		return user.PasswordHashReport{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var report user.PasswordHashReport
	for _, u := range s.live(scope.Pool(ctx)) {
		switch {
		case strings.HasPrefix(u.PasswordHash, "$argon2id$"):
			report.Argon2id++
		case strings.HasPrefix(u.PasswordHash, "$2"):
			report.Bcrypt++
		default:
			report.Other++
		}
	}

	return report, nil
}

// SearchByEmail implements user.RecordQuery: a case-insensitive prefix match
// ordered by email.
func (s *Store) SearchByEmail(ctx context.Context, prefix string, limit int) ([]user.User, error) {
	if err := s.guard(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	want := strings.ToLower(prefix)
	var hits []user.User
	for _, u := range s.live(scope.Pool(ctx)) {
		if strings.HasPrefix(strings.ToLower(u.Email.String()), want) {
			hits = append(hits, clone(u))
		}
	}
	slices.SortFunc(hits, func(a, b user.User) int { return cmp.Compare(a.Email.String(), b.Email.String()) })
	if len(hits) > limit {
		hits = hits[:limit]
	}

	return hits, nil
}

// SetPasswordHash implements user.AccountFieldUpdater.
func (s *Store) SetPasswordHash(ctx context.Context, id, hash string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrNotFound, func(u *user.User) bool {
		u.PasswordHash = hash
		u.MustChangePassword = false // a new password is not the flagged one
		u.UpdatedAt = now

		return true
	})
}

// SetPasswordRecheck implements user.PasswordRecheckStore.
func (s *Store) SetPasswordRecheck(
	ctx context.Context,
	id string,
	recheckedAt time.Time,
	compromised bool,
) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrNotFound, func(u *user.User) bool {
		u.PasswordRecheckedAt = &recheckedAt
		u.MustChangePassword = compromised
		u.UpdatedAt = recheckedAt

		return true
	})
}

// SwapPasswordHash implements user.AccountFieldUpdater.
func (s *Store) SwapPasswordHash(ctx context.Context, id, expected, hash string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrStateConflict, func(u *user.User) bool {
		if u.PasswordHash != expected {
			return false
		}
		u.PasswordHash = hash
		u.UpdatedAt = now

		return true
	})
}

// SetStatus implements user.AccountFieldUpdater.
func (s *Store) SetStatus(ctx context.Context, id string, from, to user.Status, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrStateConflict, func(u *user.User) bool {
		if u.Status != from {
			return false
		}
		u.Status = to
		u.Suspension = nil // the details belong to the suspension that just ended
		u.UpdatedAt = now

		return true
	})
}

// SetSuspension implements user.SuspensionFieldUpdater.
func (s *Store) SetSuspension(ctx context.Context, id string, details user.Suspension, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrStateConflict, func(u *user.User) bool {
		if u.Status != user.StatusActive && u.Status != user.StatusSuspended {
			return false
		}
		details.At = now
		u.Status = user.StatusSuspended
		u.Suspension = &details
		u.UpdatedAt = now

		return true
	})
}

// SetName implements user.ProfileFieldUpdater.
func (s *Store) SetName(ctx context.Context, id, name string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrNotFound, func(u *user.User) bool {
		u.Name = name
		u.UpdatedAt = now

		return true
	})
}

// SetPendingEmail implements user.ProfileFieldUpdater.
func (s *Store) SetPendingEmail(ctx context.Context, id, pending string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrNotFound, func(u *user.User) bool {
		u.PendingEmail = &pending
		u.UpdatedAt = now

		return true
	})
}

// ConfirmPendingEmail implements user.ProfileFieldUpdater.
func (s *Store) ConfirmPendingEmail(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	u, ok := s.users[id]
	if !ok || u.DeletedAt != nil || u.PoolID != scope.Pool(ctx) || u.PendingEmail == nil {
		return user.ErrStateConflict
	}

	return s.applyPending(u, now)
}

// ConfirmPendingEmailIf implements user.PendingEmailFieldUpdater.
func (s *Store) ConfirmPendingEmailIf(ctx context.Context, id, expected string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	u, ok := s.users[id]
	if !ok || u.DeletedAt != nil || u.PoolID != scope.Pool(ctx) ||
		u.PendingEmail == nil || *u.PendingEmail != expected {
		return user.ErrStateConflict
	}

	return s.applyPending(u, now)
}

// ClearPendingEmail implements user.PendingEmailFieldUpdater.
func (s *Store) ClearPendingEmail(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrNotFound, func(u *user.User) bool {
		if u.PendingEmail != nil {
			u.PendingEmail = nil
			u.UpdatedAt = now
		}

		return true
	})
}

// applyPending swaps u's pending address into the live one. s.mu must be held.
func (s *Store) applyPending(u user.User, now time.Time) error {
	if s.emailTaken(u.PoolID, *u.PendingEmail, u.ID) {
		return user.ErrEmailTaken
	}
	email, err := user.NewEmail(*u.PendingEmail)
	if err != nil {
		return fmt.Errorf("memory: pending email: %w", err)
	}
	u.Email = email
	u.PendingEmail = nil
	u.UpdatedAt = now
	s.users[u.ID] = u

	return nil
}

// SetTOTPSecret implements user.TOTPFieldUpdater.
func (s *Store) SetTOTPSecret(ctx context.Context, id, secret string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrStateConflict, func(u *user.User) bool {
		if u.TOTPEnabled {
			return false
		}
		u.TOTPSecret = secret
		u.UpdatedAt = now

		return true
	})
}

// EnableTOTP implements user.TOTPFieldUpdater.
func (s *Store) EnableTOTP(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrStateConflict, func(u *user.User) bool {
		if u.TOTPSecret == "" {
			return false
		}
		u.TOTPEnabled = true
		u.UpdatedAt = now

		return true
	})
}

// ClearTOTP implements user.TOTPFieldUpdater.
func (s *Store) ClearTOTP(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrNotFound, func(u *user.User) bool {
		u.TOTPSecret = ""
		u.TOTPEnabled = false
		u.UpdatedAt = now

		return true
	})
}

// SetDeleted implements user.DeleteFieldUpdater.
func (s *Store) SetDeleted(ctx context.Context, id string, now time.Time) error {
	if err := s.guard(ctx); err != nil {
		return err
	}
	return s.mutate(ctx, id, user.ErrNotFound, func(u *user.User) bool {
		u.Status = user.StatusDeleted
		u.Suspension = nil
		u.Email = user.Email{}
		u.Name = ""
		u.PasswordHash = ""
		u.TOTPSecret = ""
		u.TOTPEnabled = false
		u.PendingEmail = nil
		u.MustChangePassword = false
		u.PasswordRecheckedAt = nil
		u.UpdatedAt = now
		u.DeletedAt = &now

		return true
	})
}

// mutate applies fn to the live user id under the write lock. fn reports
// whether its guard held; when the user is absent or deleted, or the guard
// fails, mutate returns miss and stores nothing.
func (s *Store) mutate(ctx context.Context, id string, miss error, fn func(*user.User) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	u, ok := s.users[id]
	if !ok || u.DeletedAt != nil || u.PoolID != scope.Pool(ctx) {
		return miss
	}
	if !fn(&u) {
		return miss
	}
	s.users[id] = u

	return nil
}

// emailTaken reports whether a live user other than except holds email in
// pool. Callers hold the lock.
func (s *Store) emailTaken(pool, email, except string) bool {
	for _, u := range s.users {
		if u.ID != except && u.DeletedAt == nil && u.PoolID == pool && u.Email.String() == email {
			return true
		}
	}

	return false
}

// live returns the non-deleted users of pool. Callers hold the lock.
func (s *Store) live(pool string) []user.User {
	var out []user.User
	for _, u := range s.users {
		if u.DeletedAt == nil && u.PoolID == pool {
			out = append(out, u)
		}
	}

	return out
}

// before reports whether u sorts strictly after c in the newest-first order,
// which is to say it belongs on a later page.
func before(u user.User, c user.Cursor) bool {
	if d := u.CreatedAt.Compare(c.CreatedAt); d != 0 {
		return d < 0
	}

	return u.ID < c.ID
}

// clone copies the pointer fields so callers cannot mutate stored state.
func clone(u user.User) user.User {
	if u.PendingEmail != nil {
		p := *u.PendingEmail
		u.PendingEmail = &p
	}
	if u.DeletedAt != nil {
		d := *u.DeletedAt
		u.DeletedAt = &d
	}
	if u.PasswordRecheckedAt != nil {
		r := *u.PasswordRecheckedAt
		u.PasswordRecheckedAt = &r
	}
	if u.Suspension != nil {
		sp := *u.Suspension
		if sp.Until != nil {
			until := *sp.Until
			sp.Until = &until
		}
		u.Suspension = &sp
	}

	return u
}
