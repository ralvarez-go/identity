package memory

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/scope"
)

// Duplicate-key errors, matching the unique constraints the Postgres schema
// declares on ids and hashes.
var (
	errDuplicateID   = errors.New("memory: id already stored")
	errDuplicateHash = errors.New("memory: hash already stored")
)

// Compile-time checks: one Store satisfies the eight ports auth/postgres.Store
// does, plus the optional one-time-token revoker.
var (
	_ auth.AccessTokenStore  = (*Store)(nil)
	_ auth.RefreshTokenStore = (*Store)(nil)
	_ auth.OTTStore          = (*Store)(nil)
	_ auth.OTTRevoker        = (*Store)(nil)
	_ auth.BackupCodeStore   = (*Store)(nil)
	_ auth.RoleStore         = (*Store)(nil)
	_ auth.UserRoleStore     = (*Store)(nil)
	_ auth.PermissionStore   = (*Store)(nil)
	_ auth.CredentialStore   = (*Store)(nil)
	_ auth.AccountStore      = (*Store)(nil)
)

// Store is a concurrency-safe in-memory implementation of every auth store
// port: access and refresh tokens, one-time tokens, backup codes, roles, user
// roles, permissions and WebAuthn credentials. It mirrors auth/postgres: RBAC
// is scoped to the application on the context, tokens are keyed by their
// stored hash, and every guard the SQL applies is applied here too. The shared
// suite in auth/storetest holds both to the same behavior.
//
// The zero value is not usable; construct it with NewStore.
type Store struct {
	access      map[string]accessRecord
	refresh     map[string]auth.RefreshToken
	lastUsed    map[string]time.Time
	otts        map[string]auth.OneTimeToken
	backupCodes map[backupKey][]auth.BackupCode
	roles       map[string]roleRecord
	userRoles   map[string]map[string]struct{}
	rolePerms   map[string]map[string]struct{}
	permissions map[string]permissionRecord
	credentials map[string]credentialRecord
	accounts    map[string]auth.Account
	mu          sync.Mutex
	required    bool
}

// accessRecord is an access token with its revocation state separate from the
// caller's copy.
type accessRecord struct {
	revokedAt *time.Time
	pool      string
	token     auth.AccessToken
}

// roleRecord is a role and the application and pool it belongs to. Deleted
// roles stay in the map, as soft-deleted rows do.
type roleRecord struct {
	role    auth.Role
	appID   string
	poolID  string
	deleted bool
}

// permissionRecord is a permission and the application and pool it belongs to.
type permissionRecord struct {
	permission auth.Permission
	appID      string
	poolID     string
}

// credentialRecord is a credential and the pool it belongs to.
type credentialRecord struct {
	poolID     string
	credential auth.Credential
}

// backupKey identifies a user's backup codes within a pool.
type backupKey struct {
	userID string
	poolID string
}

// Option configures a Store.
type Option func(*Store)

// NewStore returns an empty Store.
func NewStore(opts ...Option) *Store {
	s := &Store{
		access:      map[string]accessRecord{},
		refresh:     map[string]auth.RefreshToken{},
		lastUsed:    map[string]time.Time{},
		otts:        map[string]auth.OneTimeToken{},
		backupCodes: map[backupKey][]auth.BackupCode{},
		roles:       map[string]roleRecord{},
		userRoles:   map[string]map[string]struct{}{},
		rolePerms:   map[string]map[string]struct{}{},
		permissions: map[string]permissionRecord{},
		credentials: map[string]credentialRecord{},
		accounts:    map[string]auth.Account{},
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// WithRequiredPool makes every call fail with scope.ErrNoPool when its context
// carries no pool, as the Postgres store does with the same option. Use it in a
// deployment with several pools: the memory adapter models the same refusal so
// a test proves the behavior the database enforces.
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

// sortedRoles returns the live roles of app ordered by name, as ListRoles and
// ListRolesForUser do. Callers hold the lock.
func (s *Store) sortedRoles(app, pool string, only map[string]struct{}) []auth.Role {
	out := make([]auth.Role, 0, len(s.roles))
	for id, r := range s.roles {
		if r.deleted || r.appID != app || r.poolID != pool {
			continue
		}
		if only != nil {
			if _, ok := only[id]; !ok {
				continue
			}
		}
		out = append(out, r.role)
	}
	slices.SortFunc(out, func(a, b auth.Role) int {
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}

		return cmp.Compare(a.ID, b.ID)
	})

	return out
}

// sortedPermissions returns the permissions of the given ids ordered by code,
// as the permission queries do. A non-empty app keeps only that application's
// rows; ListPermissionsForRole passes "", because the role's grant list is not
// app-filtered. Callers hold the lock.
func (s *Store) sortedPermissions(app, pool string, only map[string]struct{}) []auth.Permission {
	out := make([]auth.Permission, 0, len(s.permissions))
	for id, p := range s.permissions {
		if p.poolID != pool {
			continue
		}
		if app != "" && p.appID != app {
			continue
		}
		if only != nil {
			if _, ok := only[id]; !ok {
				continue
			}
		}
		out = append(out, p.permission)
	}
	slices.SortFunc(out, func(a, b auth.Permission) int {
		if c := cmp.Compare(a.Code, b.Code); c != 0 {
			return c
		}

		return cmp.Compare(a.ID, b.ID)
	})

	return out
}

// roleOf returns the live role id in app. Callers hold the lock.
func (s *Store) roleOf(id, app, pool string) (auth.Role, bool) {
	r, ok := s.roles[id]
	if !ok || r.deleted || r.appID != app || r.poolID != pool {
		return auth.Role{}, false
	}

	return r.role, true
}

// applicationOn returns the application the call acts for, or "" when the
// context carries none. An empty value means "any application of the pool":
// a single-pool deployment that has not adopted the scope keeps working.
func applicationOn(ctx context.Context) string {
	if scope.HasApplication(ctx) {
		return scope.ApplicationID(ctx)
	}

	return ""
}
