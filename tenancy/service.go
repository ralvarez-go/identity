package tenancy

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	// defaultPageLimit is the page size when the caller names none.
	defaultPageLimit = 50
	// maxPageLimit caps a page.
	maxPageLimit = 200
)

// ErrNotPermitted is returned by CanEnter when the user may not use the
// application.
var ErrNotPermitted = errors.New("tenancy: user may not enter the application")

// codePattern is the shape of a pool or application code: it is a token
// audience and a URL path segment, so it stays lower-case and boring.
var codePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// Service holds the tenancy use cases: validation and id generation in front
// of a Repository.
type Service struct {
	repo Repository
	// multiPool refuses RepointApplication: moving an application to another
	// pool would carry its audience and the credentials minted for it to
	// another set of users.
	multiPool bool
}

// Option configures a Service.
type Option func(*Service)

// WithMultiPool declares that the instance serves several pools. It forbids
// RepointApplication with ErrRepointNotAllowed: create a new application and
// migrate the users instead. A single-pool instance keeps the operation.
func WithMultiPool() Option {
	return func(s *Service) {
		s.multiPool = true
	}
}

// NewService returns a Service over repo.
func NewService(repo Repository, opts ...Option) *Service {
	s := &Service{repo: repo}
	for _, opt := range opts {
		opt(s)
	}

	return s
}

// CreatePool creates a pool with the given code and name.
func (s *Service) CreatePool(ctx context.Context, code, name string) (Pool, error) {
	if err := validate(code, name); err != nil {
		return Pool{}, err
	}

	pool, err := s.repo.CreatePool(ctx, Pool{ID: uuid.NewV7().String(), Code: code, Name: strings.TrimSpace(name)})
	if err != nil {
		return Pool{}, fmt.Errorf("tenancy: create pool: %w", err)
	}

	return pool, nil
}

// GetPool returns a pool by id.
func (s *Service) GetPool(ctx context.Context, id string) (Pool, error) {
	pool, err := s.repo.GetPool(ctx, id)
	if err != nil {
		return Pool{}, fmt.Errorf("tenancy: get pool: %w", err)
	}

	return pool, nil
}

// ListPools returns one page of pools and the cursor for the next one (empty
// on the last page).
func (s *Service) ListPools(ctx context.Context, page Page) (pools []Pool, next string, err error) {
	limit := clamp(page.Limit)

	rows, err := s.repo.ListPools(ctx, Page{After: page.After, Limit: limit + 1})
	if err != nil {
		return nil, "", fmt.Errorf("tenancy: list pools: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		next = rows[len(rows)-1].ID
	}

	return rows, next, nil
}

// DeletePool soft-deletes a pool nothing references, recording deletedBy.
func (s *Service) DeletePool(ctx context.Context, id, deletedBy string) error {
	if err := s.repo.DeletePool(ctx, id, deletedBy); err != nil {
		return fmt.Errorf("tenancy: delete pool: %w", err)
	}

	return nil
}

// CreateApplication creates an application bound to poolID.
func (s *Service) CreateApplication(ctx context.Context, app Application) (Application, error) {
	if err := validate(app.Code, app.Name); err != nil {
		return Application{}, err
	}
	app.ID = uuid.NewV7().String()
	app.Name = strings.TrimSpace(app.Name)

	created, err := s.repo.CreateApplication(ctx, app)
	if err != nil {
		return Application{}, fmt.Errorf("tenancy: create application: %w", err)
	}

	return created, nil
}

// GetApplication returns an application by id.
func (s *Service) GetApplication(ctx context.Context, id string) (Application, error) {
	app, err := s.repo.GetApplication(ctx, id)
	if err != nil {
		return Application{}, fmt.Errorf("tenancy: get application: %w", err)
	}

	return app, nil
}

// GetApplicationByCode returns an application by its code, which is also the
// audience of the tokens minted for it.
func (s *Service) GetApplicationByCode(ctx context.Context, code string) (Application, error) {
	app, err := s.repo.GetApplicationByCode(ctx, code)
	if err != nil {
		return Application{}, fmt.Errorf("tenancy: get application by code: %w", err)
	}

	return app, nil
}

// ListApplications returns one page of applications and the next cursor.
func (s *Service) ListApplications(ctx context.Context, page Page) (apps []Application, next string, err error) {
	limit := clamp(page.Limit)

	rows, err := s.repo.ListApplications(ctx, Page{After: page.After, Limit: limit + 1})
	if err != nil {
		return nil, "", fmt.Errorf("tenancy: list applications: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		next = rows[len(rows)-1].ID
	}

	return rows, next, nil
}

// SetRequireMembership switches an application between open and invite-only.
func (s *Service) SetRequireMembership(ctx context.Context, id string, require bool) error {
	if err := s.repo.SetRequireMembership(ctx, id, require); err != nil {
		return fmt.Errorf("tenancy: set require membership: %w", err)
	}

	return nil
}

// ListMemberships returns one page of an application's memberships and the cursor for the next one
// (empty on the last page). It reports ErrNotSupported over a repository that cannot list them.
func (s *Service) ListMemberships(
	ctx context.Context,
	appID string,
	page Page,
) (members []Membership, next string, err error) {
	lister, ok := s.repo.(MembershipLister)
	if !ok {
		return nil, "", ErrNotSupported
	}
	limit := clamp(page.Limit)

	rows, err := lister.ListMemberships(ctx, appID, Page{After: page.After, Limit: limit + 1})
	if err != nil {
		return nil, "", fmt.Errorf("tenancy: list memberships: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		next = rows[len(rows)-1].UserID
	}

	return rows, next, nil
}

// CountMemberships counts an application's memberships. It reports ErrNotSupported over a
// repository that cannot.
func (s *Service) CountMemberships(ctx context.Context, appID string) (int, error) {
	lister, ok := s.repo.(MembershipLister)
	if !ok {
		return 0, ErrNotSupported
	}

	n, err := lister.CountMemberships(ctx, appID)
	if err != nil {
		return 0, fmt.Errorf("tenancy: count memberships: %w", err)
	}

	return n, nil
}

// RenamePool changes a pool's name; its code stays. It reports ErrInvalidName for a blank name and
// ErrNotSupported over a repository that cannot rename.
func (s *Service) RenamePool(ctx context.Context, id, name string) error {
	renamer, ok := s.repo.(PoolRenamer)
	if !ok {
		return ErrNotSupported
	}
	if strings.TrimSpace(name) == "" {
		return ErrInvalidName
	}

	if err := renamer.RenamePool(ctx, id, strings.TrimSpace(name)); err != nil {
		return fmt.Errorf("tenancy: rename pool: %w", err)
	}

	return nil
}

// UpdateApplication changes an application's name and description; its code (the token audience)
// stays. It reports ErrInvalidName for a blank name and ErrNotSupported over a repository that
// cannot edit.
func (s *Service) UpdateApplication(ctx context.Context, id, name, description string) error {
	editor, ok := s.repo.(ApplicationEditor)
	if !ok {
		return ErrNotSupported
	}
	if strings.TrimSpace(name) == "" {
		return ErrInvalidName
	}

	if err := editor.UpdateApplication(ctx, id, strings.TrimSpace(name), strings.TrimSpace(description)); err != nil {
		return fmt.Errorf("tenancy: update application: %w", err)
	}

	return nil
}

// RepointApplication moves an application to another pool. It is an explicit
// admin operation: the application's memberships are dropped because the old
// pool's users do not carry over, and sessions issued for the old pool's users
// stop being valid for the application's audience once their access tokens
// expire.
//
// In multi-pool mode it is refused with ErrRepointNotAllowed: the audience, and
// every credential minted for it, would move to another pool's users. Create a
// new application and migrate the users instead.
func (s *Service) RepointApplication(ctx context.Context, id, poolID string) error {
	if s.multiPool {
		return ErrRepointNotAllowed
	}
	if _, err := s.repo.GetPool(ctx, poolID); err != nil {
		return fmt.Errorf("tenancy: repoint application: %w", err)
	}
	if err := s.repo.RepointApplication(ctx, id, poolID); err != nil {
		return fmt.Errorf("tenancy: repoint application: %w", err)
	}

	return nil
}

// DeleteApplication soft-deletes a non-system application, recording deletedBy.
// A system application cannot be deleted.
func (s *Service) DeleteApplication(ctx context.Context, id, deletedBy string) error {
	if err := s.repo.DeleteApplication(ctx, id, deletedBy); err != nil {
		return fmt.Errorf("tenancy: delete application: %w", err)
	}

	return nil
}

// GrantMembership makes userID an active member of appID.
func (s *Service) GrantMembership(ctx context.Context, userID, appID, grantedBy string) (Membership, error) {
	m, err := s.repo.Grant(ctx, userID, appID, grantedBy)
	if err != nil {
		return Membership{}, fmt.Errorf("tenancy: grant membership: %w", err)
	}

	return m, nil
}

// SuspendMembership denies the member entry without removing the membership:
// the row and its history stay, and SetStatus can lift it later.
func (s *Service) SuspendMembership(ctx context.Context, userID, appID string) error {
	if err := s.repo.SetStatus(ctx, userID, appID, MembershipSuspended); err != nil {
		return fmt.Errorf("tenancy: suspend membership: %w", err)
	}

	return nil
}

// RevokeMembership removes the membership.
func (s *Service) RevokeMembership(ctx context.Context, userID, appID string) error {
	if err := s.repo.Revoke(ctx, userID, appID); err != nil {
		return fmt.Errorf("tenancy: revoke membership: %w", err)
	}

	return nil
}

// Shared implements auth.SessionScope: a credential issued at appID is shared
// only when the pool allows sharing and the application is not isolated. A
// missing pool or application is an error, so the caller refuses instead of
// issuing an application-scoped credential by mistake.
func (s *Service) Shared(ctx context.Context, poolID, appID string) (bool, error) {
	store, ok := s.repo.(SettingsStore)
	if !ok {
		return false, ErrNotSupported
	}
	settings, err := store.GetPoolSettings(ctx, poolID)
	if err != nil {
		return false, fmt.Errorf("tenancy: shared: %w", err)
	}
	if settings.SessionScope != ScopePool || !settings.AllowShared {
		return false, nil
	}
	policy, err := store.GetApplicationPolicy(ctx, appID, poolID)
	if err != nil {
		return false, fmt.Errorf("tenancy: shared: %w", err)
	}

	return !policy.Isolated, nil
}

// CanEnter reports whether a user of pool poolID may use application appID: the
// user's pool must be the application's pool, and an invite-only application
// additionally needs an active membership. It returns nil when entry is
// allowed and ErrNotPermitted otherwise.
func (s *Service) CanEnter(ctx context.Context, userID, userPoolID, appID string) error {
	// The reads are scoped to the user's pool: it is the tenant the caller names,
	// and it must be on the context for the store to see the application.
	ctx = scope.WithPool(ctx, userPoolID)
	app, err := s.repo.GetApplication(ctx, appID)
	if err != nil {
		return fmt.Errorf("tenancy: can enter: %w", err)
	}
	if app.PoolID != userPoolID {
		return ErrNotPermitted
	}
	if !app.RequireMembership {
		return nil
	}

	m, err := s.repo.GetMembership(ctx, userID, appID)
	if err != nil {
		if errors.Is(err, ErrMembershipNotFound) {
			return ErrNotPermitted
		}

		return fmt.Errorf("tenancy: can enter: %w", err)
	}
	if m.Status != MembershipActive {
		return ErrNotPermitted
	}

	return nil
}

// validate checks a code and a name.
func validate(code, name string) error {
	if !codePattern.MatchString(code) {
		return ErrInvalidCode
	}
	if strings.TrimSpace(name) == "" {
		return ErrInvalidName
	}

	return nil
}

// clamp bounds a requested page size.
func clamp(limit int) int {
	switch {
	case limit <= 0:
		return defaultPageLimit
	case limit > maxPageLimit:
		return maxPageLimit
	default:
		return limit
	}
}
