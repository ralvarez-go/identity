// Package memory implements tenancy.Repository in process, for tests and for
// consumers that run without Postgres. It mirrors tenancy/postgres: codes are
// unique among live rows, deletes are soft, paging is keyset-ordered by id,
// and memberships upsert to active. The shared suite in tenancy/storetest
// holds both to the same behavior.
//
// It models pools, applications and memberships only. Users are not stored
// here, so DeletePool reports ErrPoolInUse for a live application but cannot
// see users that still reference the pool; the Postgres adapter counts both.
package memory

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

// Compile-time checks: Store offers the repository and every optional
// capability the Postgres adapter does.
var (
	_ tenancy.Repository        = (*Store)(nil)
	_ tenancy.MembershipLister  = (*Store)(nil)
	_ tenancy.PoolRenamer       = (*Store)(nil)
	_ tenancy.ApplicationEditor = (*Store)(nil)
)

// Store is a concurrency-safe in-memory tenancy repository. The zero value is
// not usable; construct it with NewStore.
type Store struct {
	pools      map[string]poolRecord
	apps       map[string]appRecord
	members    map[membershipKey]tenancy.Membership
	memberPool map[membershipKey]string
	settings   map[string]tenancy.PoolSettings
	approvals  map[string]tenancy.Approval
	hosts      map[string]tenancy.ApplicationHost
	votes      map[string]map[string]tenancy.ApprovalVote
	now        func() time.Time
	mu         sync.Mutex
	required   bool
}

// poolRecord is a pool and whether it was soft-deleted.
type poolRecord struct {
	pool    tenancy.Pool
	deleted bool
}

// appRecord is an application and whether it was soft-deleted.
type appRecord struct {
	app     tenancy.Application
	deleted bool
}

// membershipKey identifies a membership.
type membershipKey struct {
	userID string
	appID  string
}

// Option configures a Store.
type Option func(*Store)

// WithRequiredPool makes every tenant-scoped call fail with scope.ErrNoPool when
// its context carries no pool, instead of acting in scope.DefaultPoolID, as the
// Postgres store's option of the same name does.
func WithRequiredPool() Option {
	return func(s *Store) {
		s.required = true
	}
}

// NewStore returns an empty Store.
func NewStore(opts ...Option) *Store {
	s := &Store{
		pools:      map[string]poolRecord{},
		apps:       map[string]appRecord{},
		members:    map[membershipKey]tenancy.Membership{},
		memberPool: map[membershipKey]string{},
		settings:   map[string]tenancy.PoolSettings{},
		approvals:  map[string]tenancy.Approval{},
		hosts:      map[string]tenancy.ApplicationHost{},
		votes:      map[string]map[string]tenancy.ApprovalVote{},
		now:        time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}

	return s
}

// pool returns the pool a tenant-scoped call acts in: the one on its context, or
// the default one when there is none and the store does not require it.
func (s *Store) pool(ctx context.Context) (string, error) {
	if s.required {
		//nolint:wrapcheck // the sentinel is the contract; callers match it with errors.Is
		return scope.RequirePool(ctx)
	}

	return scope.Pool(ctx), nil
}

// CreatePool implements tenancy.PoolWriter: codes are unique among live pools.
func (s *Store) CreatePool(_ context.Context, p tenancy.Pool) (tenancy.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.pools {
		if !cur.deleted && cur.pool.Code == p.Code {
			return tenancy.Pool{}, tenancy.ErrPoolCodeTaken
		}
	}
	p.CreatedAt = s.now()
	s.pools[p.ID] = poolRecord{pool: p}
	if _, ok := s.settings[p.ID]; !ok {
		s.settings[p.ID] = tenancy.PoolSettings{
			SessionScope: tenancy.ScopeApplication,
			PATScopeMax:  tenancy.ScopeApplication,
		}
	}

	return p, nil
}

// GetPool implements tenancy.PoolReader.
func (s *Store) GetPool(_ context.Context, id string) (tenancy.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return tenancy.Pool{}, tenancy.ErrPoolNotFound
	}

	return cur.pool, nil
}

// GetPoolByCode implements tenancy.PoolReader.
func (s *Store) GetPoolByCode(_ context.Context, code string) (tenancy.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.pools {
		if !cur.deleted && cur.pool.Code == code {
			return cur.pool, nil
		}
	}

	return tenancy.Pool{}, tenancy.ErrPoolNotFound
}

// ListPools implements tenancy.PoolReader: one keyset page ordered by id.
func (s *Store) ListPools(_ context.Context, page tenancy.Page) ([]tenancy.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pools := make([]tenancy.Pool, 0, len(s.pools))
	for _, cur := range s.pools {
		if !cur.deleted {
			pools = append(pools, cur.pool)
		}
	}
	slices.SortFunc(pools, func(a, b tenancy.Pool) int { return cmp.Compare(a.ID, b.ID) })

	return pageOf(pools, page, func(p tenancy.Pool) string { return p.ID }), nil
}

// DeletePool implements tenancy.PoolWriter. Only an application is counted as
// a dependent here; see the package doc.
func (s *Store) DeletePool(_ context.Context, id, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.apps {
		if !cur.deleted && cur.app.PoolID == id {
			return tenancy.ErrPoolInUse
		}
	}
	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return tenancy.ErrPoolNotFound
	}
	cur.deleted = true
	s.pools[id] = cur

	return nil
}

// CreateApplication implements tenancy.ApplicationWriter.
func (s *Store) CreateApplication(_ context.Context, app tenancy.Application) (tenancy.Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// The foreign key checks that the pool row exists, deleted or not, so the
	// store does the same.
	if _, ok := s.pools[app.PoolID]; !ok {
		return tenancy.Application{}, tenancy.ErrPoolNotFound
	}
	for _, cur := range s.apps {
		if !cur.deleted && cur.app.Code == app.Code {
			return tenancy.Application{}, tenancy.ErrApplicationCodeTaken
		}
	}
	app.CreatedAt = s.now()
	s.apps[app.ID] = appRecord{app: app}

	return app, nil
}

// GetApplication implements tenancy.ApplicationReader.
func (s *Store) GetApplication(ctx context.Context, id string) (tenancy.Application, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return tenancy.Application{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	if !ok || cur.deleted || cur.app.PoolID != pool {
		return tenancy.Application{}, tenancy.ErrApplicationNotFound
	}

	return cur.app, nil
}

// GetApplicationPlatform implements tenancy.ApplicationPlatformReader. It reads
// by id whatever the pool, as the platform role does against Postgres.
func (s *Store) GetApplicationPlatform(_ context.Context, id string) (tenancy.Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	switch {
	case !ok:
		return tenancy.Application{}, tenancy.ErrApplicationNotFound
	case cur.deleted:
		return tenancy.Application{}, tenancy.ErrApplicationDeleted
	}

	return cur.app, nil
}

// GetApplicationByCode implements tenancy.ApplicationReader.
func (s *Store) GetApplicationByCode(_ context.Context, code string) (tenancy.Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.apps {
		if !cur.deleted && cur.app.Code == code {
			return cur.app, nil
		}
	}

	return tenancy.Application{}, tenancy.ErrApplicationNotFound
}

// ListApplications implements tenancy.ApplicationReader: one keyset page
// ordered by id.
func (s *Store) ListApplications(ctx context.Context, page tenancy.Page) ([]tenancy.Application, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	apps := make([]tenancy.Application, 0, len(s.apps))
	for _, cur := range s.apps {
		if !cur.deleted && cur.app.PoolID == pool {
			apps = append(apps, cur.app)
		}
	}
	slices.SortFunc(apps, func(a, b tenancy.Application) int { return cmp.Compare(a.ID, b.ID) })

	return pageOf(apps, page, func(a tenancy.Application) string { return a.ID }), nil
}

// SetRequireMembership implements tenancy.ApplicationConfigurer.
func (s *Store) SetRequireMembership(ctx context.Context, id string, require bool) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	if !ok || cur.deleted || cur.app.PoolID != pool {
		return tenancy.ErrApplicationNotFound
	}
	cur.app.RequireMembership = require
	s.apps[id] = cur

	return nil
}

// RepointApplication implements tenancy.ApplicationConfigurer: the new pool is
// set and the application's memberships are dropped in one step.
func (s *Store) RepointApplication(_ context.Context, id, poolID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	if !ok || cur.deleted {
		return tenancy.ErrApplicationNotFound
	}
	if _, ok := s.pools[poolID]; !ok {
		return tenancy.ErrPoolNotFound
	}
	cur.app.PoolID = poolID
	s.apps[id] = cur
	for key := range s.members {
		if key.appID == id {
			delete(s.members, key)
			delete(s.memberPool, key)
		}
	}

	return nil
}

// DeleteApplication implements tenancy.ApplicationWriter. A system application
// cannot be deleted.
func (s *Store) DeleteApplication(ctx context.Context, id, _ string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	if !ok || cur.deleted || cur.app.PoolID != pool {
		return tenancy.ErrApplicationNotFound
	}
	if cur.app.IsSystem {
		return tenancy.ErrApplicationProtected
	}
	// Tombstone the code, as the Postgres store does: a code is unique only
	// among live rows, so a deleted one must not resurface in logs or audit as
	// the new application's code.
	cur.app.Code = cur.app.Code + ":" + cur.app.ID
	cur.deleted = true
	s.apps[id] = cur
	for host, row := range s.hosts {
		if row.AppID == id {
			delete(s.hosts, host)
		}
	}

	return nil
}

// Grant implements tenancy.MembershipWriter: granting again re-activates a
// suspended membership.
func (s *Store) Grant(ctx context.Context, userID, appID, grantedBy string) (tenancy.Membership, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return tenancy.Membership{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if cur, ok := s.apps[appID]; !ok || cur.deleted || cur.app.PoolID != pool {
		return tenancy.Membership{}, tenancy.ErrApplicationNotFound
	}
	key := membershipKey{userID: userID, appID: appID}
	m := tenancy.Membership{
		UserID: userID, AppID: appID, Status: tenancy.MembershipActive,
		GrantedBy: grantedBy, GrantedAt: s.now(),
	}
	s.members[key] = m
	s.memberPool[key] = pool

	return m, nil
}

// SetStatus implements tenancy.MembershipWriter.
func (s *Store) SetStatus(ctx context.Context, userID, appID string, status tenancy.MembershipStatus) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := membershipKey{userID: userID, appID: appID}
	m, ok := s.members[key]
	if !ok || s.memberPool[key] != pool {
		return tenancy.ErrMembershipNotFound
	}
	m.Status = status
	s.members[key] = m

	return nil
}

// GetMembership implements tenancy.MembershipReader.
func (s *Store) GetMembership(ctx context.Context, userID, appID string) (tenancy.Membership, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return tenancy.Membership{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := membershipKey{userID: userID, appID: appID}
	m, ok := s.members[key]
	if !ok || s.memberPool[key] != pool {
		return tenancy.Membership{}, tenancy.ErrMembershipNotFound
	}

	return m, nil
}

// Revoke implements tenancy.MembershipWriter.
func (s *Store) Revoke(ctx context.Context, userID, appID string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := membershipKey{userID: userID, appID: appID}
	if _, ok := s.members[key]; !ok || s.memberPool[key] != pool {
		return tenancy.ErrMembershipNotFound
	}
	delete(s.members, key)
	delete(s.memberPool, key)

	return nil
}

// ListMemberships implements tenancy.MembershipLister: one keyset page of the
// application's memberships ordered by user id.
func (s *Store) ListMemberships(ctx context.Context, appID string, page tenancy.Page) ([]tenancy.Membership, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	members := make([]tenancy.Membership, 0, len(s.members))
	for key, m := range s.members {
		if key.appID == appID && s.memberPool[key] == pool {
			members = append(members, m)
		}
	}
	slices.SortFunc(members, func(a, b tenancy.Membership) int { return cmp.Compare(a.UserID, b.UserID) })

	return pageOf(members, page, func(m tenancy.Membership) string { return m.UserID }), nil
}

// CountMemberships implements tenancy.MembershipLister.
func (s *Store) CountMemberships(ctx context.Context, appID string) (int, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	n := 0
	for key := range s.members {
		if key.appID == appID && s.memberPool[key] == pool {
			n++
		}
	}

	return n, nil
}

// RenamePool implements tenancy.PoolRenamer. The code never changes.
func (s *Store) RenamePool(_ context.Context, id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return tenancy.ErrPoolNotFound
	}
	cur.pool.Name = name
	s.pools[id] = cur

	return nil
}

// UpdateApplication implements tenancy.ApplicationEditor. The code never
// changes.
func (s *Store) UpdateApplication(ctx context.Context, id, name, description string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	if !ok || cur.deleted || cur.app.PoolID != pool {
		return tenancy.ErrApplicationNotFound
	}
	cur.app.Name, cur.app.Description = name, description
	s.apps[id] = cur

	return nil
}

// pageOf returns the rows after page.After, at most page.Limit of them. rows
// must already be sorted by id.
func pageOf[T any](rows []T, page tenancy.Page, id func(T) string) []T {
	out := make([]T, 0, min(page.Limit, len(rows)))
	for _, row := range rows {
		if len(out) >= page.Limit {
			break
		}
		if page.After != "" && id(row) <= page.After {
			continue
		}
		out = append(out, row)
	}

	return out
}

// GetPoolSettings implements tenancy.SettingsStore.
func (s *Store) GetPoolSettings(ctx context.Context, poolID string) (tenancy.PoolSettings, error) {
	if _, err := s.pool(ctx); err != nil {
		return tenancy.PoolSettings{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[poolID]
	if !ok || cur.deleted {
		return tenancy.PoolSettings{}, tenancy.ErrPoolNotFound
	}
	settings, ok := s.settings[poolID]
	if !ok {
		settings = tenancy.PoolSettings{
			SessionScope: tenancy.ScopeApplication,
			PATScopeMax:  tenancy.ScopeApplication,
		}
	}

	return settings, nil
}

// GetApplicationPolicy implements tenancy.SettingsStore.
func (s *Store) GetApplicationPolicy(
	ctx context.Context, appID, poolID string,
) (tenancy.ApplicationPolicy, error) {
	if _, err := s.pool(ctx); err != nil {
		return tenancy.ApplicationPolicy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[appID]
	if !ok || cur.deleted || cur.app.PoolID != poolID {
		return tenancy.ApplicationPolicy{}, tenancy.ErrApplicationNotFound
	}

	return tenancy.ApplicationPolicy{Isolated: cur.app.Isolated}, nil
}

// UpdatePoolSettings implements tenancy.SettingsStore.
func (s *Store) UpdatePoolSettings(
	ctx context.Context, poolID string, settings tenancy.PoolSettings,
) error {
	if _, err := s.pool(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[poolID]
	if !ok || cur.deleted {
		return tenancy.ErrPoolNotFound
	}
	s.settings[poolID] = settings

	return nil
}

// UpdateApplicationPolicy implements tenancy.SettingsStore.
func (s *Store) UpdateApplicationPolicy(ctx context.Context, appID, poolID string, isolated bool) error {
	if _, err := s.pool(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[appID]
	if !ok || cur.deleted || cur.app.PoolID != poolID {
		return tenancy.ErrApplicationNotFound
	}
	cur.app.Isolated = isolated
	s.apps[appID] = cur

	return nil
}

// CreateApproval implements tenancy.ApprovalStore.
func (s *Store) CreateApproval(_ context.Context, a tenancy.Approval) (tenancy.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	a.CreatedAt = s.now()
	s.approvals[a.ID] = a
	s.votes[a.ID] = map[string]tenancy.ApprovalVote{}

	return a, nil
}

// GetApproval implements tenancy.ApprovalStore.
func (s *Store) GetApproval(ctx context.Context, id, poolID string) (tenancy.Approval, error) {
	if _, err := s.pool(ctx); err != nil {
		return tenancy.Approval{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	a, ok := s.approvals[id]
	if !ok || a.PoolID != poolID {
		return tenancy.Approval{}, tenancy.ErrApprovalNotFound
	}

	return a, nil
}

// ListApprovals implements tenancy.ApprovalStore.
func (s *Store) ListApprovals(
	ctx context.Context, poolID string, status tenancy.ApprovalStatus,
) ([]tenancy.Approval, error) {
	if _, err := s.pool(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]tenancy.Approval, 0, len(s.approvals))
	for _, a := range s.approvals {
		if a.PoolID == poolID && a.Status == status {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b tenancy.Approval) int {
		return cmp.Compare(b.CreatedAt.String()+b.ID, a.CreatedAt.String()+a.ID)
	})

	return out, nil
}

// AddVote implements tenancy.ApprovalStore.
func (s *Store) AddVote(_ context.Context, v tenancy.ApprovalVote) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	a, ok := s.approvals[v.ApprovalID]
	if !ok || a.PoolID != v.PoolID || a.Status != tenancy.ApprovalPending {
		return 0, tenancy.ErrApprovalNotFound
	}
	if _, voted := s.votes[v.ApprovalID][v.ActorID]; voted {
		return 0, tenancy.ErrAlreadyVoted
	}
	v.CreatedAt = s.now()
	s.votes[v.ApprovalID][v.ActorID] = v
	n := 0
	for _, vote := range s.votes[v.ApprovalID] {
		if vote.Decision == tenancy.VoteApprove {
			n++
		}
	}

	return n, nil
}

// DecideApproval implements tenancy.ApprovalStore.
func (s *Store) DecideApproval(
	ctx context.Context, id, poolID string, status tenancy.ApprovalStatus, at time.Time,
) error {
	if _, err := s.pool(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	a, ok := s.approvals[id]
	if !ok || a.PoolID != poolID {
		return tenancy.ErrApprovalNotFound
	}
	a.Status = status
	a.DecidedAt = &at
	s.approvals[id] = a

	return nil
}
