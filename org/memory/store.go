// Package memory implements org.Repository in process, for tests and for
// consumers that run without Postgres. It mirrors org/postgres: codes are
// unique among live rows, deletes are soft, paging is keyset-ordered by id,
// and memberships upsert to active. The shared suite in org/storetest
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

	"github.com/ralvarezdev/identity/v2/org"
	"github.com/ralvarezdev/identity/v2/scope"
)

// Compile-time checks: Store offers the repository and every optional
// capability the Postgres adapter does.
var (
	_ org.Repository        = (*Store)(nil)
	_ org.MembershipLister  = (*Store)(nil)
	_ org.PoolRenamer       = (*Store)(nil)
	_ org.ApplicationEditor = (*Store)(nil)
)

// Store is a concurrency-safe in-memory org repository. The zero value is
// not usable; construct it with NewStore.
type Store struct {
	pools      map[string]poolRecord
	apps       map[string]appRecord
	members    map[membershipKey]org.Membership
	memberPool map[membershipKey]string
	settings   map[string]org.PoolSettings
	approvals  map[string]org.Approval
	hosts      map[string]org.ApplicationHost
	votes      map[string]map[string]org.ApprovalVote
	tenants    map[string]tenantRecord
	now        func() time.Time
	mu         sync.Mutex
	required   bool
}

// tenantRecord is a tenant and whether it was soft-deleted.
type tenantRecord struct {
	tenant  org.Tenant
	deleted bool
}

// poolRecord is a pool and whether it was soft-deleted.
type poolRecord struct {
	pool    org.Pool
	deleted bool
}

// appRecord is an application and whether it was soft-deleted.
type appRecord struct {
	app     org.Application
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

// NewStore returns an empty Store. It seeds the two tenants every instance has (ADR 0009), as
// migration 048 does: the default tenant adopts the historical default pool and the root tenant
// has no pool until EnsureRoot creates it.
func NewStore(opts ...Option) *Store {
	s := &Store{
		pools:      map[string]poolRecord{},
		apps:       map[string]appRecord{},
		members:    map[membershipKey]org.Membership{},
		memberPool: map[membershipKey]string{},
		settings:   map[string]org.PoolSettings{},
		approvals:  map[string]org.Approval{},
		hosts:      map[string]org.ApplicationHost{},
		votes:      map[string]map[string]org.ApprovalVote{},
		tenants:    map[string]tenantRecord{},
		now:        time.Now,
	}
	s.seedTenants()
	for _, opt := range opts {
		opt(s)
	}

	return s
}

// seedTenants inserts the default and root tenants, the two rows migration 048 seeds.
func (s *Store) seedTenants() {
	s.tenants[org.DefaultTenantID] = tenantRecord{tenant: org.Tenant{
		ID: org.DefaultTenantID, Code: org.DefaultCode, Name: "Default",
		AdminPoolID: scope.DefaultPoolID, DefaultPoolID: scope.DefaultPoolID,
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
		CreatedAt: s.now(),
	}}
	s.tenants[org.RootTenantID] = tenantRecord{tenant: org.Tenant{
		ID: org.RootTenantID, Code: "root", Name: "Root",
		MaxPools: org.DefaultMaxPools, MaxApplications: org.DefaultMaxApplications,
		CreatedAt: s.now(),
	}}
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

// CreatePool implements org.PoolWriter: codes are unique among live pools.
func (s *Store) CreatePool(_ context.Context, p org.Pool) (org.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.pools {
		if !cur.deleted && cur.pool.Code == p.Code {
			return org.Pool{}, org.ErrPoolCodeTaken
		}
	}
	p.CreatedAt = s.now()
	if p.TenantID == "" {
		p.TenantID = org.DefaultTenantID
	}
	tenant, ok := s.tenants[p.TenantID]
	if !ok || tenant.deleted {
		return org.Pool{}, org.ErrTenantNotFound
	}
	if err := s.checkPoolQuotaLocked(p.TenantID, tenant.tenant); err != nil {
		return org.Pool{}, err
	}
	s.pools[p.ID] = poolRecord{pool: p}
	if _, ok := s.settings[p.ID]; !ok {
		s.settings[p.ID] = defaultPoolSettings()
	}

	return p, nil
}

// GetPool implements org.PoolReader.
func (s *Store) GetPool(_ context.Context, id string) (org.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return org.Pool{}, org.ErrPoolNotFound
	}

	return cur.pool, nil
}

// GetPoolByCode implements org.PoolReader.
func (s *Store) GetPoolByCode(_ context.Context, code string) (org.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.pools {
		if !cur.deleted && cur.pool.Code == code {
			return cur.pool, nil
		}
	}

	return org.Pool{}, org.ErrPoolNotFound
}

// ListPools implements org.PoolReader: one keyset page ordered by id.
func (s *Store) ListPools(_ context.Context, page org.Page) ([]org.Pool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pools := make([]org.Pool, 0, len(s.pools))
	for _, cur := range s.pools {
		if !cur.deleted {
			pools = append(pools, cur.pool)
		}
	}
	slices.SortFunc(pools, func(a, b org.Pool) int { return cmp.Compare(a.ID, b.ID) })

	return pageOf(pools, page, func(p org.Pool) string { return p.ID }), nil
}

// DeletePool implements org.PoolWriter. Only an application is counted as
// a dependent here; see the package doc.
func (s *Store) DeletePool(_ context.Context, id, _ string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.apps {
		if !cur.deleted && cur.app.PoolID == id {
			return org.ErrPoolInUse
		}
	}
	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return org.ErrPoolNotFound
	}
	cur.deleted = true
	s.pools[id] = cur

	return nil
}

// CreateApplication implements org.ApplicationWriter.
func (s *Store) CreateApplication(_ context.Context, app org.Application) (org.Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// The foreign key checks that the pool row exists, deleted or not, so the
	// store does the same.
	pool, ok := s.pools[app.PoolID]
	if !ok {
		return org.Application{}, org.ErrPoolNotFound
	}
	if err := s.checkApplicationQuotaLocked(pool.pool.TenantID); err != nil {
		return org.Application{}, err
	}
	for _, cur := range s.apps {
		if !cur.deleted && cur.app.Code == app.Code {
			return org.Application{}, org.ErrApplicationCodeTaken
		}
	}
	app.CreatedAt = s.now()
	s.apps[app.ID] = appRecord{app: app}

	return app, nil
}

// GetApplication implements org.ApplicationReader.
func (s *Store) GetApplication(ctx context.Context, id string) (org.Application, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return org.Application{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	if !ok || cur.deleted || cur.app.PoolID != pool {
		return org.Application{}, org.ErrApplicationNotFound
	}

	return cur.app, nil
}

// GetApplicationPlatform implements org.ApplicationPlatformReader. It reads
// by id whatever the pool, as the platform role does against Postgres.
func (s *Store) GetApplicationPlatform(_ context.Context, id string) (org.Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	switch {
	case !ok:
		return org.Application{}, org.ErrApplicationNotFound
	case cur.deleted:
		return org.Application{}, org.ErrApplicationDeleted
	}

	return cur.app, nil
}

// GetApplicationByCode implements org.ApplicationReader.
func (s *Store) GetApplicationByCode(_ context.Context, code string) (org.Application, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cur := range s.apps {
		if !cur.deleted && cur.app.Code == code {
			return cur.app, nil
		}
	}

	return org.Application{}, org.ErrApplicationNotFound
}

// ListApplications implements org.ApplicationReader: one keyset page
// ordered by id.
func (s *Store) ListApplications(ctx context.Context, page org.Page) ([]org.Application, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	apps := make([]org.Application, 0, len(s.apps))
	for _, cur := range s.apps {
		if !cur.deleted && cur.app.PoolID == pool {
			apps = append(apps, cur.app)
		}
	}
	slices.SortFunc(apps, func(a, b org.Application) int { return cmp.Compare(a.ID, b.ID) })

	return pageOf(apps, page, func(a org.Application) string { return a.ID }), nil
}

// SetRequireMembership implements org.ApplicationConfigurer.
func (s *Store) SetRequireMembership(ctx context.Context, id string, require bool) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	if !ok || cur.deleted || cur.app.PoolID != pool {
		return org.ErrApplicationNotFound
	}
	cur.app.RequireMembership = require
	s.apps[id] = cur

	return nil
}

// RepointApplication implements org.ApplicationConfigurer: the new pool is
// set and the application's memberships are dropped in one step.
func (s *Store) RepointApplication(_ context.Context, id, poolID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[id]
	if !ok || cur.deleted {
		return org.ErrApplicationNotFound
	}
	target, ok := s.pools[poolID]
	if !ok {
		return org.ErrPoolNotFound
	}
	if from, ok := s.pools[cur.app.PoolID]; ok && from.pool.TenantID != target.pool.TenantID {
		return org.ErrCrossTenantRepoint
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

// DeleteApplication implements org.ApplicationWriter. A root application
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
		return org.ErrApplicationNotFound
	}
	if cur.app.IsRoot {
		return org.ErrApplicationProtected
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

// Grant implements org.MembershipWriter: granting again re-activates a
// suspended membership.
func (s *Store) Grant(ctx context.Context, userID, appID, grantedBy string) (org.Membership, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return org.Membership{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if cur, ok := s.apps[appID]; !ok || cur.deleted || cur.app.PoolID != pool {
		return org.Membership{}, org.ErrApplicationNotFound
	}
	key := membershipKey{userID: userID, appID: appID}
	m := org.Membership{
		UserID: userID, AppID: appID, Status: org.MembershipActive,
		GrantedBy: grantedBy, GrantedAt: s.now(),
	}
	s.members[key] = m
	s.memberPool[key] = pool

	return m, nil
}

// SetStatus implements org.MembershipWriter.
func (s *Store) SetStatus(ctx context.Context, userID, appID string, status org.MembershipStatus) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := membershipKey{userID: userID, appID: appID}
	m, ok := s.members[key]
	if !ok || s.memberPool[key] != pool {
		return org.ErrMembershipNotFound
	}
	m.Status = status
	s.members[key] = m

	return nil
}

// GetMembership implements org.MembershipReader.
func (s *Store) GetMembership(ctx context.Context, userID, appID string) (org.Membership, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return org.Membership{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := membershipKey{userID: userID, appID: appID}
	m, ok := s.members[key]
	if !ok || s.memberPool[key] != pool {
		return org.Membership{}, org.ErrMembershipNotFound
	}

	return m, nil
}

// Revoke implements org.MembershipWriter.
func (s *Store) Revoke(ctx context.Context, userID, appID string) error {
	pool, err := s.pool(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := membershipKey{userID: userID, appID: appID}
	if _, ok := s.members[key]; !ok || s.memberPool[key] != pool {
		return org.ErrMembershipNotFound
	}
	delete(s.members, key)
	delete(s.memberPool, key)

	return nil
}

// ListMemberships implements org.MembershipLister: one keyset page of the
// application's memberships ordered by user id.
func (s *Store) ListMemberships(ctx context.Context, appID string, page org.Page) ([]org.Membership, error) {
	pool, err := s.pool(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	members := make([]org.Membership, 0, len(s.members))
	for key, m := range s.members {
		if key.appID == appID && s.memberPool[key] == pool {
			members = append(members, m)
		}
	}
	slices.SortFunc(members, func(a, b org.Membership) int { return cmp.Compare(a.UserID, b.UserID) })

	return pageOf(members, page, func(m org.Membership) string { return m.UserID }), nil
}

// CountMemberships implements org.MembershipLister.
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

// RenamePool implements org.PoolRenamer. The code never changes.
func (s *Store) RenamePool(_ context.Context, id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[id]
	if !ok || cur.deleted {
		return org.ErrPoolNotFound
	}
	cur.pool.Name = name
	s.pools[id] = cur

	return nil
}

// UpdateApplication implements org.ApplicationEditor. The code never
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
		return org.ErrApplicationNotFound
	}
	cur.app.Name, cur.app.Description = name, description
	s.apps[id] = cur

	return nil
}

// pageOf returns the rows after page.After, at most page.Limit of them. rows
// must already be sorted by id.
func pageOf[T any](rows []T, page org.Page, id func(T) string) []T {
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

// GetPoolSettings implements org.SettingsStore.
func (s *Store) GetPoolSettings(ctx context.Context, poolID string) (org.PoolSettings, error) {
	if _, err := s.pool(ctx); err != nil {
		return org.PoolSettings{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[poolID]
	if !ok || cur.deleted {
		return org.PoolSettings{}, org.ErrPoolNotFound
	}
	settings, ok := s.settings[poolID]
	if !ok {
		settings = org.PoolSettings{
			SessionScope: org.ScopeApplication,
			PATScopeMax:  org.ScopeApplication,
		}
	}

	return settings, nil
}

// GetApplicationPolicy implements org.SettingsStore.
func (s *Store) GetApplicationPolicy(
	ctx context.Context, appID, poolID string,
) (org.ApplicationPolicy, error) {
	if _, err := s.pool(ctx); err != nil {
		return org.ApplicationPolicy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[appID]
	if !ok || cur.deleted || cur.app.PoolID != poolID {
		return org.ApplicationPolicy{}, org.ErrApplicationNotFound
	}

	return org.ApplicationPolicy{Isolated: cur.app.Isolated}, nil
}

// UpdatePoolSettings implements org.SettingsStore.
func (s *Store) UpdatePoolSettings(
	ctx context.Context, poolID string, settings org.PoolSettings,
) error {
	if _, err := s.pool(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.pools[poolID]
	if !ok || cur.deleted {
		return org.ErrPoolNotFound
	}
	s.settings[poolID] = settings

	return nil
}

// UpdateApplicationPolicy implements org.SettingsStore.
func (s *Store) UpdateApplicationPolicy(ctx context.Context, appID, poolID string, isolated bool) error {
	if _, err := s.pool(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, ok := s.apps[appID]
	if !ok || cur.deleted || cur.app.PoolID != poolID {
		return org.ErrApplicationNotFound
	}
	cur.app.Isolated = isolated
	s.apps[appID] = cur

	return nil
}

// CreateApproval implements org.ApprovalStore.
func (s *Store) CreateApproval(_ context.Context, a org.Approval) (org.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	a.CreatedAt = s.now()
	s.approvals[a.ID] = a
	s.votes[a.ID] = map[string]org.ApprovalVote{}

	return a, nil
}

// GetApproval implements org.ApprovalStore.
func (s *Store) GetApproval(ctx context.Context, id, poolID string) (org.Approval, error) {
	if _, err := s.pool(ctx); err != nil {
		return org.Approval{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	a, ok := s.approvals[id]
	if !ok || a.PoolID != poolID {
		return org.Approval{}, org.ErrApprovalNotFound
	}

	return a, nil
}

// ListApprovals implements org.ApprovalStore.
func (s *Store) ListApprovals(
	ctx context.Context, poolID string, status org.ApprovalStatus,
) ([]org.Approval, error) {
	if _, err := s.pool(ctx); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]org.Approval, 0, len(s.approvals))
	for _, a := range s.approvals {
		if a.PoolID == poolID && a.Status == status {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(a, b org.Approval) int {
		return cmp.Compare(b.CreatedAt.String()+b.ID, a.CreatedAt.String()+a.ID)
	})

	return out, nil
}

// AddVote implements org.ApprovalStore.
func (s *Store) AddVote(_ context.Context, v org.ApprovalVote) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	a, ok := s.approvals[v.ApprovalID]
	if !ok || a.PoolID != v.PoolID || a.Status != org.ApprovalPending {
		return 0, org.ErrApprovalNotFound
	}
	if _, voted := s.votes[v.ApprovalID][v.ActorID]; voted {
		return 0, org.ErrAlreadyVoted
	}
	v.CreatedAt = s.now()
	s.votes[v.ApprovalID][v.ActorID] = v
	n := 0
	for _, vote := range s.votes[v.ApprovalID] {
		if vote.Decision == org.VoteApprove {
			n++
		}
	}

	return n, nil
}

// DecideApproval implements org.ApprovalStore.
func (s *Store) DecideApproval(
	ctx context.Context, id, poolID string, status org.ApprovalStatus, at time.Time,
) error {
	if _, err := s.pool(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	a, ok := s.approvals[id]
	if !ok || a.PoolID != poolID {
		return org.ErrApprovalNotFound
	}
	a.Status = status
	a.DecidedAt = &at
	s.approvals[id] = a

	return nil
}

// checkPoolQuotaLocked refuses a pool beyond its tenant's ceiling. The caller holds the lock. The
// root tenant is exempt (ADR 0009).
func (s *Store) checkPoolQuotaLocked(tenantID string, tenant org.Tenant) error {
	if tenantID == org.RootTenantID {
		return nil
	}
	var live int
	for _, cur := range s.pools {
		if !cur.deleted && cur.pool.TenantID == tenantID {
			live++
		}
	}
	if live >= tenant.MaxPools {
		return org.ErrTenantQuotaExceeded
	}

	return nil
}

// checkApplicationQuotaLocked refuses an application beyond the ceiling of the tenant that owns
// its pool. The caller holds the lock. The root tenant is exempt (ADR 0009).
func (s *Store) checkApplicationQuotaLocked(tenantID string) error {
	tenant, ok := s.tenants[tenantID]
	if !ok || tenant.deleted {
		return org.ErrTenantNotFound
	}
	if tenantID == org.RootTenantID {
		return nil
	}
	var live int
	for _, cur := range s.apps {
		if cur.deleted {
			continue
		}
		if pool, exists := s.pools[cur.app.PoolID]; exists && pool.pool.TenantID == tenantID {
			live++
		}
	}
	if live >= tenant.tenant.MaxApplications {
		return org.ErrTenantQuotaExceeded
	}

	return nil
}
