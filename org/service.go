package org

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	// defaultPageLimit is the page size when the caller names none.
	defaultPageLimit = 50
	// maxPageLimit caps a page.
	maxPageLimit = 200
	// auditPoolSuspend and auditPoolResume are the actions of the pool lifecycle events.
	auditPoolSuspend = "pool.suspend"
	auditPoolResume  = "pool.resume"
	// detailReason is the key of the suspension reason in an event's detail.
	detailReason = "reason"
)

// ErrNotPermitted is returned by CanEnter when the user may not use the
// application.
var ErrNotPermitted = errors.New("org: user may not enter the application")

// codePattern is the shape of a pool or application code: it is a token
// audience and a URL path segment, so it stays lower-case and boring.
var codePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// Service holds the org use cases: validation and id generation in front
// of a Repository.
type Service struct {
	repo Repository
	// revoker cuts credentials when a policy narrows or a membership leaves.
	revoker CredentialRevoker
	// auditor receives the pool lifecycle events, nil when none is wired.
	auditor Auditor
	// multiPool refuses RepointApplication: moving an application to another
	// pool would carry its audience and the credentials minted for it to
	// another set of users.
	multiPool bool
	// requiredApprovals is the platform's count for widening a pool setting:
	// 1 applies immediately, 2 is two-person approval.
	requiredApprovals int
	// approvalTTL is how long a pending request waits before it expires.
	approvalTTL time.Duration
}

// Option configures a Service.
type Option func(*Service)

// WithAuditor wires the receiver of the pool lifecycle events (SuspendPool and ResumePool).
func WithAuditor(auditor Auditor) Option {
	return func(s *Service) { s.auditor = auditor }
}

// WithMultiPool declares that the instance serves several pools. It forbids
// RepointApplication with ErrRepointNotAllowed: create a new application and
// migrate the users instead. A single-pool instance keeps the operation.
func WithMultiPool() Option {
	return func(s *Service) {
		s.multiPool = true
	}
}

// WithRequiredApprovals sets how many administrators must approve a widening
// of a pool setting. One (the default) applies it immediately; two is
// two-person approval. Values below one are treated as one.
func WithRequiredApprovals(n int) Option {
	return func(s *Service) {
		if n < 1 {
			n = 1
		}
		s.requiredApprovals = n
	}
}

// WithCredentialRevoker wires the port L0-8 calls when a policy narrows or a
// membership is suspended or removed.
func WithCredentialRevoker(revoker CredentialRevoker) Option {
	return func(s *Service) { s.revoker = revoker }
}

// WithApprovalTTL overrides how long a pending approval waits (24 hours by
// default).
func WithApprovalTTL(ttl time.Duration) Option {
	return func(s *Service) {
		if ttl > 0 {
			s.approvalTTL = ttl
		}
	}
}

// NewService returns a Service over repo.
func NewService(repo Repository, opts ...Option) *Service {
	s := &Service{repo: repo, requiredApprovals: 1, approvalTTL: DefaultApprovalTTL}
	for _, opt := range opts {
		opt(s)
	}

	return s
}

// CreatePool creates a pool with the given code and name, in the tenant on the context when there
// is one. Without a tenant the pool joins the default tenant (ADR 0009).
func (s *Service) CreatePool(ctx context.Context, code, name string) (Pool, error) {
	if err := validate(code, name); err != nil {
		return Pool{}, err
	}

	pool, err := s.repo.CreatePool(ctx, Pool{
		ID: uuid.NewV7().String(), Code: code, Name: strings.TrimSpace(name),
		TenantID: scope.Tenant(ctx),
	})
	if err != nil {
		return Pool{}, fmt.Errorf("org: create pool: %w", err)
	}

	return pool, nil
}

// GetPool returns a pool by id. A context that carries a tenant other than the pool's is refused
// with ErrPoolNotFound, so a pool of another tenant is not found by id (ADR 0009).
func (s *Service) GetPool(ctx context.Context, id string) (Pool, error) {
	pool, err := s.repo.GetPool(ctx, id)
	if err != nil {
		return Pool{}, fmt.Errorf("org: get pool: %w", err)
	}
	if scope.HasTenant(ctx) && pool.TenantID != scope.Tenant(ctx) {
		return Pool{}, fmt.Errorf("org: get pool: %w", ErrPoolNotFound)
	}

	return pool, nil
}

// ListPools returns one page of pools and the cursor for the next one (empty
// on the last page).
func (s *Service) ListPools(ctx context.Context, page Page) (pools []Pool, next string, err error) {
	limit := clamp(page.Limit)

	rows, err := s.repo.ListPools(ctx, Page{After: page.After, Limit: limit + 1})
	if err != nil {
		return nil, "", fmt.Errorf("org: list pools: %w", err)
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
		return fmt.Errorf("org: delete pool: %w", err)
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
		return Application{}, fmt.Errorf("org: create application: %w", err)
	}

	return created, nil
}

// GetApplication returns an application by id.
func (s *Service) GetApplication(ctx context.Context, id string) (Application, error) {
	app, err := s.repo.GetApplication(ctx, id)
	if err != nil {
		return Application{}, fmt.Errorf("org: get application: %w", err)
	}

	return app, nil
}

// GetApplicationPlatform returns the application with the id whatever its pool,
// for the platform role: it needs no pool on the context. It reports
// ErrApplicationNotFound for an unknown id, ErrApplicationDeleted for a deleted
// row and ErrNotSupported over a repository without ApplicationPlatformReader.
func (s *Service) GetApplicationPlatform(ctx context.Context, id string) (Application, error) {
	reader, ok := s.repo.(ApplicationPlatformReader)
	if !ok {
		return Application{}, ErrNotSupported
	}
	app, err := reader.GetApplicationPlatform(ctx, id)
	if err != nil {
		return Application{}, fmt.Errorf("org: get application (platform): %w", err)
	}

	return app, nil
}

// GetApplicationByCode returns an application by its code, which is also the
// audience of the tokens minted for it.
func (s *Service) GetApplicationByCode(ctx context.Context, code string) (Application, error) {
	app, err := s.repo.GetApplicationByCode(ctx, code)
	if err != nil {
		return Application{}, fmt.Errorf("org: get application by code: %w", err)
	}

	return app, nil
}

// ListApplications returns one page of applications and the next cursor.
func (s *Service) ListApplications(ctx context.Context, page Page) (apps []Application, next string, err error) {
	limit := clamp(page.Limit)

	rows, err := s.repo.ListApplications(ctx, Page{After: page.After, Limit: limit + 1})
	if err != nil {
		return nil, "", fmt.Errorf("org: list applications: %w", err)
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
		return fmt.Errorf("org: set require membership: %w", err)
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
		return nil, "", fmt.Errorf("org: list memberships: %w", err)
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
		return 0, fmt.Errorf("org: count memberships: %w", err)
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
		return fmt.Errorf("org: rename pool: %w", err)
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
		return fmt.Errorf("org: update application: %w", err)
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
// new application and migrate the users instead. A move to a pool of another
// tenant is ErrCrossTenantRepoint even in single-pool mode: an application's
// tenant is its pool's, and the tenant boundary is not crossed by a repoint.
func (s *Service) RepointApplication(ctx context.Context, id, poolID string) error {
	if s.multiPool {
		return ErrRepointNotAllowed
	}
	if _, err := s.repo.GetPool(ctx, poolID); err != nil {
		return fmt.Errorf("org: repoint application: %w", err)
	}
	if err := s.repo.RepointApplication(ctx, id, poolID); err != nil {
		return fmt.Errorf("org: repoint application: %w", err)
	}

	return nil
}

// DeleteApplication soft-deletes a non-root application, recording deletedBy.
// A root application cannot be deleted.
func (s *Service) DeleteApplication(ctx context.Context, id, deletedBy string) error {
	if err := s.repo.DeleteApplication(ctx, id, deletedBy); err != nil {
		return fmt.Errorf("org: delete application: %w", err)
	}

	return nil
}

// GrantMembership makes userID an active member of appID.
func (s *Service) GrantMembership(ctx context.Context, userID, appID, grantedBy string) (Membership, error) {
	m, err := s.repo.Grant(ctx, userID, appID, grantedBy)
	if err != nil {
		return Membership{}, fmt.Errorf("org: grant membership: %w", err)
	}

	return m, nil
}

// SuspendMembership denies the member entry without removing the membership:
// the row and its history stay, and SetStatus can lift it later.
func (s *Service) SuspendMembership(ctx context.Context, userID, appID string) error {
	if err := s.repo.SetStatus(ctx, userID, appID, MembershipSuspended); err != nil {
		return fmt.Errorf("org: suspend membership: %w", err)
	}
	return s.revokeMembership(ctx, userID, appID)
}

// RevokeMembership removes the membership.
func (s *Service) RevokeMembership(ctx context.Context, userID, appID string) error {
	if err := s.repo.Revoke(ctx, userID, appID); err != nil {
		return fmt.Errorf("org: revoke membership: %w", err)
	}
	return s.revokeMembership(ctx, userID, appID)
}

// revokeMembership cuts the credentials a user held in an application after
// losing the membership. It is best-effort only in the sense that the
// membership change already happened; a revoker failure is returned so the
// caller can retry it.
func (s *Service) revokeMembership(ctx context.Context, userID, appID string) error {
	if s.revoker == nil {
		return nil
	}
	app, err := s.GetApplication(ctx, appID)
	if err != nil {
		return fmt.Errorf("org: revoke membership credentials: %w", err)
	}
	if err := s.revoker.RevokeUserApplication(ctx, app.PoolID, userID, appID); err != nil {
		return fmt.Errorf("org: revoke membership credentials: %w", err)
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
		return false, fmt.Errorf("org: shared: %w", err)
	}
	if settings.SessionScope != ScopePool || !settings.AllowShared {
		return false, nil
	}
	policy, err := store.GetApplicationPolicy(ctx, appID, poolID)
	if err != nil {
		return false, fmt.Errorf("org: shared: %w", err)
	}

	return !policy.Isolated, nil
}

// PATScopeAllowed reports whether a PAT may be created with scope at appID:
// application scope is always allowed; pool scope needs the pool's
// pat_scope_max, the platform ceiling and a non-isolated application.
func (s *Service) PATScopeAllowed(ctx context.Context, poolID, appID, patScope string) (bool, error) {
	if patScope != string(ScopePool) {
		return true, nil
	}
	store, ok := s.repo.(SettingsStore)
	if !ok {
		return false, ErrNotSupported
	}
	settings, err := store.GetPoolSettings(ctx, poolID)
	if err != nil {
		return false, fmt.Errorf("org: pat scope: %w", err)
	}
	if settings.PATScopeMax != ScopePool || !settings.AllowShared {
		return false, nil
	}
	policy, err := store.GetApplicationPolicy(ctx, appID, poolID)
	if err != nil {
		return false, fmt.Errorf("org: pat scope: %w", err)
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
	if err := s.checkPoolLive(ctx, userPoolID); err != nil {
		return err
	}
	app, err := s.repo.GetApplication(ctx, appID)
	if err != nil {
		return fmt.Errorf("org: can enter: %w", err)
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

		return fmt.Errorf("org: can enter: %w", err)
	}
	if m.Status != MembershipActive {
		return ErrNotPermitted
	}

	return nil
}

// validate checks a code and a name.
func validate(code, name string) error {
	if err := validateCode(code); err != nil {
		return err
	}
	_, err := normalizeName(name)

	return err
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

// UpdatePoolSettings applies a pool's credential policies. Narrowing is
// immediate; widening (application -> pool) with more than one required
// approver becomes a pending request and applies nothing yet. AllowShared is
// the platform ceiling and is not changed here: it is read from the stored
// settings and preserved.
func (s *Service) UpdatePoolSettings(
	ctx context.Context, poolID, actorID string, settings PoolSettings,
) (UpdatePoolSettingsResult, error) {
	store, ok := s.repo.(SettingsStore)
	if !ok {
		return UpdatePoolSettingsResult{}, ErrNotSupported
	}
	if err := validateScope(settings.SessionScope); err != nil {
		return UpdatePoolSettingsResult{}, err
	}
	if err := validateScope(settings.PATScopeMax); err != nil {
		return UpdatePoolSettingsResult{}, err
	}
	old, err := store.GetPoolSettings(ctx, poolID)
	if err != nil {
		return UpdatePoolSettingsResult{}, fmt.Errorf("org: update pool settings: %w", err)
	}
	settings.AllowShared = old.AllowShared

	widen := func(from, to Scope) bool { return from != ScopePool && to == ScopePool }
	var approvals []Approval
	if s.requiredApprovals > 1 && widen(old.SessionScope, settings.SessionScope) {
		a, createErr := s.createApproval(ctx, poolID, ApprovalSessionScope, "",
			string(old.SessionScope), string(settings.SessionScope), actorID)
		if createErr != nil {
			return UpdatePoolSettingsResult{}, createErr
		}
		approvals = append(approvals, a)
	}
	if s.requiredApprovals > 1 && widen(old.PATScopeMax, settings.PATScopeMax) {
		a, createErr := s.createApproval(ctx, poolID, ApprovalPATScopeMax, "",
			string(old.PATScopeMax), string(settings.PATScopeMax), actorID)
		if createErr != nil {
			return UpdatePoolSettingsResult{}, createErr
		}
		approvals = append(approvals, a)
	}
	if len(approvals) > 0 {
		return UpdatePoolSettingsResult{Approvals: approvals}, nil
	}
	if err := store.UpdatePoolSettings(ctx, poolID, settings); err != nil {
		return UpdatePoolSettingsResult{}, fmt.Errorf("org: update pool settings: %w", err)
	}
	narrowed := (old.SessionScope == ScopePool && settings.SessionScope != ScopePool) ||
		(old.PATScopeMax == ScopePool && settings.PATScopeMax != ScopePool)
	if narrowed && s.revoker != nil {
		if err := s.revoker.RevokeShared(ctx, poolID); err != nil {
			return UpdatePoolSettingsResult{}, fmt.Errorf("org: revoke shared credentials: %w", err)
		}
	}

	return UpdatePoolSettingsResult{Applied: true}, nil
}

// SetPoolAllowShared sets the platform ceiling that lets a pool share
// credentials at all. It is platform work: the library has no platform role to
// check, so the consumer exposes it only to its platform operators.
func (s *Service) SetPoolAllowShared(ctx context.Context, poolID string, allow bool) error {
	store, ok := s.repo.(SettingsStore)
	if !ok {
		return ErrNotSupported
	}
	settings, err := store.GetPoolSettings(ctx, poolID)
	if err != nil {
		return fmt.Errorf("org: set allow shared: %w", err)
	}
	settings.AllowShared = allow
	if err := store.UpdatePoolSettings(ctx, poolID, settings); err != nil {
		return fmt.Errorf("org: set allow shared: %w", err)
	}

	return nil
}

// SetApplicationIsolated sets an application's isolated flag. Setting it
// closes (immediate); clearing it is a widening and follows the approval rule.
func (s *Service) SetApplicationIsolated(
	ctx context.Context, appID, actorID string, isolated bool,
) (UpdatePoolSettingsResult, error) {
	store, ok := s.repo.(SettingsStore)
	if !ok {
		return UpdatePoolSettingsResult{}, ErrNotSupported
	}
	app, err := s.GetApplication(ctx, appID)
	if err != nil {
		return UpdatePoolSettingsResult{}, err
	}
	policy, err := store.GetApplicationPolicy(ctx, appID, app.PoolID)
	if err != nil {
		return UpdatePoolSettingsResult{}, fmt.Errorf("org: set isolated: %w", err)
	}
	if policy.Isolated && !isolated && s.requiredApprovals > 1 {
		a, createErr := s.createApproval(ctx, app.PoolID, ApprovalApplicationIsolated, appID,
			"true", "false", actorID)
		if createErr != nil {
			return UpdatePoolSettingsResult{}, createErr
		}

		return UpdatePoolSettingsResult{Approvals: []Approval{a}}, nil
	}
	if err := store.UpdateApplicationPolicy(ctx, appID, app.PoolID, isolated); err != nil {
		return UpdatePoolSettingsResult{}, fmt.Errorf("org: set isolated: %w", err)
	}
	if isolated && s.revoker != nil {
		if err := s.revoker.RevokeShared(ctx, app.PoolID); err != nil {
			return UpdatePoolSettingsResult{}, fmt.Errorf("org: revoke shared credentials: %w", err)
		}
	}

	return UpdatePoolSettingsResult{Applied: true}, nil
}

// ApproveSetting records administrator actorID's approval of a pending request.
// It applies the change when the votes reach the required count. The requester
// cannot approve their own request, and an expired request applies nothing.
func (s *Service) ApproveSetting(
	ctx context.Context, approvalID, actorID string,
) (Approval, error) {
	store, ok := s.repo.(ApprovalStore)
	if !ok {
		return Approval{}, ErrNotSupported
	}
	a, err := s.approval(ctx, store, approvalID)
	if err != nil {
		return Approval{}, err
	}
	if a.Status != ApprovalPending || time.Now().After(a.ExpiresAt) {
		if a.Status == ApprovalPending {
			_ = store.DecideApproval(ctx, a.ID, a.PoolID, ApprovalExpired, time.Now())
		}

		return Approval{}, ErrApprovalNotAllowed
	}
	if actorID != "" && actorID == a.RequestedBy {
		return Approval{}, ErrApprovalNotAllowed
	}
	if applier, ok := s.repo.(ApprovalApplier); ok {
		approved, _, err := applier.ApplyApproval(ctx, ApprovalVote{
			ApprovalID: a.ID, PoolID: a.PoolID, ActorID: actorID, Decision: VoteApprove,
		}, time.Now())
		if err != nil {
			return Approval{}, fmt.Errorf("org: approve setting: %w", err)
		}

		return approved, nil
	}
	n, err := store.AddVote(ctx, ApprovalVote{
		ApprovalID: a.ID, PoolID: a.PoolID, ActorID: actorID, Decision: VoteApprove,
	})
	if err != nil {
		return Approval{}, fmt.Errorf("org: approve setting: %w", err)
	}
	if n < a.RequiredApprovals {
		return a, nil
	}
	if err := s.applyApproval(ctx, a); err != nil {
		return Approval{}, err
	}
	if err := store.DecideApproval(ctx, a.ID, a.PoolID, ApprovalApproved, time.Now()); err != nil {
		return Approval{}, fmt.Errorf("org: approve setting: %w", err)
	}
	a.Status = ApprovalApproved

	return a, nil
}

// RejectSetting rejects a pending request. One rejection closes it and applies
// nothing.
func (s *Service) RejectSetting(ctx context.Context, approvalID, actorID string) (Approval, error) {
	store, ok := s.repo.(ApprovalStore)
	if !ok {
		return Approval{}, ErrNotSupported
	}
	a, err := s.approval(ctx, store, approvalID)
	if err != nil {
		return Approval{}, err
	}
	if a.Status != ApprovalPending {
		return Approval{}, ErrApprovalNotAllowed
	}
	if _, err := store.AddVote(ctx, ApprovalVote{
		ApprovalID: a.ID, PoolID: a.PoolID, ActorID: actorID, Decision: VoteReject,
	}); err != nil {
		return Approval{}, fmt.Errorf("org: reject setting: %w", err)
	}
	if err := store.DecideApproval(ctx, a.ID, a.PoolID, ApprovalRejected, time.Now()); err != nil {
		return Approval{}, fmt.Errorf("org: reject setting: %w", err)
	}
	a.Status = ApprovalRejected

	return a, nil
}

// ListPendingApprovals returns the pool's pending widening requests.
func (s *Service) ListPendingApprovals(ctx context.Context, poolID string) ([]Approval, error) {
	store, ok := s.repo.(ApprovalStore)
	if !ok {
		return nil, ErrNotSupported
	}

	approvals, err := store.ListApprovals(ctx, poolID, ApprovalPending)
	if err != nil {
		return nil, fmt.Errorf("org: list approvals: %w", err)
	}

	return approvals, nil
}

func (s *Service) approval(
	ctx context.Context, store ApprovalStore, id string,
) (Approval, error) {
	poolID, err := scope.RequirePool(ctx)
	if err != nil {
		return Approval{}, err //nolint:wrapcheck // the caller matches scope.ErrNoPool
	}
	a, err := store.GetApproval(ctx, id, poolID)
	if err != nil {
		return Approval{}, fmt.Errorf("org: get approval: %w", err)
	}
	if a.Status == ApprovalPending && time.Now().After(a.ExpiresAt) {
		_ = store.DecideApproval(ctx, a.ID, a.PoolID, ApprovalExpired, time.Now())
		a.Status = ApprovalExpired
	}

	return a, nil
}

func (s *Service) createApproval(
	ctx context.Context, poolID string, operation ApprovalOperation, target, from, to, requestedBy string,
) (Approval, error) {
	store, ok := s.repo.(ApprovalStore)
	if !ok {
		return Approval{}, ErrNotSupported
	}
	a, err := store.CreateApproval(ctx, Approval{
		ID:                uuid.NewV7().String(),
		PoolID:            poolID,
		Operation:         operation,
		TargetID:          target,
		FromValue:         from,
		ToValue:           to,
		RequestedBy:       requestedBy,
		RequiredApprovals: s.requiredApprovals,
		Status:            ApprovalPending,
		ExpiresAt:         time.Now().Add(s.approvalTTL),
	})
	if err != nil {
		return Approval{}, fmt.Errorf("org: create approval: %w", err)
	}

	return a, nil
}

func (s *Service) applyApproval(ctx context.Context, a Approval) error {
	store, ok := s.repo.(SettingsStore)
	if !ok {
		return ErrNotSupported
	}
	switch a.Operation {
	case ApprovalSessionScope, ApprovalPATScopeMax:
		settings, err := store.GetPoolSettings(ctx, a.PoolID)
		if err != nil {
			return fmt.Errorf("org: apply approval: %w", err)
		}
		if a.Operation == ApprovalSessionScope {
			settings.SessionScope = Scope(a.ToValue)
		} else {
			settings.PATScopeMax = Scope(a.ToValue)
		}
		if err := store.UpdatePoolSettings(ctx, a.PoolID, settings); err != nil {
			return fmt.Errorf("org: apply approval: %w", err)
		}
	case ApprovalApplicationIsolated:
		if err := store.UpdateApplicationPolicy(ctx, a.TargetID, a.PoolID, false); err != nil {
			return fmt.Errorf("org: apply approval: %w", err)
		}
	default:
		return ErrApprovalNotAllowed
	}

	return nil
}

func validateScope(s Scope) error {
	switch s {
	case ScopeApplication, ScopePool:
		return nil
	default:
		return ErrInvalidCode
	}
}

// hosts returns the repository's host capability, or ErrNotSupported.
//
//nolint:ireturn // the optional capability is an interface by design
func (s *Service) hosts() (HostStore, error) {
	hosts, ok := s.repo.(HostStore)
	if !ok {
		return nil, ErrNotSupported
	}

	return hosts, nil
}

// AddHost registers a host for an application of the pool on the context. The
// host is normalized first; a name that is not a bare host is ErrInvalidHost.
func (s *Service) AddHost(ctx context.Context, appID, host string) (ApplicationHost, error) {
	hosts, err := s.hosts()
	if err != nil {
		return ApplicationHost{}, err
	}
	normalized, err := NormalizeHost(host)
	if err != nil {
		return ApplicationHost{}, err
	}
	added, err := hosts.AddHost(ctx, appID, normalized)
	if err != nil {
		return ApplicationHost{}, fmt.Errorf("org: add host: %w", err)
	}

	return added, nil
}

// RemoveHost removes a host of the pool on the context.
func (s *Service) RemoveHost(ctx context.Context, host string) error {
	hosts, err := s.hosts()
	if err != nil {
		return err
	}
	normalized, err := NormalizeHost(host)
	if err != nil {
		return err
	}
	if err = hosts.RemoveHost(ctx, normalized); err != nil {
		return fmt.Errorf("org: remove host: %w", err)
	}

	return nil
}

// ListApplicationHosts returns the hosts of an application of the pool on the context.
func (s *Service) ListApplicationHosts(ctx context.Context, appID string) ([]ApplicationHost, error) {
	hosts, err := s.hosts()
	if err != nil {
		return nil, err
	}
	list, err := hosts.ListApplicationHosts(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("org: list application hosts: %w", err)
	}

	return list, nil
}

// ResolveHost finds the live application that serves host, with no pool on the
// context: this is the edge's lookup. It reads the host row, then reads the
// application inside the pool the row names, so a row-level-security role sees it.
// A host whose application is gone is ErrHostNotFound.
func (s *Service) ResolveHost(ctx context.Context, host string) (Application, error) {
	hosts, err := s.hosts()
	if err != nil {
		return Application{}, err
	}
	normalized, err := NormalizeHost(host)
	if err != nil {
		return Application{}, err
	}
	row, err := hosts.ResolveHost(ctx, normalized)
	if err != nil {
		return Application{}, fmt.Errorf("org: resolve host: %w", err)
	}
	app, err := s.repo.GetApplication(scope.WithPool(ctx, row.PoolID), row.AppID)
	if errors.Is(err, ErrApplicationNotFound) {
		return Application{}, fmt.Errorf("org: resolve host: %w", ErrHostNotFound)
	}
	if err != nil {
		return Application{}, fmt.Errorf("org: resolve host: %w", err)
	}

	return app, nil
}

// ListHosts returns one page of the hosts of every pool, and the next cursor. It
// is the platform's view, for loading the host map at start-up.
func (s *Service) ListHosts(ctx context.Context, page Page) (hosts []ApplicationHost, next string, err error) {
	store, err := s.hosts()
	if err != nil {
		return nil, "", err
	}
	limit := clamp(page.Limit)
	rows, err := store.ListHosts(ctx, Page{After: page.After, Limit: limit + 1})
	if err != nil {
		return nil, "", fmt.Errorf("org: list hosts: %w", err)
	}
	if len(rows) > limit {
		rows = rows[:limit]
		next = rows[len(rows)-1].Host
	}

	return rows, next, nil
}

// checkPoolLive refuses entry to a suspended or missing pool. It reads the pool only when the
// repository can suspend one, so a repository without the capability costs nothing.
func (s *Service) checkPoolLive(ctx context.Context, poolID string) error {
	if _, ok := s.repo.(PoolSuspender); !ok {
		return nil
	}
	pool, err := s.repo.GetPool(ctx, poolID)
	if err != nil {
		if errors.Is(err, ErrPoolNotFound) {
			return ErrNotPermitted
		}

		return fmt.Errorf("org: can enter: %w", err)
	}
	if pool.Suspended() {
		return fmt.Errorf("%w: %w", ErrNotPermitted, ErrPoolSuspended)
	}

	return nil
}

// SuspendPool suspends a pool: its users cannot sign in or refresh, and, when the
// credential revoker can cut a whole pool (PoolRevoker), the credentials it holds are
// revoked. The suspension is written first, so a failed sweep leaves the pool closed, and the
// revoker's error is returned so the caller runs it again. Platform role only.
func (s *Service) SuspendPool(ctx context.Context, poolID, reason string) error {
	suspender, ok := s.repo.(PoolSuspender)
	if !ok {
		return ErrNotSupported
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ErrSuspensionReason
	}
	if err := suspender.SuspendPool(ctx, poolID, reason); err != nil {
		return fmt.Errorf("org: suspend pool: %w", err)
	}

	return s.afterPoolSuspended(ctx, poolID, reason)
}

// afterPoolSuspended records the suspension in the pool's trail and cuts its credentials. It is the
// half of SuspendPool a tenant suspension repeats for every pool it closed.
func (s *Service) afterPoolSuspended(ctx context.Context, poolID, reason string) error {
	s.audit(ctx, auditPoolSuspend, poolID, reason)
	if revoker, ok := s.revoker.(PoolRevoker); ok {
		if err := revoker.RevokePool(ctx, poolID); err != nil {
			return fmt.Errorf("org: pool %s is suspended but its credentials were not all revoked: %w", poolID, err)
		}
	}

	return nil
}

// ResumePool lifts a pool's suspension. Credentials revoked by the suspension stay revoked:
// users sign in again.
func (s *Service) ResumePool(ctx context.Context, poolID string) error {
	suspender, ok := s.repo.(PoolSuspender)
	if !ok {
		return ErrNotSupported
	}
	if err := suspender.ResumePool(ctx, poolID); err != nil {
		return fmt.Errorf("org: resume pool: %w", err)
	}
	s.audit(ctx, auditPoolResume, poolID, "")

	return nil
}

// audit forwards a pool lifecycle event to the wired auditor, if any.
func (s *Service) audit(ctx context.Context, action, poolID, reason string) {
	if s.auditor != nil {
		s.auditor.AuditPool(ctx, action, poolID, map[string]any{detailReason: reason})
	}
}

// ScopePool returns ctx scoped to the pool and to the tenant that owns it, read from the pool
// row (ADR 0007, ADR 0009): the tenant is never a token claim or a value the client supplies. A
// context that already carries a tenant other than the pool's is refused with ErrTenantMismatch,
// so a wrong tenant fails closed; one that agrees is left as it is. An unknown pool is
// ErrPoolNotFound. On an error the returned context is nil. The edge calls it once it has resolved the pool, before any
// other store call.
func (s *Service) ScopePool(ctx context.Context, poolID string) (context.Context, error) {
	ctx = scope.WithPool(ctx, poolID)
	pool, err := s.repo.GetPool(ctx, poolID)
	if err != nil {
		return nil, fmt.Errorf("org: scope pool: %w", err)
	}
	if scope.HasTenant(ctx) && scope.Tenant(ctx) != pool.TenantID {
		return nil, ErrTenantMismatch
	}

	return scope.WithTenant(ctx, pool.TenantID), nil
}
