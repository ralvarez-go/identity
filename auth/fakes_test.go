package auth

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.ralvarez.dev/identity/v3/tokenhash"
)

const validTOTP = "123456"

var errBoom = errors.New("boom")

type memLookup struct {
	byEmail map[string]UserIdentity
	byID    map[string]UserIdentity
	err     error
}

// fakeHasher "hashes" to "h:"+plain and counts Verify calls.
type fakeHasher struct {
	delay    time.Duration // simulates a slow hash so parallel callers overlap
	verifies int
	mu       sync.Mutex
}

// memLimiter locks at max failures and exposes counts (AttemptCounter) and the
// window (AttemptWindowReporter).
type memLimiter struct {
	counts   map[string]int
	max      int
	mu       sync.Mutex
	retryFor time.Duration
}

// counterOnlyLimiter hides AttemptIncrementer but keeps AttemptCounter, so the
// non-atomic fallback is exercised.
type counterOnlyLimiter struct{ l *memLimiter }

// plainLimiter hides AttemptCounter so the no-counter path is exercised.
type plainLimiter struct{ AttemptLimiter }

type memPreAuth struct {
	m  map[string]string
	mu sync.Mutex
}

// memReplay is a map-backed TOTPReplayGuard.
type memReplay struct{ seen map[string]bool }

type fakeTOTP struct{}

// fakeIssuer mints sequential tokens; ValidateAccess looks them up.
type fakeIssuer struct {
	claims map[string]Claims
	valErr error
	n      int
}

// memAccess tracks access tokens by ID.
//
// The store doubles in this file stay in package auth on purpose: the
// production in-memory stores live in auth/memory, and this package's tests
// cannot import them without an import cycle (memory imports auth for the port
// types). The memory stores are held to auth/storetest, which auth/postgres
// runs too; these doubles exist to observe Service calls and inject faults.
type memAccess struct {
	active map[string]bool
	byUser map[string][]string
}

// memRefresh is a full in-memory RefreshTokenStore with the real Rotated
// semantics.
type memRefresh struct {
	tokens   map[string]RefreshToken // by hash
	rotateFn func() error
	findErr  error
	revAll   []string
}

type memOTT struct{ m map[string]OneTimeToken }

type memBackup struct {
	codes map[string]BackupCode // by user+hash
	err   error
}

// memPerms counts database reads; memPermCache is a map cache.
type memPerms struct {
	onRead func() // optional hook run in the middle of a database read
	PermissionStore
	perms []string
	calls int
}

type memPermCache struct {
	m map[string][]string
}

// barePermCache lacks InvalidateAll.
type barePermCache struct{ PermCachePort }

type memCreds struct {
	signCount map[string]uint32
	list      []Credential
}

// fakeWebAuthn returns canned ceremonies and results.
type fakeWebAuthn struct {
	finishLoginErr error
	regCredID      string
	lastLogin      LoginCeremony
	lastReg        RegistrationCeremony
}

type memCeremonies struct {
	m map[string]ceremonyRec
}

type ceremonyRec struct {
	userID string
	state  []byte
}

// xorBox is a reversible SecretBox for tests.
type xorBox struct{}

// rig bundles a Service with its in-memory collaborators.
type rig struct {
	svc      *Service
	lookup   *memLookup
	hasher   *fakeHasher
	limiter  *memLimiter
	preAuth  *memPreAuth
	issuer   *fakeIssuer
	access   *memAccess
	refresh  *memRefresh
	backup   *memBackup
	creds    *memCreds
	webauthn *fakeWebAuthn
	perms    *memPerms
	cache    *memPermCache
}

func newLookup(users ...UserIdentity) *memLookup {
	l := &memLookup{byEmail: map[string]UserIdentity{}, byID: map[string]UserIdentity{}}
	for _, u := range users {
		l.byEmail[u.Email] = u
		l.byID[u.ID] = u
	}
	return l
}

func (l *memLookup) FindByEmail(_ context.Context, email string) (UserIdentity, error) {
	if l.err != nil {
		return UserIdentity{}, l.err
	}
	u, ok := l.byEmail[email]
	if !ok {
		return UserIdentity{}, ErrNotFound
	}
	return u, nil
}

func (l *memLookup) FindByID(_ context.Context, id string) (UserIdentity, error) {
	if l.err != nil {
		return UserIdentity{}, l.err
	}
	u, ok := l.byID[id]
	if !ok {
		return UserIdentity{}, ErrNotFound
	}
	return u, nil
}

func (h *fakeHasher) Hash(plain string) (string, error) {
	return "h:" + plain, nil
}

func (h *fakeHasher) Verify(plain, hash string) error {
	h.mu.Lock()
	h.verifies++
	h.mu.Unlock()
	time.Sleep(h.delay)
	if hash != "h:"+plain {
		return ErrInvalidCredentials
	}
	return nil
}

func (h *fakeHasher) NeedsRehash(string) bool {
	return false
}

func newLimiter(maxAttempts int) *memLimiter {
	return &memLimiter{counts: map[string]int{}, max: maxAttempts}
}

func (l *memLimiter) Check(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts[key] >= l.max {
		return ErrLockedOut
	}
	return nil
}

func (l *memLimiter) RecordFailure(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[key]++
	return nil
}

func (l *memLimiter) Reset(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.counts, key)
	return nil
}

func (l *memLimiter) Attempts(_ context.Context, key string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.counts[key], nil
}

// IncrementAttempts makes memLimiter an AttemptIncrementer.
func (l *memLimiter) IncrementAttempts(_ context.Context, key string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[key]++
	return l.counts[key], nil
}

// BeginAttempt makes memLimiter an AttemptGate: count first, then lock above max.
// RetryAfter implements AttemptWindowReporter: a fixed wait, so a test can assert
// that a lockout carries it.
func (l *memLimiter) RetryAfter(context.Context, string) (time.Duration, error) {
	return l.retryFor, nil
}

func (l *memLimiter) BeginAttempt(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[key]++
	if l.counts[key] > l.max {
		return ErrLockedOut
	}
	return nil
}

func (c counterOnlyLimiter) Check(ctx context.Context, k string) error {
	return c.l.Check(ctx, k)
}
func (c counterOnlyLimiter) RecordFailure(ctx context.Context, k string) error {
	return c.l.RecordFailure(ctx, k)
}
func (c counterOnlyLimiter) Reset(ctx context.Context, k string) error {
	return c.l.Reset(ctx, k)
}
func (c counterOnlyLimiter) Attempts(ctx context.Context, k string) (int, error) {
	return c.l.Attempts(ctx, k)
}

func newPreAuth() *memPreAuth { return &memPreAuth{m: map[string]string{}} }

func (p *memPreAuth) Set(_ context.Context, token, userID string, _ time.Duration) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[token] = userID
	return nil
}

func (p *memPreAuth) Get(_ context.Context, token string) (userID string, ok bool, _ error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, ok := p.m[token]
	return u, ok, nil
}

func (p *memPreAuth) Delete(_ context.Context, token string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.m, token)
	return nil
}

func (r *memReplay) ClaimTOTPCode(_ context.Context, userID, code string) (bool, error) {
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	k := userID + ":" + code
	if r.seen[k] {
		return false, nil
	}
	r.seen[k] = true
	return true, nil
}

func (fakeTOTP) GenerateKey(_, _ string) (secret, qrURL string, _ error) {
	return "SECRET", "otpauth://x", nil
}

func (fakeTOTP) ValidateCode(secret, code string) bool {
	return secret == "SECRET" && code == validTOTP
}

func (fakeTOTP) GenerateBackupCodes(n int) ([]string, error) {
	out := make([]string, n)
	for i := range out {
		out[i] = "CODE" + strconv.Itoa(1000+i)
	}
	return out, nil
}

func (i *fakeIssuer) IssueAccess(_ context.Context, subject string, c Claims) (AccessToken, error) {
	i.n++
	id := "jti" + strconv.Itoa(i.n)
	raw := "access" + strconv.Itoa(i.n)
	if i.claims == nil {
		i.claims = map[string]Claims{}
	}
	c.TokenID = id
	i.claims[raw] = c
	return AccessToken{
		ID:        id,
		UserID:    subject,
		Raw:       raw,
		Hash:      tokenhash.Sum(raw),
		ExpiresAt: time.Now().Add(time.Minute),
	}, nil
}

func (i *fakeIssuer) IssueRefresh(_ context.Context, userID string, d DeviceInfo) (RefreshToken, error) {
	i.n++
	raw := "refresh" + strconv.Itoa(i.n)
	return RefreshToken{
		ID: "rt" + strconv.Itoa(i.n), UserID: userID, Raw: raw, Hash: tokenhash.Sum(raw),
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), UserAgent: d.UserAgent, IP: d.IP,
	}, nil
}

func (i *fakeIssuer) ValidateAccess(_ context.Context, raw string) (Claims, error) {
	if i.valErr != nil {
		return Claims{}, i.valErr
	}
	c, ok := i.claims[raw]
	if !ok {
		return Claims{}, ErrTokenInvalid
	}
	return c, nil
}

func newAccess() *memAccess {
	return &memAccess{active: map[string]bool{}, byUser: map[string][]string{}}
}

func (a *memAccess) SaveAccessToken(_ context.Context, t AccessToken) error {
	a.active[t.ID] = true
	a.byUser[t.UserID] = append(a.byUser[t.UserID], t.ID)
	return nil
}

func (a *memAccess) RevokeAccessToken(_ context.Context, id string) error {
	a.active[id] = false
	return nil
}

func (a *memAccess) RevokeAllAccessTokens(_ context.Context, userID string) error {
	for _, id := range a.byUser[userID] {
		a.active[id] = false
	}
	return nil
}

func (a *memAccess) IsAccessTokenActive(_ context.Context, id string) (bool, error) {
	return a.active[id], nil
}

func newRefresh() *memRefresh { return &memRefresh{tokens: map[string]RefreshToken{}} }

func (r *memRefresh) SaveRefreshToken(_ context.Context, t RefreshToken) error {
	r.tokens[t.Hash] = t
	return nil
}

func (r *memRefresh) RevokeRefreshToken(_ context.Context, id string) error {
	now := time.Now()
	for h, t := range r.tokens {
		if t.ID == id {
			t.RevokedAt = &now
			r.tokens[h] = t
		}
	}
	return nil
}

func (r *memRefresh) RevokeAllRefreshTokens(_ context.Context, userID string) error {
	r.revAll = append(r.revAll, userID)
	now := time.Now()
	for h, t := range r.tokens {
		if t.UserID == userID && t.RevokedAt == nil {
			t.RevokedAt = &now
			r.tokens[h] = t
		}
	}
	return nil
}

func (r *memRefresh) FindRefreshTokenByHash(_ context.Context, hash string) (RefreshToken, error) {
	if r.findErr != nil {
		return RefreshToken{}, r.findErr
	}
	t, ok := r.tokens[hash]
	if !ok {
		return RefreshToken{}, ErrNotFound
	}
	for _, c := range r.tokens {
		if c.RotatedFromID != nil && *c.RotatedFromID == t.ID {
			t.Rotated = true
		}
	}
	return t, nil
}

func (r *memRefresh) ListSessionsByUser(_ context.Context, userID string) ([]Session, error) {
	var out []Session
	for _, t := range r.tokens {
		if t.UserID == userID && t.RevokedAt == nil && t.ExpiresAt.After(time.Now()) {
			out = append(out, Session{ID: t.ID})
		}
	}
	return out, nil
}

func (r *memRefresh) RotateRefreshToken(ctx context.Context, oldHash string, n RefreshToken) error {
	if r.rotateFn != nil {
		if err := r.rotateFn(); err != nil {
			return err
		}
	}
	old, ok := r.tokens[oldHash]
	if !ok || old.RevokedAt != nil {
		return ErrTokenReuse
	}
	if err := r.RevokeRefreshToken(ctx, old.ID); err != nil {
		return err
	}
	r.tokens[n.Hash] = n
	return nil
}

func (r *memRefresh) activeFor(userID string) int {
	n := 0
	for _, t := range r.tokens {
		if t.UserID == userID && t.RevokedAt == nil {
			n++
		}
	}
	return n
}

func (o *memOTT) SaveOTT(_ context.Context, t OneTimeToken) error {
	if o.m == nil {
		o.m = map[string]OneTimeToken{}
	}
	o.m[t.Hash] = t
	return nil
}

func (o *memOTT) FindOTTByHash(_ context.Context, hash string, kind OTTKind) (OneTimeToken, error) {
	t, ok := o.m[hash]
	if !ok || t.Kind != kind {
		return OneTimeToken{}, ErrNotFound
	}
	return t, nil
}

// RevokeOTTsByUser makes memOTT an OTTRevoker.
func (o *memOTT) RevokeOTTsByUser(_ context.Context, userID string, kind OTTKind) error {
	now := time.Now()
	for h, t := range o.m {
		if t.UserID == userID && t.Kind == kind && t.UsedAt == nil {
			t.UsedAt = &now
			o.m[h] = t
		}
	}
	return nil
}

func (o *memOTT) MarkOTTUsed(_ context.Context, id string) error {
	for h, t := range o.m {
		if t.ID != id {
			continue
		}
		if t.UsedAt != nil {
			return ErrTokenUsed
		}
		now := time.Now()
		t.UsedAt = &now
		o.m[h] = t
		return nil
	}
	return ErrTokenUsed
}

func (b *memBackup) SaveBackupCodes(_ context.Context, userID string, hashes []string) error {
	b.codes = map[string]BackupCode{}
	for i, h := range hashes {
		b.codes[userID+"|"+h] = BackupCode{ID: userID + "-" + strconv.Itoa(i), UserID: userID, Hash: h}
	}
	return nil
}

func (b *memBackup) DeleteAllBackupCodes(context.Context, string) error {
	b.codes = nil
	return nil
}

func (b *memBackup) FindBackupCodeByHash(_ context.Context, userID, hash string) (BackupCode, error) {
	if b.err != nil {
		return BackupCode{}, b.err
	}
	c, ok := b.codes[userID+"|"+hash]
	if !ok {
		return BackupCode{}, ErrNotFound
	}
	return c, nil
}

func (b *memBackup) MarkBackupCodeUsed(_ context.Context, id string) error {
	for k, c := range b.codes {
		if c.ID != id {
			continue
		}
		if c.UsedAt != nil {
			return ErrBackupCodeInvalid
		}
		now := time.Now()
		c.UsedAt = &now
		b.codes[k] = c
		return nil
	}
	return ErrBackupCodeInvalid
}

func (p *memPerms) GetPermissionsForUser(context.Context, string) ([]string, error) {
	p.calls++
	if p.onRead != nil {
		p.onRead()
	}
	return p.perms, nil
}

func (c *memPermCache) Get(_ context.Context, id string) (perms []string, ok bool, _ error) {
	v, ok := c.m[id]
	return v, ok, nil
}

func (c *memPermCache) Set(_ context.Context, id string, p []string, _ time.Duration) error {
	if c.m == nil {
		c.m = map[string][]string{}
	}
	c.m[id] = p
	return nil
}

func (c *memPermCache) Invalidate(_ context.Context, id string) error {
	delete(c.m, id)
	return nil
}

func (c *memPermCache) InvalidateAll(context.Context) error {
	c.m = nil
	return nil
}

func (c *memCreds) SaveCredential(_ context.Context, cr Credential) error {
	c.list = append(c.list, cr)
	return nil
}

func (c *memCreds) UpdateCredentialSignCount(_ context.Context, id string, n uint32) error {
	if c.signCount == nil {
		c.signCount = map[string]uint32{}
	}
	c.signCount[id] = n
	return nil
}

func (c *memCreds) DeleteCredential(context.Context, string, string) error {
	return nil
}

func (c *memCreds) FindCredentialsByUserID(_ context.Context, userID string) ([]Credential, error) {
	var out []Credential
	for _, cr := range c.list {
		if cr.UserID == userID {
			out = append(out, cr)
		}
	}
	return out, nil
}

func (f *fakeWebAuthn) BeginRegistration(userID, _, _ string, _ []Credential) ([]byte, RegistrationCeremony, error) {
	return []byte(`{"reg":1}`), RegistrationCeremony{UserID: userID, State: []byte("reg-state")}, nil
}

func (f *fakeWebAuthn) FinishRegistration(c RegistrationCeremony, _ []byte) (Credential, error) {
	f.lastReg = c
	return Credential{ID: f.regCredID}, nil
}

func (f *fakeWebAuthn) BeginLogin(userID string, _ []Credential) ([]byte, LoginCeremony, error) {
	return []byte(`{"login":1}`), LoginCeremony{UserID: userID, State: []byte("login-state")}, nil
}

func (f *fakeWebAuthn) FinishLogin(c LoginCeremony, creds []Credential, _ []byte) (id string, n uint32, _ error) {
	f.lastLogin = c
	if f.finishLoginErr != nil {
		return "", 0, f.finishLoginErr
	}
	return creds[0].ID, 7, nil
}

func (c *memCeremonies) SaveCeremony(_ context.Context, id, userID string, state []byte, _ time.Duration) error {
	if c.m == nil {
		c.m = map[string]ceremonyRec{}
	}
	c.m[id] = ceremonyRec{userID, state}
	return nil
}

func (c *memCeremonies) TakeCeremony(_ context.Context, id string) (userID string, state []byte, ok bool, _ error) {
	r, ok := c.m[id]
	delete(c.m, id)
	return r.userID, r.state, ok, nil
}

func (xorBox) Seal(p string) (string, error) {
	return strings.ToLower(p), nil
}

func (xorBox) Open(s string) (string, error) {
	if s == "bad" {
		return "", errBoom
	}
	return strings.ToUpper(s), nil
}

func newRig(cfg Config, users ...UserIdentity) *rig {
	r := &rig{
		lookup: newLookup(users...), hasher: &fakeHasher{}, limiter: newLimiter(3), preAuth: newPreAuth(),
		issuer: &fakeIssuer{}, access: newAccess(), refresh: newRefresh(), backup: &memBackup{},
		creds: &memCreds{}, webauthn: &fakeWebAuthn{regCredID: "cred-new"},
		perms: &memPerms{perms: []string{"a:read"}}, cache: &memPermCache{},
	}
	r.svc = NewService(r.access, r.refresh, &memOTT{}, r.backup, nil, nil, r.perms, r.cache, r.preAuth,
		r.issuer, r.hasher, r.lookup, r.limiter, fakeTOTP{}, r.creds, r.webauthn, cfg)
	return r
}

func activeUser(id string) UserIdentity {
	return UserIdentity{ID: id, Email: id + "@x.io", Name: id, PasswordHash: "h:pw", Verified: true}
}

// BeginDiscoverableLogin makes fakeWebAuthn an auth.DiscoverableLoginPort.
func (f *fakeWebAuthn) BeginDiscoverableLogin() ([]byte, LoginCeremony, error) {
	return []byte(`{"discoverable":1}`), LoginCeremony{State: []byte("discoverable-state")}, nil
}

// FinishDiscoverableLogin treats the assertion bytes as the user handle.
func (f *fakeWebAuthn) FinishDiscoverableLogin(
	c LoginCeremony,
	assertion []byte,
	resolve UserHandleResolver,
) (userID, credentialID string, newSignCount uint32, _ error) {
	f.lastLogin = c
	if f.finishLoginErr != nil {
		return "", "", 0, f.finishLoginErr
	}
	id, creds, err := resolve(assertion)
	if err != nil {
		return "", "", 0, fmt.Errorf("%w: %w", ErrWebAuthnVerificationFailed, err)
	}
	if len(creds) == 0 {
		return "", "", 0, ErrWebAuthnVerificationFailed
	}

	return id, creds[0].ID, 9, nil
}
