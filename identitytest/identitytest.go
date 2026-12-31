// Package identitytest wires identity over its in-memory adapters into a
// ready-to-use service, so a consumer's tests run without a database
// container. It composes the stores rather than reimplementing them: the
// `memory` packages are held to the same conformance suites as the Postgres
// adapters, and this package only assembles them (NewTestService) and offers
// the two shortcuts a test usually needs (CreateUser, LoginAs).
//
// It is test support: production packages must not import it, which
// internal/archtest enforces. It may use testing, and does.
package identitytest

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"go.ralva.dev/lib/email"

	outboxmemory "go.ralva.dev/lib/outbox/memory"

	"go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/auth/jwt"
	authmemory "go.ralva.dev/identity/v3/auth/memory"
	"go.ralva.dev/identity/v3/auth/password"
	"go.ralva.dev/identity/v3/auth/totp"
	"go.ralva.dev/identity/v3/auth/webauthn"
	orgmemory "go.ralva.dev/identity/v3/org/memory"
	invitationmemory "go.ralva.dev/identity/v3/invitation/memory"
	"go.ralva.dev/identity/v3/outboxevents"
	patmemory "go.ralva.dev/identity/v3/pat/memory"
	"go.ralva.dev/identity/v3/user"
	usermemory "go.ralva.dev/identity/v3/user/memory"
)

const (
	// DefaultPassword is the password CreateUser and LoginAs use. Change it
	// with WithPassword on one service, or by setting Password.
	DefaultPassword = "identitytest-password"
	// DefaultName is the name CreateUser gives an account.
	DefaultName = "Test User"
	// signingSecret is a fixed, non-secret HS256 key: tests need a valid
	// issuer, not confidentiality.
	signingSecret = "identitytest-signing-secret-32b!"
	// accessTTL, refreshTTL, maxLoginAttempts and limiterWindow are the auth
	// policy the wired service runs with.
	accessTTL        = 15 * time.Minute
	refreshTTL       = 24 * time.Hour
	maxLoginAttempts = 5
	limiterWindow    = time.Minute
)

// Option customizes a Service built by NewTestService.
type Option func(*options)

// options is the mutable state NewTestService collects from its Options. cfg
// is a pointer only so the struct stays small and cheap to pass around.
type options struct {
	hasher       auth.PasswordHasher
	entry        auth.EntryChecker
	sessionScope auth.SessionScope
	patScope     identity.PATScopePolicy
	transactor   identity.Transactor
	authStore    *authmemory.Store
	patStore     *patmemory.Store
	trusted      *authmemory.TrustedDevices
	ceremonies   *authmemory.Ceremonies
	cfg          *identity.Config
	orgStore     *orgmemory.Store
	password     string
	idOpts       []identity.Option
	noAccounts   bool
	accounts     bool
	requiredPool bool
	events       bool
}

// Service is an identity.Service over in-memory stores, with those stores
// exposed so a test can assert on them directly.
type Service struct {
	// Hasher is the password hasher the service uses.
	Hasher auth.PasswordHasher
	*identity.Service
	// Users is the user store.
	Users *usermemory.Store
	// Store is the auth store: tokens, one-time tokens, backup codes, RBAC
	// and WebAuthn credentials.
	Store *authmemory.Store
	// PATs is the personal-access-token store.
	PATs *patmemory.Store
	// Org is the pool and application store.
	Org *orgmemory.Store
	// Mailer records outbound mail instead of sending it.
	Mailer *Mailer
	// users is the user use-case layer, which owns Create and MarkVerified.
	users *user.Service
	// Outbox is the in-memory outbox the events are appended to; nil unless
	// WithOutboxEvents was passed.
	Outbox *outboxmemory.Store
	// Password is what CreateUser and LoginAs use.
	Password string
}

// Mailer records the messages a test flow sends.
type Mailer struct {
	sent []email.Message
	mu   sync.Mutex
}

// WithConfig overrides identity.Config fields. PATs is always replaced by the
// in-memory store, and a CeremonyStore set here is kept.
func WithConfig(cfg identity.Config) Option {
	return func(o *options) {
		*o.cfg = cfg
	}
}

// WithOptions passes identity options (hooks, With) to identity.New, applied
// after WithConfig.
func WithOptions(opts ...identity.Option) Option {
	return func(o *options) {
		o.idOpts = append(o.idOpts, opts...)
	}
}

// WithoutAccounts leaves the linked-account store out of the service, as a
// deployment that never enabled federated sign-in has it.
func WithoutAccounts() Option {
	return func(o *options) {
		o.noAccounts = true
	}
}

// WithHasher replaces the fast bcrypt hasher the test service uses, to test
// against the hasher a deployment runs (auth/argon2id, say).
func WithHasher(h auth.PasswordHasher) Option {
	return func(o *options) {
		o.hasher = h
	}
}

// WithPassword overrides DefaultPassword.
func WithPassword(plain string) Option {
	return func(o *options) {
		o.password = plain
	}
}

// WithRequiredPool makes every in-memory store refuse a call whose context
// carries no pool, and makes the test issuer require an application. It is what
// NewMultiPool uses, so a forgotten scope fails closed as it does in a
// multi-pool deployment.
func WithRequiredPool() Option {
	return func(o *options) {
		o.requiredPool = true
	}
}

// WithEntry wires the membership gate (auth.EntryChecker), as a deployment
// does with org.Service.CanEnter.
func WithEntry(entry auth.EntryChecker) Option {
	return func(o *options) {
		o.entry = entry
	}
}

// WithSessionScope wires the pool session policy (auth.SessionScope), as a
// deployment does with org.Service.
func WithSessionScope(scope auth.SessionScope) Option {
	return func(o *options) {
		o.sessionScope = scope
	}
}

// WithPATScope wires the PAT scope policy (identity.PATScopePolicy), as a
// deployment does with org.Service.
func WithPATScope(policy identity.PATScopePolicy) Option {
	return func(o *options) {
		o.patScope = policy
	}
}

// WithOrgStore makes the service use store instead of a fresh in-memory
// one, so a test can build the org use cases (and the membership gate over
// them) before it wires identity.New.
func WithOrgStore(store *orgmemory.Store) Option {
	return func(o *options) {
		o.orgStore = store
	}
}

// WithTransactor sets the transaction port the service runs a use case's writes
// in. Use it with identity.WithEvents to test the event wiring over a store of
// your own; WithOutboxEvents wires the memory one.
func WithTransactor(transactor identity.Transactor) Option {
	return func(o *options) {
		o.transactor = transactor
	}
}

// WithOutboxEvents announces the event catalog to the in-memory outbox the
// returned Service exposes as Outbox. A registration appends user.registered and
// an erased account user.deleted; the memory store records them but does not
// roll back (ADR 0006, decision 5), so a test that asserts rollback uses the
// Postgres helper.
func WithOutboxEvents() Option {
	return func(o *options) {
		o.events = true
	}
}

// WithAuthStore makes the service use store instead of a fresh in-memory one,
// so a harness can wire the bulk credential revoker over the same store the
// service writes.
func WithAuthStore(store *authmemory.Store) Option {
	return func(o *options) {
		o.authStore = store
	}
}

// WithPATStore makes the service use store instead of a fresh in-memory one.
func WithPATStore(store *patmemory.Store) Option {
	return func(o *options) {
		o.patStore = store
	}
}

// WithTrustedDevices makes the service use store instead of a fresh in-memory
// one, so a harness can revoke the same remembered devices the service writes.
func WithTrustedDevices(store *authmemory.TrustedDevices) Option {
	return func(o *options) {
		o.trusted = store
	}
}

// WithCeremonies makes the service use store instead of a fresh in-memory one,
// so a harness can assert on the ceremonies a flow leaves behind.
func WithCeremonies(store *authmemory.Ceremonies) Option {
	return func(o *options) {
		o.ceremonies = store
	}
}

// WithAccounts wires the linked-account store (the auth store implements it),
// which the OAuth flows need. Off by default, as it was before OAuth was part
// of the harness.
func WithAccounts() Option {
	return func(o *options) {
		o.accounts = true
	}
}

// NewTestService builds a service over fresh in-memory stores. Each call
// returns an isolated service with no database, cache or network dependency.
func NewTestService(tb testing.TB, opts ...Option) *Service {
	tb.Helper()

	o := options{cfg: &identity.Config{}, password: DefaultPassword}
	for _, opt := range opts {
		opt(&o)
	}

	userStore := usermemory.NewStore()
	authStore := authmemory.NewStore()
	patStore := patmemory.NewStore()
	orgStore := orgmemory.NewStore()
	if o.requiredPool {
		userStore = usermemory.NewStore(usermemory.WithRequiredPool())
		authStore = authmemory.NewStore(authmemory.WithRequiredPool())
		patStore = patmemory.NewStore(patmemory.WithRequiredPool())
		orgStore = orgmemory.NewStore(orgmemory.WithRequiredPool())
	}
	if o.authStore != nil {
		authStore = o.authStore
	}
	if o.patStore != nil {
		patStore = o.patStore
	}
	if o.orgStore != nil {
		orgStore = o.orgStore
	}
	userService := user.NewService(userStore)
	mailer := &Mailer{}
	var hasher auth.PasswordHasher = password.New(bcrypt.MinCost)
	if o.hasher != nil {
		hasher = o.hasher
	}
	issuer, err := jwt.NewChecked(jwt.Config{
		Secret:     []byte(signingSecret),
		AccessTTL:  accessTTL,
		RefreshTTL: refreshTTL,
	})
	if err != nil {
		tb.Fatalf("identitytest: build issuer: %v", err)
	}
	if o.requiredPool {
		issuer.RequireApplication()
	}
	webauthnPort, err := webauthn.New(webauthn.Config{
		RPID:          WebAuthnRPID,
		RPDisplayName: "identitytest",
		RPOrigins:     []string{WebAuthnOrigin},
		ResidentKey:   webauthn.ResidentKeyPreferred,
	})
	if err != nil {
		tb.Fatalf("identitytest: build webauthn: %v", err)
	}

	cfg := *o.cfg
	cfg.PATs = patStore
	if cfg.Invitations == nil {
		if o.requiredPool {
			cfg.Invitations = invitationmemory.NewStore(invitationmemory.WithRequiredPool())
		} else {
			cfg.Invitations = invitationmemory.NewStore()
		}
	}
	cfg.DisableAccounts = o.noAccounts
	if cfg.AuthExtensions.CeremonyStore == nil {
		if o.ceremonies != nil {
			cfg.AuthExtensions.CeremonyStore = o.ceremonies
		} else {
			cfg.AuthExtensions.CeremonyStore = authmemory.NewCeremonies()
		}
	}
	if cfg.AuthExtensions.TrustedDevices == nil {
		if o.trusted != nil {
			cfg.AuthExtensions.TrustedDevices = o.trusted
		} else {
			cfg.AuthExtensions.TrustedDevices = authmemory.NewTrustedDevices()
		}
	}
	var accounts auth.AccountStore
	if o.accounts && !o.noAccounts {
		accounts = authStore
	}
	var (
		outboxStore *outboxmemory.Store
		transactor  identity.Transactor
		events      []identity.Option
	)
	if o.events {
		// The memory store is a pass-through transactor: it records the events
		// but does not roll back (ADR 0006, decision 5).
		outboxStore = outboxmemory.New()
		transactor = outboxStore
		events = append(events, identity.WithEvents(outboxevents.New(outboxStore)))
	}
	if o.transactor != nil {
		transactor = o.transactor
	}
	idOpts := append(append([]identity.Option{}, o.idOpts...), events...)
	app, err := identity.New(identity.Deps{
		Users:        userService,
		Store:        authStore,
		Accounts:     accounts,
		PermCache:    authmemory.NewPermCache(),
		PreAuth:      authmemory.NewPreAuth(),
		Issuer:       issuer,
		Hasher:       hasher,
		Limiter:      authmemory.NewAttemptLimiter(maxLoginAttempts, limiterWindow),
		TOTP:         totp.New(),
		WebAuthn:     webauthnPort,
		Mailer:       mailer,
		Entry:        o.entry,
		SessionScope: o.sessionScope,
		PATScope:     o.patScope,
		Transactor:   transactor,
		Config:       cfg,
	}, idOpts...)
	if err != nil {
		tb.Fatalf("identitytest: wire service: %v", err)
	}

	return &Service{
		Service:  app,
		Users:    userStore,
		Store:    authStore,
		PATs:     patStore,
		Org:      orgStore,
		Mailer:   mailer,
		Hasher:   hasher,
		Password: o.password,
		users:    userService,
		Outbox:   outboxStore,
	}
}

// CreateUser creates an active, email-verified account with Password and
// DefaultName, and returns it. The test fails if the email is invalid or
// already registered.
func (s *Service) CreateUser(tb testing.TB, emailAddr string) user.User {
	tb.Helper()

	return s.CreateUserWithPassword(tb, emailAddr, s.Password)
}

// CreateUserWithPassword is CreateUser with an explicit password.
func (s *Service) CreateUserWithPassword(tb testing.TB, emailAddr, plain string) user.User {
	tb.Helper()

	return s.CreateUserIn(context.Background(), tb, emailAddr, plain)
}

// CreateUserIn is CreateUserWithPassword in the pool carried by ctx, so a
// multi-pool test can seed an account in each pool. A context without a pool
// creates the account in the default pool, as before.
func (s *Service) CreateUserIn(ctx context.Context, tb testing.TB, emailAddr, plain string) user.User {
	tb.Helper()

	addr, err := user.NewEmail(emailAddr)
	if err != nil {
		tb.Fatalf("identitytest: create user %q: %v", emailAddr, err)
	}
	hash, err := s.Hasher.Hash(plain)
	if err != nil {
		tb.Fatalf("identitytest: hash password for %q: %v", emailAddr, err)
	}
	u, err := s.users.Create(ctx, addr, hash, DefaultName)
	if err != nil {
		tb.Fatalf("identitytest: create user %q: %v", emailAddr, err)
	}
	// Create leaves the account pending, as registration does; a test user is
	// verified unless it says otherwise.
	if err := s.users.MarkVerified(ctx, u.ID); err != nil {
		tb.Fatalf("identitytest: verify user %q: %v", emailAddr, err)
	}
	if u, err = s.Users.FindByID(ctx, u.ID); err != nil {
		tb.Fatalf("identitytest: reload user %q: %v", emailAddr, err)
	}

	return u
}

// LoginAs signs the user in with Password and returns the result, failing the
// test if the credentials are rejected or a second factor is required.
func (s *Service) LoginAs(tb testing.TB, emailAddr string) auth.Result {
	tb.Helper()

	return s.LoginIn(context.Background(), tb, emailAddr)
}

// LoginIn is LoginAs in the pool and application carried by ctx, failing the
// test if the credentials are rejected or a second factor is required.
func (s *Service) LoginIn(ctx context.Context, tb testing.TB, emailAddr string) auth.Result {
	tb.Helper()

	res, err := s.Login(ctx, emailAddr, s.Password, auth.DeviceInfo{})
	if err != nil {
		tb.Fatalf("identitytest: login %q: %v", emailAddr, err)
	}
	if res.Pair == nil {
		tb.Fatalf("identitytest: login %q needs a second factor", emailAddr)
	}

	return res
}

// Send implements email.Mailer: the message is recorded, never delivered.
func (m *Mailer) Send(_ context.Context, msg email.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sent = append(m.sent, msg)

	return nil
}

// Sent returns a copy of every recorded message, oldest first.
func (m *Mailer) Sent() []email.Message {
	m.mu.Lock()
	defer m.mu.Unlock()

	return append([]email.Message(nil), m.sent...)
}

// Len returns how many messages were recorded.
func (m *Mailer) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	return len(m.sent)
}

// Last returns the most recent recorded message.
func (m *Mailer) Last() (email.Message, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.sent) == 0 {
		return email.Message{}, false
	}

	return m.sent[len(m.sent)-1], true
}

// LastToken returns the token or code carried by the most recent recorded
// message: the last whitespace-separated word of its text, taken after the last
// "=" or "#" so a link built by LinkEmailComposer yields the token and not the
// URL. It reports false when nothing was sent.
func (m *Mailer) LastToken() (string, bool) {
	msg, ok := m.Last()
	if !ok {
		return "", false
	}
	words := strings.Fields(msg.Text)
	if len(words) == 0 {
		return "", false
	}
	word := words[len(words)-1]
	if i := strings.LastIndexAny(word, "=#"); i >= 0 {
		word = word[i+1:]
	}

	return word, true
}

// Reset drops every recorded message.
func (m *Mailer) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.sent = nil
}
