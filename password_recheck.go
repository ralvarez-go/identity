package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/user"
)

// ErrPasswordRecheckNeedsPolicy is returned by New when WithPasswordRecheck is
// passed without WithPasswordPolicy: a re-check with nothing to check against
// would only write timestamps.
var ErrPasswordRecheckNeedsPolicy = errors.New(
	"app: WithPasswordRecheck needs WithPasswordPolicy",
)

// passwordRecheckJob carries what one check needs: the account for the identity
// rules and the plain password the policy inspects.
type passwordRecheckJob struct {
	userID   string
	email    string
	name     string
	password string
}

// PasswordRecheckConfig tunes the background breach re-check of a stored
// password. Every field is optional; the zero value selects the defaults.
type PasswordRecheckConfig struct {
	// Interval is how long the outcome of a check is trusted before the next
	// sign-in checks the password again. Defaults to
	// DefaultPasswordRecheckInterval; a negative value checks on every sign-in.
	Interval time.Duration
	// Timeout bounds one background check, including the policy's network call.
	Timeout time.Duration
	// Workers is how many checks run at once and Queue how many more may wait;
	// beyond both the job is dropped and the next sign-in retries.
	Workers int
	Queue   int
}

// WithPasswordRecheck checks an already-stored password against the policies
// WithPasswordPolicy configured, off the request path, at most once per
// interval. It finds the passwords that were acceptable when they were set and
// have since appeared in a breach, without adding a lookup to every sign-in.
//
// A password that fails the check — breached, or containing the account's email
// or name — is not refused at sign-in: the service records it (user.User's
// MustChangePassword, migration 030) and the login result carries the flag
// (auth.UserInfo.MustChangePassword) so the application asks for a new one.
// Setting a new password clears it; a rehash of the same one does not.
//
// The check needs a breach or denylist policy to check against, so it requires
// WithPasswordPolicy (New returns ErrPasswordRecheckNeedsPolicy otherwise). It
// holds the plain-text password in memory until a worker picks the job up,
// briefly and only for the check; that is the cost of not adding the policy's
// latency to the sign-in.
func WithPasswordRecheck(cfg PasswordRecheckConfig) Option {
	return func(c *Config) {
		c.passwordRecheck = &cfg
	}
}

// setDefaults fills the zero fields with the defaults above.
func (c *PasswordRecheckConfig) setDefaults() {
	if c == nil {
		return
	}
	if c.Interval == 0 {
		c.Interval = DefaultPasswordRecheckInterval
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultPasswordRecheckTimeout
	}
	if c.Workers <= 0 {
		c.Workers = DefaultPasswordRecheckWorkers
	}
	if c.Queue <= 0 {
		c.Queue = DefaultPasswordRecheckQueue
	}
}

// schedulePasswordRecheck queues a background check of plain when the account's
// stored password is due one. It never blocks the sign-in and never fails it.
func (a *Service) schedulePasswordRecheck(
	ctx context.Context,
	emailAddr, plain string,
) {
	if a.cfg.passwordRecheck == nil || a.recheck == nil {
		return
	}
	u, err := a.users.GetByEmail(ctx, emailAddr)
	if err != nil {
		a.logger().WarnContext(ctx, "identity: password re-check: load user", slog.Any("error", err))
		return
	}
	if !a.passwordRecheckDue(u, time.Now()) {
		return
	}
	account := passwordRecheckJob{
		userID: u.ID, email: u.Email.String(), name: u.Name, password: plain,
	}
	if !a.recheck.tryEnqueue(ctx, "password re-check", func(ctx context.Context) error {
		return a.recheckPassword(ctx, account)
	}) {
		a.logger().WarnContext(ctx, "identity: password re-check queue full")
	}
}

// passwordRecheckDue reports whether the stored password has not been checked
// within the configured interval.
func (a *Service) passwordRecheckDue(u user.User, now time.Time) bool {
	interval := a.cfg.passwordRecheck.Interval
	if interval < 0 || u.PasswordRecheckedAt == nil {
		return true
	}

	return !now.Before(u.PasswordRecheckedAt.Add(interval))
}

// recheckPassword runs the configured policies and the identity rules against
// one stored password and records the outcome. A policy failure that is not a
// denial is an infrastructure failure: nothing is recorded, so the next sign-in
// retries.
func (a *Service) recheckPassword(ctx context.Context, job passwordRecheckJob) error {
	compromised, err := a.passwordIsWeak(ctx, job)
	if err != nil {
		return fmt.Errorf("app: password re-check: %w", err)
	}
	recorder, ok := a.users.(user.PasswordRecheckRecorder)
	if !ok {
		return fmt.Errorf("app: password re-check: %w", user.ErrUnsupported)
	}
	if err := recorder.SetPasswordRecheck(ctx, job.userID, time.Now(), compromised); err != nil {
		return fmt.Errorf("app: password re-check: record: %w", err)
	}
	if compromised {
		a.logger().WarnContext(ctx, "identity: stored password needs a change",
			slog.String("user_id", job.userID))
	}

	return nil
}

// passwordIsWeak reports whether the stored password fails the identity rules
// or a configured policy. A denial is a result; any other error is returned so
// an unavailable checker does not mark a password.
func (a *Service) passwordIsWeak(
	ctx context.Context,
	job passwordRecheckJob,
) (bool, error) {
	if validatePasswordIdentity(job.password, job.email, job.name) != nil {
		return true, nil //nolint:nilerr // a denial is a result, not a failure
	}
	err := a.cfg.passwordPolicy.CheckPassword(ctx, job.password)
	switch {
	case err == nil:
		return false, nil
	case errors.Is(err, auth.ErrPasswordBreached), errors.Is(err, auth.ErrPasswordDenied):
		return true, nil
	default:
		return false, fmt.Errorf("check policy: %w", err)
	}
}

// WaitPasswordRechecks blocks until every queued or running breach re-check has
// finished or ctx is done, whichever comes first. Call it during graceful
// shutdown when WithPasswordRecheck is on; it returns nil immediately otherwise.
func (a *Service) WaitPasswordRechecks(ctx context.Context) error {
	return a.recheck.wait(ctx)
}
