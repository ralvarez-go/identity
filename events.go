package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"go.ralva.dev/identity/v3/scope"
)

// The v1 catalog of the facts identity announces. A type carries its version
// only when it changes (user.registered, later user.registered.v2).
const (
	// EventUserRegistered is a new account in the pool: the payload is user_id.
	EventUserRegistered = "user.registered"
	// EventUserDeleted is an account erased by its owner or an administrator:
	// the payload is user_id and, when an administrator did it, by_admin.
	EventUserDeleted = "user.deleted"
	// EventUserEmailVerified is a verification token consumed: the payload is user_id.
	EventUserEmailVerified = "user.email_verified"
	// EventUserPasswordReset is a password set from a reset token: the payload is user_id.
	EventUserPasswordReset = "user.password_reset"
	// EventUserSuspended is an account suspended: the payload is user_id, by and,
	// for a timed suspension, until. The free-text reason stays in the audit trail.
	EventUserSuspended = "user.suspended"
	// EventUserReactivated is a suspension lifted: the payload is user_id.
	EventUserReactivated = "user.reactivated"
	// EventUserTOTPEnabled is a second factor enrolled: the payload is user_id.
	EventUserTOTPEnabled = "user.totp_enabled"
	// EventUserTOTPDisabled is a second factor removed: the payload is user_id.
	EventUserTOTPDisabled = "user.totp_disabled"
	// EventImpersonationStarted is an operator acting as a user: the payload is
	// actor_id, target_id and session_id. The aggregate is the target user.
	EventImpersonationStarted = "impersonation.started"
	// EventImpersonationEnded is that session ended: the same payload.
	EventImpersonationEnded = "impersonation.ended"
	// EventSecurityNewLogin is a completed sign-in: the payload is user_id and
	// coarse device_class (never raw user-agent, IP address, or token values).
	EventSecurityNewLogin = "security.new_login"
	// EventTokenRevoked announces a revoked token id (jti), session id, or
	// service-account epoch.
	EventTokenRevoked = "token.revoked"
	// EventRoleUpdated announces a role assignment or removal for a user.
	EventRoleUpdated = "role.updated"
	// EventUserInvited announces a newly created invitation: the payload carries
	// invitation_id and, when known, by.
	EventUserInvited = "user.invited"
	// EventInvitationAccepted announces an invitation converted into a user
	// account: the payload carries invitation_id and user_id.
	EventInvitationAccepted = "invitation.accepted"
	// EventInvitationRevoked announces a revoked invitation: the payload carries
	// invitation_id.
	EventInvitationRevoked = "invitation.revoked"
)

// ErrEventsNeedTransactor is returned by New when an EventWriter is wired
// without a Transactor. An event must be appended in the transaction of the
// state change it describes; without a transaction port the append would run
// outside it and the two could disagree.
var ErrEventsNeedTransactor = errors.New("app: events need a transaction port")

// Event is one fact identity announces. Payload is JSON of ids and short codes,
// never secrets, addresses or names: a consumer that needs one asks identity
// for it by id.
type Event struct {
	// OccurredAt is when the fact happened.
	OccurredAt time.Time
	// Type is the catalog entry, for example EventUserRegistered.
	Type string
	// AggregateID is the id of the thing the fact is about (the user), so one
	// aggregate's events are published in the order they were appended.
	AggregateID string
	// Payload is the encoded detail; see the catalog.
	Payload []byte
}

// EventWriter appends events in the caller's transaction, so an event exists if
// and only if the state change it describes committed. The outbox kit's Writer
// has the same shape; identity/outboxevents adapts it.
type EventWriter interface {
	// Append fails when ctx carries no transaction, so a mis-wired caller is
	// loud and never silently non-atomic.
	Append(ctx context.Context, events ...Event) error
}

// Transactor runs fn inside a transaction carried by the context it hands to fn
// (ADR 0006). pgkit.Transactor satisfies it. It is optional: without one the use
// cases run their writes sequentially, as before, and no event is appended.
type Transactor interface {
	WithinTx(ctx context.Context, fn func(ctx context.Context) error) error
}

// eventPayload is the JSON body of every v1 event: the pool, the application
// when the call acts for one, and the type's own fields.
type eventPayload struct {
	Until            *time.Time `json:"until,omitempty"`
	UserID           string     `json:"user_id,omitempty"`
	InvitationID     string     `json:"invitation_id,omitempty"`
	PoolID           string     `json:"pool_id"`
	ApplicationID    string     `json:"application_id,omitempty"`
	ActorID          string     `json:"actor_id,omitempty"`
	TargetID         string     `json:"target_id,omitempty"`
	SessionID        string     `json:"session_id,omitempty"`
	By               string     `json:"by,omitempty"`
	DeviceClass      string     `json:"device_class,omitempty"`
	IPRegion         string     `json:"ip_region,omitempty"`
	JTI              string     `json:"jti,omitempty"`
	ServiceAccountID string     `json:"service_account_id,omitempty"`
	Reason           string     `json:"reason,omitempty"`
	Epoch            int64      `json:"epoch,omitempty"`
	ByAdmin          bool       `json:"by_admin,omitempty"`
}

// WithEvents announces the catalog's facts through writer. It needs
// Deps.Transactor; New refuses the writer without it (ErrEventsNeedTransactor).
// Off by default: a deployment that sets no writer behaves exactly as before.
func WithEvents(writer EventWriter) Option {
	return func(cfg *Config) {
		cfg.events = writer
	}
}

// withinTx runs fn in the transaction the transactor opens, or on ctx when none
// is wired.
func (a *Service) withinTx(ctx context.Context, fn func(context.Context) error) error {
	if a.transactor == nil {
		return fn(ctx)
	}

	if err := a.transactor.WithinTx(ctx, fn); err != nil {
		return fmt.Errorf("app: run in transaction: %w", err)
	}

	return nil
}

// appendEvent appends one event when a writer is wired. It must be called from
// inside withinTx: the writer refuses a context with no transaction.
func (a *Service) appendEvent(ctx context.Context, typ, aggregateID string, payload eventPayload) error {
	if a.events == nil {
		return nil
	}

	payload.PoolID = scope.Pool(ctx)
	if scope.HasApplication(ctx) {
		payload.ApplicationID = scope.ApplicationID(ctx)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("app: encode %s event: %w", typ, err)
	}
	if err := a.events.Append(ctx, Event{
		OccurredAt:  time.Now().UTC(),
		Type:        typ,
		AggregateID: aggregateID,
		Payload:     encoded,
	}); err != nil {
		return fmt.Errorf("app: append %s event: %w", typ, err)
	}

	return nil
}
