package auth

import (
	"context"
	"time"
)

const (
	// AuditSuccess is an action that completed.
	AuditSuccess AuditOutcome = "success"
	// AuditFailure is an action the caller got wrong: bad credentials, invalid
	// input, a conflict.
	AuditFailure AuditOutcome = "failure"
	// AuditDenied is an action the caller was not allowed to take.
	AuditDenied AuditOutcome = "denied"
	// AuditError is an action that failed on the server.
	AuditError AuditOutcome = "error"
)

// AuditOutcome is how an audited action ended.
type AuditOutcome string

// AuditEvent is one audited action. Empty strings mean "absent". Detail must
// never hold a secret: put facts in it (a role code, the email a failed login
// tried), not credentials, tokens or password material.
type AuditEvent struct {
	OccurredAt time.Time
	Detail     map[string]any
	ID         string
	ActorID    string
	Action     string
	TargetID   string
	Outcome    AuditOutcome
	IP         string
	UserAgent  string
	RequestID  string
}

// AuditRecorder appends events to the audit trail. It is the only port the
// HTTP adapters need.
type AuditRecorder interface {
	// RecordAudit appends e. OccurredAt and ID are assigned by the store.
	RecordAudit(ctx context.Context, e AuditEvent) error
}

// AuditFilter selects events for AuditReader.ListAudit. Zero fields do not
// filter.
type AuditFilter struct {
	// BeforeAt and BeforeID are the OccurredAt and ID of the last event of the
	// previous page; both zero means the first page.
	BeforeAt time.Time
	// ActorID keeps the events a user performed.
	ActorID string
	// Action keeps one action, such as "auth.login".
	Action string
	// BeforeID pairs with BeforeAt.
	BeforeID string
	// Limit is the page size; the store applies a default and a maximum.
	Limit int
}

// AuditReader lists the audit trail, newest first.
type AuditReader interface {
	// ListAudit returns up to f.Limit events, newest first.
	ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error)
}
