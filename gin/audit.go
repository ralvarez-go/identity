package gin

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// auditRecordTimeout bounds the write of one event. The request is already
	// answered by then, so it only protects the connection pool.
	auditRecordTimeout = 5 * time.Second

	// headerRequestID is the response header ginlib.RequestID sets.
	headerRequestID = "X-Request-Id"

	// auditNoteKey is the gin context key of what a handler adds to the event.
	auditNoteKey = "gin.audit.note"
)

// auditNote is what a handler adds to the event Audit will record.
type auditNote struct {
	detail   map[string]any
	actorID  string
	targetID string
}

// AuditOption configures Audit.
type AuditOption func(*auditConfig)

type auditConfig struct {
	logger *slog.Logger
}

// WithAuditLogger sets where a failure to record an event is logged. The
// default is slog.Default().
func WithAuditLogger(l *slog.Logger) AuditOption {
	return func(c *auditConfig) { c.logger = l }
}

// Audit returns a middleware that records one identityauth.AuditEvent for each
// request that passes through it, named action ("auth.login",
// "admin.user.create"), after the handler has run, so the outcome is known.
//
// The actor is the authenticated user's id, or what a handler passed to
// SetAuditActor (a login has no claims until it succeeds). Under an impersonation
// token the actor is the administrator (Claims.Actor) and the detail
// "impersonating" names the user, so the trail never attributes an
// administrator's request to the user. The target and any
// detail come from SetAuditTarget and SetAuditDetail. The outcome follows the
// response status: below 400 success, 403 denied, 5xx error, any other 4xx
// failure.
//
// The IP is c.ClientIP, so configure the engine's trusted proxies or platform
// header first, or the trail records the proxy. A recording failure is logged
// and never fails the request: an audit store outage must not take sign-in
// down. A nil recorder makes Audit a no-op.
//
// Put it before the handler it audits and after RequireAuth, so claims are in
// the context. Never put a secret in the detail.
func Audit(rec identityauth.AuditRecorder, action string, opts ...AuditOption) gin.HandlerFunc {
	if rec == nil {
		return func(c *gin.Context) { c.Next() }
	}
	cfg := auditConfig{logger: slog.Default()}
	for _, o := range opts {
		o(&cfg)
	}

	return func(c *gin.Context) {
		note := &auditNote{}
		c.Set(auditNoteKey, note)
		c.Next()

		actor := note.actorID
		if actor == "" {
			if claims, ok := Claims(c); ok {
				actor = claims.UserID
				if claims.Actor != "" {
					// An impersonation: the administrator did this, not the user. The
					// event is attributed to the administrator and names the user.
					actor = claims.Actor
					note.setDetail("impersonating", claims.UserID)
				}
			}
		}
		event := identityauth.AuditEvent{
			ActorID:   actor,
			Action:    action,
			TargetID:  note.targetID,
			Outcome:   auditOutcome(c.Writer.Status()),
			IP:        c.ClientIP(),
			UserAgent: c.Request.UserAgent(),
			RequestID: c.Writer.Header().Get(headerRequestID),
			Detail:    note.detail,
		}

		// The request context is canceled when the client goes away, which must
		// not lose the record of what it did.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), auditRecordTimeout)
		defer cancel()
		if err := rec.RecordAudit(ctx, event); err != nil {
			cfg.logger.ErrorContext(ctx, "audit: record event", "action", action, "err", err)
		}
	}
}

// SetAuditActor names the user the event is about when claims are not in the
// context yet: a login handler calls it once the credentials checked out.
func SetAuditActor(c *gin.Context, userID string) {
	if n := auditNoteFrom(c); n != nil {
		n.actorID = userID
	}
}

// SetAuditTarget names what the action was done to (a user, a token, a
// session id).
func SetAuditTarget(c *gin.Context, id string) {
	if n := auditNoteFrom(c); n != nil {
		n.targetID = id
	}
}

// SetAuditDetail adds one fact to the event. Never a secret, a token or
// password material.
func SetAuditDetail(c *gin.Context, key string, value any) {
	if n := auditNoteFrom(c); n != nil {
		n.setDetail(key, value)
	}
}

func (n *auditNote) setDetail(key string, value any) {
	if n.detail == nil {
		n.detail = map[string]any{}
	}
	n.detail[key] = value
}

func auditNoteFrom(c *gin.Context) *auditNote {
	v, ok := c.Get(auditNoteKey)
	if !ok {
		return nil
	}
	n, _ := v.(*auditNote)

	return n
}

// auditOutcome maps a response status to how the action ended.
func auditOutcome(status int) identityauth.AuditOutcome {
	switch {
	case status < http.StatusBadRequest:
		return identityauth.AuditSuccess
	case status == http.StatusForbidden:
		return identityauth.AuditDenied
	case status >= http.StatusInternalServerError:
		return identityauth.AuditError
	default:
		return identityauth.AuditFailure
	}
}
