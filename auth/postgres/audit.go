package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
	"github.com/ralvarezdev/identity/v2/scope"
)

const (
	// defaultAuditPage and maxAuditPage bound ListAudit.
	defaultAuditPage = 50
	maxAuditPage     = 200
	// zeroUUID stands in for the cursor id when there is no cursor.
	zeroUUID = "00000000-0000-0000-0000-000000000000"
)

var (
	_ auth.AuditRecorder = (*Store)(nil)
	_ auth.AuditReader   = (*Store)(nil)
)

// RecordAudit implements auth.AuditRecorder.
func (s *Store) RecordAudit(ctx context.Context, e auth.AuditEvent) error {
	detail := []byte("{}")
	if len(e.Detail) > 0 {
		b, err := json.Marshal(e.Detail)
		if err != nil {
			return fmt.Errorf("postgres: encode audit detail: %w", err)
		}
		detail = b
	}
	if err := s.q.InsertAuditEvent(ctx, adb.InsertAuditEventParams{
		PoolID:    scope.Pool(ctx),
		ActorID:   e.ActorID,
		Action:    e.Action,
		TargetID:  e.TargetID,
		Outcome:   string(e.Outcome),
		Ip:        e.IP,
		UserAgent: e.UserAgent,
		RequestID: e.RequestID,
		Detail:    detail,
	}); err != nil {
		return fmt.Errorf("postgres: record audit event: %w", err)
	}

	return nil
}

// ListAudit implements auth.AuditReader: newest first, paged by the
// (OccurredAt, ID) of the last event of the previous page.
func (s *Store) ListAudit(ctx context.Context, f auth.AuditFilter) ([]auth.AuditEvent, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultAuditPage
	}
	limit = min(limit, maxAuditPage)

	beforeID := f.BeforeID
	if beforeID == "" {
		beforeID = zeroUUID
	}
	rows, err := s.q.ListAuditEvents(ctx, adb.ListAuditEventsParams{
		PoolID:    scope.Pool(ctx),
		ActorID:   f.ActorID,
		Action:    f.Action,
		HasCursor: !f.BeforeAt.IsZero(),
		BeforeAt:  pgkit.Timestamptz(f.BeforeAt),
		BeforeID:  beforeID,
		PageLimit: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("postgres: list audit events: %w", err)
	}

	out := make([]auth.AuditEvent, 0, len(rows))
	for i := range rows {
		r := rows[i]
		e := auth.AuditEvent{
			ID:         r.ID,
			OccurredAt: r.OccurredAt.Time,
			ActorID:    r.ActorID,
			Action:     r.Action,
			TargetID:   r.TargetID,
			Outcome:    auth.AuditOutcome(r.Outcome),
			IP:         r.Ip,
			UserAgent:  r.UserAgent,
			RequestID:  r.RequestID,
		}
		if len(r.Detail) > 0 {
			if err := json.Unmarshal(r.Detail, &e.Detail); err != nil {
				return nil, fmt.Errorf("postgres: decode audit detail: %w", err)
			}
		}
		out = append(out, e)
	}

	return out, nil
}

// PruneAudit deletes the events older than before and returns how many it
// dropped. Run it from a retention job; nothing else removes audit rows.
func (s *Store) PruneAudit(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.q.PruneAuditEvents(ctx, pgkit.Timestamptz(before))
	if err != nil {
		return 0, fmt.Errorf("postgres: prune audit events: %w", err)
	}

	return n, nil
}
