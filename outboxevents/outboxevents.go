// Package outboxevents adapts identity's EventWriter to the outbox kit. It is
// the only package in the module that imports go.ralvarez.dev/outbox, so a
// consumer that would rather skip the kit implements identity.EventWriter
// itself and pulls nothing.
package outboxevents

import (
	"context"
	"fmt"

	"go.ralvarez.dev/outbox"

	"go.ralvarez.dev/identity/v3"
)

// Writer implements identity.EventWriter.
var _ identity.EventWriter = (*Writer)(nil)

// Writer appends identity's events through an outbox.Writer, minting each
// event's id (UUID v7) from its occurrence time.
type Writer struct {
	writer outbox.Writer
}

// New returns the adapter over writer, which must append inside the
// transaction the caller opened (outbox.Writer refuses a context without one).
func New(writer outbox.Writer) *Writer {
	return &Writer{writer: writer}
}

// Append converts and appends the events in the caller's transaction.
func (w *Writer) Append(ctx context.Context, events ...identity.Event) error {
	converted := make([]outbox.Event, 0, len(events))
	for _, event := range events {
		appended, err := outbox.NewEvent(event.Type, event.AggregateID, event.Payload, event.OccurredAt)
		if err != nil {
			return fmt.Errorf("outboxevents: %w", err)
		}
		converted = append(converted, appended)
	}
	if err := w.writer.Append(ctx, converted...); err != nil {
		return fmt.Errorf("outboxevents: %w", err)
	}

	return nil
}
