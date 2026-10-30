package tenancy

import (
	"errors"
	"fmt"
)

// ApplicationRef is what a deployment declares about an application: the row it
// expects to find. The deploy-time mapping check and a consumer that builds its
// host map from the database both compare it with the row through
// Application.Verify, so the two cannot disagree on what "matches" means.
//
// Fields may be added to it later. Build it with field names, and treat a field
// added after the three below as optional: Verify compares it only when it is set.
type ApplicationRef struct {
	// ID is the application's id.
	ID string
	// Code is the application's code, the audience of its tokens.
	Code string
	// PoolID is the pool the application serves.
	PoolID string
}

// Verify compares the application, as read from the database, with the
// declaration. It returns nil when they match, ErrApplicationRefIncomplete when
// the declaration leaves out its id, code or pool, and otherwise every field
// that differs, joined, each wrapping ErrApplicationMismatch.
func (a Application) Verify(ref ApplicationRef) error {
	if ref.ID == "" || ref.Code == "" || ref.PoolID == "" {
		return ErrApplicationRefIncomplete
	}
	var diffs []error
	if a.ID != ref.ID {
		diffs = append(diffs, mismatch(ErrApplicationIDMismatch, "declared", ref.ID, a.ID))
	}
	if a.Code != ref.Code {
		diffs = append(diffs, mismatch(ErrApplicationCodeMismatch, "declared", ref.Code, a.Code))
	}
	if a.PoolID != ref.PoolID {
		diffs = append(diffs, mismatch(ErrApplicationPoolMismatch, "declared", ref.PoolID, a.PoolID))
	}

	return errors.Join(diffs...) //nolint:wrapcheck // each element already wraps ErrApplicationMismatch
}

// mismatch builds one field's error: the field sentinel and ErrApplicationMismatch.
func mismatch(field error, label, declared, found string) error {
	return fmt.Errorf("%w: %w (%s %q, row has %q)", ErrApplicationMismatch, field, label, declared, found)
}
