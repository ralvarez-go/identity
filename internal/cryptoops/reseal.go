package cryptoops

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"go.ralva.dev/identity/v3/auth"
)

// DefaultBatch is how many rows Reseal reads at a time when none is configured.
const DefaultBatch = 200

// firstID sorts before every row id.
const firstID = "00000000-0000-0000-0000-000000000000"

// ErrUnreadable is returned when a stored value cannot be opened with the keys
// given. Nothing is written once a value is found unreadable.
var ErrUnreadable = errors.New("a stored value cannot be read with the keys given")

// targets are the columns that hold sealed values.
var targets = []target{
	{
		kind:    KindTOTPSecret,
		purpose: auth.PurposeTOTPSecret,
		every: `SELECT id::text, pool_id::text, id::text, totp_secret FROM users
 WHERE totp_secret <> '' AND id > $1::uuid ORDER BY id LIMIT $2`,
		update: `UPDATE users SET totp_secret = $1 WHERE id = $2::uuid AND totp_secret = $3`,
	},
	{
		kind:    KindOAuthTokens,
		purpose: auth.PurposeOAuthTokens,
		every: `SELECT id::text, pool_id::text, user_id::text, sealed_tokens FROM accounts
 WHERE sealed_tokens <> '' AND id > $1::uuid ORDER BY id LIMIT $2`,
		update: `UPDATE accounts SET sealed_tokens = $1 WHERE id = $2::uuid AND sealed_tokens = $3`,
	},
}

// target is one column of sealed values. The update compares the old value, so a
// value the service changed in the meantime is never overwritten.
type target struct {
	kind    string
	purpose string
	// every selects all sealed or sealable values after an id: id, pool, user,
	// value.
	every string
	// update replaces the value of one row if it still holds the old one.
	update string
}

// ResealOptions configures Reseal.
type ResealOptions struct {
	// Box holds every key version the stored values name; it seals with its
	// current one.
	Box auth.BoundSecretBox
	// Batch is how many rows are read at a time; 0 means DefaultBatch.
	Batch int
	// DryRun reports what would move without writing.
	DryRun bool
}

// ResealResult is what Reseal did to one kind of value.
type ResealResult struct {
	// Kind is what the values are.
	Kind string `json:"kind"`
	// Examined is how many stored values were read and opened.
	Examined int `json:"examined"`
	// Stale is how many were not bound under the current key.
	Stale int `json:"stale"`
	// Resealed is how many were rewritten.
	Resealed int `json:"resealed"`
	// Changed is how many the service rewrote during the run, which were left
	// alone: run again to see them.
	Changed int `json:"changed_meanwhile"`
}

// sealedRow is one stored value and its owner.
type sealedRow struct {
	id    string
	pool  string
	user  string
	value string
}

// Reseal moves every stored TOTP secret and OAuth token, in every pool, to the
// scheme bound to its owner under the box's current key version.
//
// It first opens every value, so a missing or wrong key, or an unknown scheme,
// stops the run before anything is written. It then rewrites in batches, only the
// values not yet moved, so an interrupted run resumes by being run again.
func Reseal(ctx context.Context, db *sql.DB, opts ResealOptions) ([]ResealResult, error) {
	if opts.Box == nil {
		return nil, errors.New("reseal: a SecretBox is required")
	}
	if opts.Batch <= 0 {
		opts.Batch = DefaultBatch
	}
	if err := requireEveryRow(ctx, db); err != nil {
		return nil, err
	}

	sealer := auth.NewTOTPSealer(opts.Box)
	results := make([]ResealResult, len(targets))
	for i, t := range targets {
		results[i].Kind = t.kind
		err := t.walk(ctx, db, opts.Batch, func(row sealedRow) error {
			stale, _, err := t.plan(sealer, row)
			results[i].Examined++
			if stale {
				results[i].Stale++
			}

			return err
		})
		if err != nil {
			return results, err
		}
	}
	if opts.DryRun {
		return results, nil
	}

	for i, t := range targets {
		err := t.walk(ctx, db, opts.Batch, func(row sealedRow) error {
			stale, resealed, err := t.plan(sealer, row)
			if err != nil || !stale {
				return err
			}

			return t.write(ctx, db, row, resealed, &results[i])
		})
		if err != nil {
			return results, err
		}
	}

	return results, nil
}

// plan opens row's value as its owner and reports whether it has to move, and to
// what. The error names the row, never the value.
func (t target) plan(sealer *auth.TOTPSealer, row sealedRow) (stale bool, resealed string, err error) {
	owner := auth.SecretBinding{Purpose: t.purpose, PoolID: row.pool, UserID: row.user}
	if _, err = sealer.OpenFor(owner, row.value); err == nil {
		resealed, stale, err = sealer.ResealFor(owner, row.value)
	}
	if err != nil {
		return false, "", fmt.Errorf("%w: %s %s of pool %s: %w", ErrUnreadable, t.kind, row.id, row.pool, err)
	}

	return stale, resealed, nil
}

// write stores resealed in place of the value row held.
func (t target) write(ctx context.Context, db *sql.DB, row sealedRow, resealed string, result *ResealResult) error {
	done, err := db.ExecContext(ctx, t.update, resealed, row.id, row.value)
	if err != nil {
		return fmt.Errorf("reseal %s %s: %w", t.kind, row.id, err)
	}
	n, err := done.RowsAffected()
	if err != nil {
		return fmt.Errorf("reseal %s %s: %w", t.kind, row.id, err)
	}
	if n == 0 {
		result.Changed++

		return nil
	}
	result.Resealed++

	return nil
}

// walk calls visit for every value of the target, in id order, a batch at a time.
func (t target) walk(ctx context.Context, db *sql.DB, batch int, visit func(sealedRow) error) error {
	after := firstID
	for {
		rows, err := t.read(ctx, db, after, batch)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if err := visit(row); err != nil {
				return err
			}
			after = row.id
		}
		if len(rows) < batch {
			return nil
		}
	}
}

// read returns one batch of values after an id.
func (t target) read(ctx context.Context, db *sql.DB, after string, batch int) ([]sealedRow, error) {
	rows, err := db.QueryContext(ctx, t.every, after, batch)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", t.kind, err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]sealedRow, 0, batch)
	for rows.Next() {
		var row sealedRow
		if err := rows.Scan(&row.id, &row.pool, &row.user, &row.value); err != nil {
			return nil, fmt.Errorf("scan %s: %w", t.kind, err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", t.kind, err)
	}

	return out, nil
}
