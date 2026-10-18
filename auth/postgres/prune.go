package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/auth"
	adb "github.com/ralvarezdev/identity/v2/auth/postgres/db"
)

const (
	// DefaultPruneBatch is the number of rows PruneTokens deletes per statement when
	// the caller passes no batch size. Small batches keep each transaction short and
	// the locks it takes brief; the measured cost is tens of milliseconds per
	// thousand rows.
	DefaultPruneBatch = 1000

	// maxPruneBatch bounds a caller's batch size to what the query's int parameter holds.
	maxPruneBatch = 1 << 30
)

// Store prunes expired tokens.
var _ auth.TokenPruner = (*Store)(nil)

// PruneTokens implements auth.TokenPruner: it deletes the access, refresh and
// one-time tokens that expired before the cutoff, in batches, and reports how many
// of each it removed. It stops early, returning what it did so far, when ctx ends.
// Run it from a retention job; nothing else removes token rows, so they otherwise
// grow without bound and slow every query that scans a user's or a pool's sessions.
func (s *Store) PruneTokens(ctx context.Context, before time.Time, batch int) (auth.TokenPruneResult, error) {
	if batch <= 0 {
		batch = DefaultPruneBatch
	}
	size := int32(min(batch, maxPruneBatch))
	cutoff := pgkit.Timestamptz(before)

	var (
		result auth.TokenPruneResult
		err    error
	)
	result.AccessTokens, err = drain(ctx, size, "access tokens", func(ctx context.Context) (int64, error) {
		return s.q.PruneAccessTokens(ctx, adb.PruneAccessTokensParams{Before: cutoff, Batch: size})
	})
	if err != nil {
		return result, err
	}
	result.OneTimeTokens, err = drain(ctx, size, "one-time tokens", func(ctx context.Context) (int64, error) {
		return s.q.PruneOneTimeTokens(ctx, adb.PruneOneTimeTokensParams{Before: cutoff, Batch: size})
	})
	if err != nil {
		return result, err
	}
	result.RefreshTokens, err = drain(ctx, size, "refresh tokens", func(ctx context.Context) (int64, error) {
		return s.q.PruneRefreshTokens(ctx, adb.PruneRefreshTokensParams{Before: cutoff, Batch: size})
	})

	return result, err
}

// drain runs one batch delete until a batch comes back short or ctx ends, and
// returns how many rows it removed.
func drain(ctx context.Context, size int32, what string, run func(context.Context) (int64, error)) (int64, error) {
	var total int64
	for ctx.Err() == nil {
		n, err := run(ctx)
		if err != nil {
			return total, fmt.Errorf("postgres: prune %s: %w", what, err)
		}
		total += n
		if n < int64(size) {
			break
		}
	}

	return total, nil
}
