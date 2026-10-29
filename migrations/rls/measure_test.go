package rls_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/migrations/rls"
	"github.com/ralvarezdev/identity/v2/scope"
)

// measureUsers sizes the data set: half the users in the default pool, half in a second one.
const (
	measureUsers = 40000
	measureCalls = 3000
	measureWarm  = 300
	// measureWorkers and measureWorkerCalls size the concurrency pass: the calls
	// each worker makes, against as many connections as the pool opens.
	measureWorkers     = 16
	measureWorkerCalls = 250
)

type probe struct {
	arg   func(r *rand.Rand) []any
	name  string
	sql   string
	write bool
}

// TestMeasure compares the hot lookups with and without the policies. It prints
// numbers and asserts nothing, so it only runs on request:
//
//	IDENTITY_RLS_MEASURE=1 go test -run TestMeasure -v ./migrations/rls/
//
//nolint:paralleltest // a measurement must not share the machine with other tests
func TestMeasure(t *testing.T) {
	if os.Getenv("IDENTITY_RLS_MEASURE") == "" {
		t.Skip("set IDENTITY_RLS_MEASURE=1 to run the row-level security measurement")
	}
	ctx := t.Context()
	admin := testPool
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%.50q: %v", sql, err)
		}
	}
	exec(`INSERT INTO user_pools (id, code, name) VALUES ($1::text::uuid, 'b', 'b')`, poolB)
	exec(`INSERT INTO users (id, email, name, password_hash, pool_id)
	      SELECT ('00000000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid, 'u' || i || '@x.io', 'n', 'h',
	             CASE WHEN i % 2 = 0 THEN $1::text::uuid ELSE $2::text::uuid END
	        FROM generate_series(1, $3::int) i`, scope.DefaultPoolID, poolB, measureUsers)
	exec(`INSERT INTO refresh_tokens (user_id, hash, expires_at, pool_id)
	      SELECT ('00000000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid, 'rt-' || i || '-' || k,
	             now() + interval '1 d', CASE WHEN i % 2 = 0 THEN $1::text::uuid ELSE $2::text::uuid END
	        FROM generate_series(1, $3::int) i, generate_series(1, 3) k`,
		scope.DefaultPoolID, poolB, measureUsers)
	exec(`INSERT INTO access_tokens (user_id, hash, expires_at, pool_id)
	      SELECT ('00000000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid, 'at-' || i || '-' || k,
	             now() + interval '1 d', CASE WHEN i % 2 = 0 THEN $1::text::uuid ELSE $2::text::uuid END
	        FROM generate_series(1, $3::int) i, generate_series(1, 2) k`,
		scope.DefaultPoolID, poolB, measureUsers)
	exec(`ANALYZE`)
	exec(`CREATE ROLE rls_app NOLOGIN`)
	exec(`GRANT ALL ON ALL TABLES IN SCHEMA public TO rls_app`)

	// Default-pool rows only: odd ids. The probes pick from them.
	var accessIDs []string
	rows, err := admin.Query(ctx, `SELECT a.id::text FROM access_tokens a JOIN users u ON u.id = a.user_id
	                                WHERE u.pool_id = $1::text::uuid LIMIT 2000`, scope.DefaultPoolID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		accessIDs = append(accessIDs, id)
	}
	rows.Close()

	odd := func(r *rand.Rand) int { return 1 + 2*r.IntN(measureUsers/2) }
	uid := func(i int) string { return fmt.Sprintf("00000000-0000-7000-8000-%012x", i) }
	probes := []probe{
		{
			name: "users by email+pool",
			sql:  `SELECT id FROM users WHERE email = $1 AND pool_id = $2::uuid AND deleted_at IS NULL`,
			arg:  func(r *rand.Rand) []any { return []any{fmt.Sprintf("u%d@x.io", odd(r)), scope.DefaultPoolID} },
		},
		{
			name: "users by id+pool",
			sql:  `SELECT id FROM users WHERE id = $1::uuid AND pool_id = $2::uuid AND deleted_at IS NULL`,
			arg:  func(r *rand.Rand) []any { return []any{uid(odd(r)), scope.DefaultPoolID} },
		},
		{
			name: "refresh token by hash",
			sql: `SELECT rt.id, rt.user_id, EXISTS (SELECT 1 FROM refresh_tokens c WHERE c.rotated_from_id = rt.id)
			FROM refresh_tokens rt WHERE rt.hash = $1`,
			arg: func(r *rand.Rand) []any { return []any{fmt.Sprintf("rt-%d-%d", odd(r), 1+r.IntN(3))} },
		},
		{
			name: "access token is active",
			sql:  `SELECT EXISTS (SELECT 1 FROM access_tokens WHERE id = $1::uuid AND revoked_at IS NULL AND expires_at > now())`,
			arg:  func(r *rand.Rand) []any { return []any{accessIDs[r.IntN(len(accessIDs))]} },
		},
		{
			name: "sessions of a user",
			sql:  `SELECT id FROM refresh_tokens WHERE user_id = $1::uuid AND revoked_at IS NULL AND expires_at > now() ORDER BY created_at DESC`,
			arg:  func(r *rand.Rand) []any { return []any{uid(odd(r))} },
		},
		{
			// SearchByEmail: an ILIKE prefix match, which no index on email serves.
			name: "users search by prefix",
			sql: `SELECT id FROM users WHERE deleted_at IS NULL AND pool_id = $1::uuid AND email ILIKE $2
			      ORDER BY email LIMIT 20`,
			arg: func(r *rand.Rand) []any {
				return []any{scope.DefaultPoolID, fmt.Sprintf("u%d%%", 1+r.IntN(9))}
			},
		},
		{
			name:  "update user name by id+pool",
			write: true,
			sql:   `UPDATE users SET name = 'n', updated_at = now() WHERE id = $1::uuid AND pool_id = $2::uuid`,
			arg:   func(r *rand.Rand) []any { return []any{uid(odd(r)), scope.DefaultPoolID} },
		},
	}

	restricted := func() *pgxpool.Pool {
		cfg := admin.Config().Copy()
		cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
			_, err := c.Exec(ctx, `SET ROLE rls_app`)

			return err //nolint:wrapcheck // test setup
		}
		p, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)

		return p
	}
	pool := restricted()
	plain := pgkit.NewContextDB(pool)
	withSetting := pgkit.NewContextDB(pool, scope.PoolSetting)

	run := func(db pgkit.DBTX, p probe) (p50, p95, p99, mean time.Duration) {
		r := rand.New(rand.NewPCG(7, 7))
		ds := make([]time.Duration, 0, measureCalls)
		for i := range measureWarm + measureCalls {
			args := p.arg(r)
			start := time.Now()
			if p.write {
				if _, err := db.Exec(ctx, p.sql, args...); err != nil {
					t.Fatalf("%s: %v", p.name, err)
				}
			} else if err := drainRows(ctx, db, p, args); err != nil {
				t.Fatalf("%s: %v", p.name, err)
			}
			if i >= measureWarm {
				ds = append(ds, time.Since(start))
			}
		}
		slices.Sort(ds)
		var sum time.Duration
		for _, d := range ds {
			sum += d
		}

		return ds[len(ds)/2], ds[len(ds)*95/100], ds[len(ds)*99/100], sum / time.Duration(len(ds))
	}

	// Concurrency: the same statements from several connections at once, before
	// and after the policies. A policy adds a session parameter read and, on a
	// child table, a parent probe per row; neither takes a lock, so the question
	// is whether the extra work serializes on the pool or the CPU.
	var conc strings.Builder
	fmt.Fprintf(
		&conc,
		"\n%d workers x %d calls each, %d connections in the pool\n\n",
		measureWorkers,
		measureWorkerCalls,
		pool.Config().MaxConns,
	)
	fmt.Fprintf(&conc, "%-26s %-26s %9s %9s %11s\n", "statement", "condition", "p50", "p95", "calls/s")
	concurrent := func(db pgkit.DBTX, cond string) {
		for _, p := range probes {
			a, b, per := measureConcurrent(ctx, t, db, p)
			fmt.Fprintf(
				&conc,
				"%-26s %-26s %9s %9s %11.0f\n",
				p.name,
				cond,
				a.Round(time.Microsecond),
				b.Round(time.Microsecond),
				per,
			)
		}
	}

	var out strings.Builder
	fmt.Fprintf(
		&out,
		"\n%d users, %d refresh tokens, %d access tokens; %d calls per cell, sequential, local container\n\n",
		measureUsers,
		measureUsers*3,
		measureUsers*2,
		measureCalls,
	)
	fmt.Fprintf(&out, "%-26s %-26s %9s %9s %9s %9s\n", "statement", "condition", "p50", "p95", "p99", "mean")
	report := func(p probe, cond string, a, b, c, d time.Duration) {
		fmt.Fprintf(&out, "%-26s %-26s %9s %9s %9s %9s\n", p.name, cond, a.Round(time.Microsecond),
			b.Round(time.Microsecond), c.Round(time.Microsecond), d.Round(time.Microsecond))
	}
	for _, p := range probes {
		a, b, c, d := run(plain, p)
		report(p, "no policies, no setting", a, b, c, d)
		a, b, c, d = run(withSetting, p)
		report(p, "no policies, set_config", a, b, c, d)
	}
	concurrent(plain, "no policies, no setting")
	if _, err := admin.Exec(ctx, rls.Enable()); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `ANALYZE`); err != nil {
		t.Fatal(err)
	}
	for _, p := range probes {
		a, b, c, d := run(withSetting, p)
		report(p, "policies on, set_config", a, b, c, d)
	}
	concurrent(withSetting, "policies on, set_config")
	t.Log(out.String())
	t.Log(conc.String())

	// The plan of the costliest-looking lookup with the policies on.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.pool_id', $1, true)`, scope.DefaultPoolID); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) SELECT user_id FROM refresh_tokens WHERE hash = 'rt-1-1'`,
		`EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) SELECT id FROM refresh_tokens WHERE user_id = '` + uid(1) + `'::uuid AND revoked_at IS NULL`,
		`EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) SELECT id FROM users WHERE deleted_at IS NULL AND pool_id = '` + scope.DefaultPoolID + `'::uuid AND email ILIKE 'u1%' ORDER BY email LIMIT 20`,
	} {
		rs, err := tx.Query(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		var plan strings.Builder
		for rs.Next() {
			var line string
			_ = rs.Scan(&line)
			plan.WriteString("\n    " + line)
		}
		rs.Close()
		_, stmt, _ := strings.Cut(q, "SUMMARY OFF) ")
		t.Logf("%s%s", stmt, plan.String())
	}
}

// measureConcurrent runs p from measureWorkers goroutines at once and returns the
// p50 and p95 over every call and the wall-clock calls per second. Each worker
// keeps its own random source, so the calls do not all hit the same row.
func measureConcurrent(
	ctx context.Context,
	t *testing.T,
	db pgkit.DBTX,
	p probe,
) (p50, p95 time.Duration, perSecond float64) {
	t.Helper()
	ds := make([]time.Duration, 0, measureWorkers*measureWorkerCalls)
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		callErr error
	)
	start := time.Now()
	for w := range measureWorkers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(w), 11))
			local := make([]time.Duration, 0, measureWorkerCalls)
			for range measureWorkerCalls {
				args := p.arg(r)
				at := time.Now()
				var err error
				if p.write {
					_, err = db.Exec(ctx, p.sql, args...)
				} else {
					err = drainRows(ctx, db, p, args)
				}
				if err != nil {
					mu.Lock()
					callErr = err
					mu.Unlock()

					return
				}
				local = append(local, time.Since(at))
			}
			mu.Lock()
			ds = append(ds, local...)
			mu.Unlock()
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)
	if callErr != nil {
		t.Fatalf("%s: %v", p.name, callErr)
	}
	slices.Sort(ds)

	return ds[len(ds)/2], ds[len(ds)*95/100], float64(len(ds)) / elapsed.Seconds()
}

// drainRows runs a read probe and discards its rows.
func drainRows(ctx context.Context, db pgkit.DBTX, p probe, args []any) error {
	rs, err := db.Query(ctx, p.sql, args...)
	if err != nil {
		return fmt.Errorf("query %s: %w", p.name, err)
	}
	for rs.Next() {
	}
	rs.Close()
	if err = rs.Err(); err != nil {
		return fmt.Errorf("drain %s: %w", p.name, err)
	}

	return nil
}
