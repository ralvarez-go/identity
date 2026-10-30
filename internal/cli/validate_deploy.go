package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ralvarezdev/identity/v2/internal/deploycheck"
	"github.com/ralvarezdev/identity/v2/migrations/rls"
	"github.com/ralvarezdev/identity/v2/org"
	orgpg "github.com/ralvarezdev/identity/v2/org/postgres"
)

// mappingCheck is the name of the mapping line in the report.
const mappingCheck = "mapping"

// checkMultiPool runs the multi-pool gate through db, which connects as the role
// the application runs as, and through platform, the platform role, when the
// deployment supplied one. The command composes no service, so the wiring is
// unknown to it and the check says so (deploycheck.UnknownWiring).
func checkMultiPool(
	ctx context.Context, db, platform *sql.DB, platformErr error,
) []validationCheck {
	deps := deploycheck.MultiPoolDeps{
		Catalog:     deploycheck.NewPGCatalog(db),
		Wiring:      deploycheck.UnknownWiring{},
		Areas:       []rls.Area{rls.Core},
		PlatformErr: platformErr,
	}
	if platform != nil {
		deps.Platform = deploycheck.NewPGCatalog(platform)
	}
	results := deploycheck.MultiPool(ctx, deps)
	checks := make([]validationCheck, 0, len(results))
	for _, r := range results {
		checks = append(checks, validationCheck{name: r.Name, status: string(r.Status), detail: r.Detail})
	}

	return checks
}

// checkMapping reads the mapping file and verifies each declared application
// with the platform role.
func checkMapping(ctx context.Context, v *validateOptions) validationCheck {
	if v.platformDSN == "" {
		return mappingFailure(
			errors.New("--platform-dsn (or IDENTITY_PLATFORM_DSN) is required to read the application rows"),
		)
	}
	file, err := os.Open(v.mapping)
	if err != nil {
		return mappingFailure(err)
	}
	defer func() { _ = file.Close() }()
	mapping, err := deploycheck.ParseMapping(file)
	if err != nil {
		return mappingFailure(err)
	}

	pool, err := pgxpool.New(ctx, v.platformDSN)
	if err != nil {
		return mappingFailure(fmt.Errorf("connect with the platform role: %w", err))
	}
	defer pool.Close()
	if err = pool.Ping(ctx); err != nil {
		return mappingFailure(fmt.Errorf("connect with the platform role: %w", err))
	}

	if err = deploycheck.CheckMapping(ctx, org.NewService(orgpg.NewStore(pool)), mapping); err != nil {
		return mappingFailure(err)
	}

	return validationCheck{
		name: mappingCheck, status: checkOK,
		detail: fmt.Sprintf("%d hosts match their application rows", len(mapping.Hosts)),
	}
}

// mappingFailure is a failed mapping line; a joined error becomes one line.
func mappingFailure(err error) validationCheck {
	detail := strings.ReplaceAll(err.Error(), "\n", "; ")

	return validationCheck{name: mappingCheck, status: checkFailed, detail: detail}
}

// openPlatform connects to the platform DSN when the deployment supplied one. A DSN that is given
// but unreachable comes back as an error, so the gate fails instead of skipping the platform role.
func openPlatform(ctx context.Context, dsn string) (*sql.DB, error) {
	if dsn == "" {
		return nil, nil //nolint:nilnil // no DSN is not an error: the platform checks are skipped
	}

	return connect(ctx, dsn)
}

// addMultiPoolChecks runs the multi-pool gate with both credentials and records its lines.
func addMultiPoolChecks(
	ctx context.Context, db *sql.DB, platformDSN string, add func(validationCheck),
) {
	platform, platformErr := openPlatform(ctx, platformDSN)
	if platform != nil {
		defer func() { _ = platform.Close() }()
	}
	for _, c := range checkMultiPool(ctx, db, platform, platformErr) {
		add(c)
	}
}
