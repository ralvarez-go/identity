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
	"github.com/ralvarezdev/identity/v2/tenancy"
	tenancypg "github.com/ralvarezdev/identity/v2/tenancy/postgres"
)

// mappingCheck is the name of the mapping line in the report.
const mappingCheck = "mapping"

// checkMultiPool runs the multi-pool gate through db, which connects as the role
// the application runs as. The command composes no service, so the wiring is
// unknown to it and the check says so (deploycheck.UnknownWiring).
func checkMultiPool(ctx context.Context, db *sql.DB) []validationCheck {
	results := deploycheck.MultiPool(ctx, deploycheck.MultiPoolDeps{
		Catalog: deploycheck.NewPGCatalog(db),
		Wiring:  deploycheck.UnknownWiring{},
		Areas:   []rls.Area{rls.Core},
	})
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

	if err = deploycheck.CheckMapping(ctx, tenancy.NewService(tenancypg.NewStore(pool)), mapping); err != nil {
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
