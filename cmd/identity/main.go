// Command identity migrates the schema, checks a deployment's configuration, and generates the
// keys it needs. It wires no service: the bootstrap (identity.Service.EnsureRootAdmin) belongs to
// the deployment's start-up, not to a second copy of it here (ADR 0010). The audits it runs are one
// read-only query each, over the DSN.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ralvarezdev/identity/v2/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := cli.Execute(ctx)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "identity:", err)
		os.Exit(1)
	}
}
