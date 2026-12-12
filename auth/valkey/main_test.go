package valkey

import (
	"context"
	"flag"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/valkey-io/valkey-go"

	"go.ralva.dev/lib/ratelimit/valkeytest"
)

// expiryCeiling bounds how long a test waits for Valkey to expire a key. It is
// a failure bound only: the wait ends as soon as the key is gone.
const expiryCeiling = 10 * time.Second

// testClient is shared by every test in this package: TestMain starts one
// Valkey container for the whole run. Each test uses uuid-derived keys to
// avoid colliding with other tests sharing the same container.
var testClient valkey.Client

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		// Container-backed package: the unit tier (-short) runs without Docker.
		fmt.Fprintln(os.Stderr, "skipping: container-backed tests need -short off")
		os.Exit(0)
	}
	client, cleanup, err := valkeytest.StartClient(context.Background(), valkeytest.Config{})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testClient = client

	code := m.Run()
	cleanup()
	os.Exit(code)
}

// awaitGone polls gone until it reports true, so a test waits for the server to
// expire a key instead of sleeping for a guessed TTL.
func awaitGone(t *testing.T, msg string, gone func() bool) {
	t.Helper()
	require.Eventually(t, gone, expiryCeiling, 20*time.Millisecond, msg)
}
