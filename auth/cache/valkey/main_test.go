package valkey

import (
	"fmt"
	"os"
	"testing"

	"github.com/valkey-io/valkey-go"

	"github.com/ralvarezdev/identity/internal/testhelper"
)

// testClient is shared by every test in this package: TestMain starts one
// Valkey container for the whole run. Each test uses uuid-derived keys to
// avoid colliding with other tests sharing the same container.
var testClient valkey.Client

func TestMain(m *testing.M) {
	client, cleanup, err := testhelper.StartValkey()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testClient = client

	code := m.Run()
	cleanup()
	os.Exit(code)
}
