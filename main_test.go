package identity

import (
	"testing"

	"go.uber.org/goleak"
)

// TestMain fails the package's tests when one leaves a goroutine behind: the
// asynchronous mail workers (Config.AsyncMail) are the only goroutines the module
// starts, and a test that enables them must drain them with WaitMail.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}
