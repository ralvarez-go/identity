package gin_test

import (
	"errors"
	"testing"

	"github.com/gin-gonic/gin"

	identitygin "go.ralva.dev/identity/gin"
)

// unguardedEnrollment is a PasskeyEnrollment that cannot require a fresh session.
type unguardedEnrollment struct{ identitygin.PasskeyEnrollment }

// unguardedManagement stands in for the passkey list and delete calls.
type unguardedManagement struct{ identitygin.PasskeyManagement }

func TestPasskeyRoutesRefuseAnEnrollmentWithoutFreshness(t *testing.T) {
	t.Parallel()
	routes := identitygin.PasskeyRoutes{Enrollment: unguardedEnrollment{}, Management: unguardedManagement{}}

	if err := routes.Register(gin.New()); !errors.Is(err, identitygin.ErrRoutesConfig) {
		t.Errorf("Register = %v, want ErrRoutesConfig", err)
	}
}
