package auth

import (
	"context"
	"testing"
)

// ctxPort records which variant the service called.
type ctxPort struct {
	WebAuthnPort

	called string
}

func (c *ctxPort) BeginRegistrationCtx(
	context.Context,
	string,
	string,
	string,
	[]Credential,
) ([]byte, RegistrationCeremony, error) {
	c.called = "begin-registration"

	return nil, RegistrationCeremony{}, nil
}

func (c *ctxPort) FinishRegistrationCtx(context.Context, RegistrationCeremony, []byte) (Credential, error) {
	c.called = "finish-registration"

	return Credential{}, nil
}

func (c *ctxPort) BeginLoginCtx(context.Context, string, []Credential) ([]byte, LoginCeremony, error) {
	c.called = "begin-login"

	return nil, LoginCeremony{}, nil
}

func (c *ctxPort) FinishLoginCtx(
	context.Context,
	LoginCeremony,
	[]Credential,
	[]byte,
) (id string, count uint32, err error) {
	c.called = "finish-login"

	return "", 0, nil
}

func TestWebAuthnCallsPreferTheContextAwarePort(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	port := &ctxPort{}            //nolint:exhaustruct // only the recorded call matters
	s := &Service{webauthn: port} //nolint:exhaustruct // only the port is read

	if _, _, err := s.beginRegistration(ctx, "u", "n", "d", nil); err != nil || port.called != "begin-registration" {
		t.Fatalf("beginRegistration: %q, %v", port.called, err)
	}
	if _, err := s.finishRegistration(
		ctx,
		RegistrationCeremony{},
		nil,
	); err != nil ||
		port.called != "finish-registration" {
		t.Fatalf("finishRegistration: %q, %v", port.called, err)
	}
	if _, _, err := s.beginLogin(ctx, "u", nil); err != nil || port.called != "begin-login" {
		t.Fatalf("beginLogin: %q, %v", port.called, err)
	}
	if _, _, err := s.finishLogin(ctx, LoginCeremony{}, nil, nil); err != nil || port.called != "finish-login" {
		t.Fatalf("finishLogin: %q, %v", port.called, err)
	}
}
