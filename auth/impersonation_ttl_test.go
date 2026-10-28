package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

type impersonationTTLCase struct {
	name string
	ttl  time.Duration
	// capable gives the service an issuer that implements AccessTokenTTLIssuer.
	capable bool
	wantErr bool
}

// ttlIssuer is a fakeIssuer that also implements AccessTokenTTLIssuer.
type ttlIssuer struct {
	fakeIssuer
	lastTTL time.Duration
}

func (i *ttlIssuer) IssueAccessFor(
	ctx context.Context,
	subject string,
	c Claims,
	ttl time.Duration,
) (AccessToken, error) {
	i.lastTTL = ttl

	return i.IssueAccess(ctx, subject, c)
}

func TestValidate_ImpersonationTTL(t *testing.T) {
	t.Parallel()

	cases := []impersonationTTLCase{
		{name: "off", ttl: 0},
		{name: "negative", ttl: -time.Minute, wantErr: true},
		{name: "issuer without the capability", ttl: time.Minute, wantErr: true},
		{name: "configured", ttl: time.Minute, capable: true},
		{name: "off with a capable issuer", ttl: 0, capable: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(Config{ImpersonationTTL: tc.ttl}, activeUser("u1"))
			if tc.capable {
				r.svc.issuer = &ttlIssuer{}
			}

			err := r.svc.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, ErrUnsupported) {
				t.Errorf("Validate() = %v, want it to wrap ErrUnsupported", err)
			}
		})
	}
}

func TestIssueImpersonation_UsesTheConfiguredTTL(t *testing.T) {
	t.Parallel()

	r := newRig(Config{ImpersonationTTL: time.Minute}, activeUser("target"))
	issuer := &ttlIssuer{}
	r.svc.issuer = issuer

	if _, err := r.svc.IssueImpersonation(ctx, "actor", "target"); err != nil {
		t.Fatalf("IssueImpersonation: %v", err)
	}
	if issuer.lastTTL != time.Minute {
		t.Errorf("issuer TTL = %v, want the configured minute", issuer.lastTTL)
	}
}
