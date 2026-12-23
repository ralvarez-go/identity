package fakeidentity

import (
	"context"

	"connectrpc.com/connect"

	identityv1 "go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1"
	"go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1/identityv1connect"
)

var _ identityv1connect.CallerServiceHandler = callerService{}

type callerService struct{ s *Server }

// Caller is the service caller a token stands for, as identity's rows describe it.
type Caller struct {
	AccountID     string
	ClientID      string
	ApplicationID string
}

// AddCaller registers a service token. Any other token, a user's included, is the
// one unauthenticated answer the real service gives, so a test cannot tell a stranger
// from a revoked account any more than a client can.
func (s *Server) AddCaller(raw string, c Caller) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.callers[raw] = c
}

// RevokeCaller makes a registered service token fail like a revoked account.
func (s *Server) RevokeCaller(raw string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.callers, raw)
}

func (c callerService) AuthenticateCaller(
	_ context.Context, req *connect.Request[identityv1.AuthenticateCallerRequest],
) (*connect.Response[identityv1.AuthenticateCallerResponse], error) {
	c.s.count("AuthenticateCaller")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	c.s.mu.Lock()
	caller, ok := c.s.callers[req.Msg.GetRawToken()]
	c.s.mu.Unlock()
	if !ok {
		return nil, rpcError(connect.CodeUnauthenticated, nil)
	}

	return connect.NewResponse(&identityv1.AuthenticateCallerResponse{
		Caller: &identityv1.Caller{
			AccountId:     caller.AccountID,
			ClientId:      caller.ClientID,
			ApplicationId: caller.ApplicationID,
		},
	}), nil
}
