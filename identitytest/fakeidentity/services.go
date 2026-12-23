package fakeidentity

import (
	"context"
	"encoding/base64"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"

	"go.ralva.dev/identity/v3/auth"

	identityv1 "go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1"
	"go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1/identityv1connect"
)

type authService struct {
	identityv1connect.UnimplementedAuthServiceHandler

	s *Server
}

type accountService struct {
	identityv1connect.UnimplementedAccountServiceHandler

	s *Server
}

type accessService struct {
	identityv1connect.UnimplementedAccessServiceHandler

	s *Server
}

type patService struct {
	identityv1connect.UnimplementedPATServiceHandler

	s *Server
}

func (a authService) Login(
	ctx context.Context, req *connect.Request[identityv1.LoginRequest],
) (*connect.Response[identityv1.LoginResponse], error) {
	a.s.count("Login")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	acct, ok := a.s.byEmail(req.Msg.GetEmail())
	if !ok || req.Msg.GetPassword() != acct.password() || acct.Suspended {
		return nil, rpcError(connect.CodeUnauthenticated, nil)
	}
	pair, err := a.s.pair(ctx, acct.ID)
	if err != nil {
		return nil, rpcError(connect.CodeInternal, err)
	}

	return connect.NewResponse(&identityv1.LoginResponse{
		Result: &identityv1.AuthResult{Tokens: pair, User: acct.proto()},
	}), nil
}

func (a authService) Refresh(
	ctx context.Context, req *connect.Request[identityv1.RefreshRequest],
) (*connect.Response[identityv1.RefreshResponse], error) {
	a.s.count("Refresh")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	a.s.mu.Lock()
	userID, ok := a.s.refresh[req.Msg.GetRefreshToken()]
	delete(a.s.refresh, req.Msg.GetRefreshToken()) // rotated: single use
	a.s.mu.Unlock()
	if !ok {
		return nil, rpcError(connect.CodeUnauthenticated, nil)
	}
	pair, err := a.s.pair(ctx, userID)
	if err != nil {
		return nil, rpcError(connect.CodeInternal, err)
	}

	return connect.NewResponse(&identityv1.RefreshResponse{Tokens: pair}), nil
}

func (a authService) Logout(
	_ context.Context, req *connect.Request[identityv1.LogoutRequest],
) (*connect.Response[identityv1.LogoutResponse], error) {
	a.s.count("Logout")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	a.s.mu.Lock()
	delete(a.s.refresh, req.Msg.GetRefreshToken())
	a.s.loggedOut = append(a.s.loggedOut, req.Msg.GetAccessTokenId())
	a.s.mu.Unlock()

	return connect.NewResponse(&identityv1.LogoutResponse{}), nil
}

// pair mints an access token and a fresh refresh token for the user.
func (s *Server) pair(ctx context.Context, userID string) (*identityv1.TokenPair, error) {
	access, err := s.issuer.IssueAccess(ctx, userID, auth.Claims{UserID: userID})
	if err != nil {
		return nil, err //nolint:wrapcheck // the Connect handler turns it into an internal status
	}
	refresh, err := s.issuer.IssueRefresh(ctx, userID, auth.DeviceInfo{})
	if err != nil {
		return nil, err //nolint:wrapcheck // the Connect handler turns it into an internal status
	}
	s.mu.Lock()
	s.refresh[refresh.Raw] = userID
	s.mu.Unlock()

	return &identityv1.TokenPair{AccessToken: access.Raw, RefreshToken: refresh.Raw}, nil
}

func (a accountService) GetUser(
	_ context.Context, req *connect.Request[identityv1.GetUserRequest],
) (*connect.Response[identityv1.GetUserResponse], error) {
	a.s.count("GetUser")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	acct, ok := a.s.byID(req.Msg.GetId())
	if !ok {
		return nil, rpcError(connect.CodeNotFound, nil)
	}

	return connect.NewResponse(&identityv1.GetUserResponse{User: acct.proto()}), nil
}

func (a accountService) FindUserByEmail(
	_ context.Context, req *connect.Request[identityv1.FindUserByEmailRequest],
) (*connect.Response[identityv1.FindUserByEmailResponse], error) {
	a.s.count("FindUserByEmail")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	acct, ok := a.s.byEmail(req.Msg.GetEmail())
	if !ok {
		return nil, rpcError(connect.CodeNotFound, nil)
	}

	return connect.NewResponse(&identityv1.FindUserByEmailResponse{User: acct.proto()}), nil
}

func (a accessService) ListUserRoles(
	_ context.Context, req *connect.Request[identityv1.ListUserRolesRequest],
) (*connect.Response[identityv1.ListUserRolesResponse], error) {
	a.s.count("ListUserRoles")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	acct, _ := a.s.byID(req.Msg.GetUserId())
	roles := make([]*identityv1.Role, 0, len(acct.Roles))
	for _, code := range acct.Roles {
		roles = append(roles, &identityv1.Role{Id: "role-" + code, Code: code, Name: code})
	}

	return connect.NewResponse(&identityv1.ListUserRolesResponse{Roles: roles}), nil
}

func (a accessService) GetUserPermissions(
	_ context.Context, req *connect.Request[identityv1.GetUserPermissionsRequest],
) (*connect.Response[identityv1.GetUserPermissionsResponse], error) {
	a.s.count("GetUserPermissions")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	acct, _ := a.s.byID(req.Msg.GetUserId())
	codes := append([]string(nil), a.s.BasePermissions...)
	for _, role := range acct.Roles {
		codes = append(codes, role+":all")
	}

	return connect.NewResponse(&identityv1.GetUserPermissionsResponse{PermissionCodes: codes}), nil
}

func (a accessService) ListUsers(
	_ context.Context, req *connect.Request[identityv1.ListUsersRequest],
) (*connect.Response[identityv1.ListUsersResponse], error) {
	a.s.count("ListUsers")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	a.s.mu.Lock()
	accounts := make([]Account, 0, len(a.s.accounts))
	for _, acct := range a.s.accounts {
		accounts = append(accounts, acct)
	}
	a.s.mu.Unlock()
	// Newest first, like the service, so a cursor of (created, id) pages it.
	sort.Slice(accounts, func(i, j int) bool {
		if !accounts[i].CreatedAt.Equal(accounts[j].CreatedAt) {
			return accounts[i].CreatedAt.After(accounts[j].CreatedAt)
		}

		return accounts[i].ID > accounts[j].ID
	})

	prefix := req.Msg.GetEmailPrefix()
	afterCreated, afterID, paged := decodeCursor(req.Msg.GetPage().GetCursor())
	limit := int(req.Msg.GetPage().GetPageSize())
	users := make([]*identityv1.User, 0, len(accounts))
	for _, acct := range accounts {
		if prefix != "" && !hasPrefix(acct.Email, prefix) {
			continue
		}
		if paged && !comesAfter(acct, afterCreated, afterID) {
			continue
		}
		if limit > 0 && len(users) == limit {
			break
		}
		users = append(users, acct.proto())
	}

	return connect.NewResponse(&identityv1.ListUsersResponse{Users: users}), nil
}

// comesAfter reports whether the account sorts after the cursor, newest first.
func comesAfter(acct Account, created time.Time, id string) bool {
	return acct.CreatedAt.Before(created) || (acct.CreatedAt.Equal(created) && acct.ID < id)
}

// decodeCursor reads the opaque cursor identityclient builds: base64 of
// "<RFC 3339 created time>|<id>".
func decodeCursor(cursor string) (time.Time, string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || cursor == "" {
		return time.Time{}, "", false
	}
	created, id, ok := strings.Cut(string(raw), "|")
	if !ok {
		return time.Time{}, "", false
	}
	at, err := time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return time.Time{}, "", false
	}

	return at, id, true
}

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

func (p patService) AuthenticatePAT(
	_ context.Context, req *connect.Request[identityv1.AuthenticatePATRequest],
) (*connect.Response[identityv1.AuthenticatePATResponse], error) {
	p.s.count("AuthenticatePAT")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	p.s.mu.Lock()
	userID, ok := p.s.pats[req.Msg.GetRawToken()]
	scopes := p.s.patScopes[req.Msg.GetRawToken()]
	p.s.mu.Unlock()
	if !ok {
		return nil, rpcError(connect.CodeUnauthenticated, nil)
	}

	return connect.NewResponse(&identityv1.AuthenticatePATResponse{
		Claims: &identityv1.Claims{UserId: userID, Subject: userID, Scopes: scopes},
	}), nil
}
