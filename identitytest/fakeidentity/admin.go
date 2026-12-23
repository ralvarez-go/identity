package fakeidentity

import (
	"context"
	"strings"

	"connectrpc.com/connect"
	"github.com/google/uuid"

	identityv1 "go.ralva.dev/contracts/identity/gen/go/proto/ralvarezdev/identity/v1"
)

// patPrefixLen is how much of a token the list shows.
const patPrefixLen = 12

// patRecord is a personal access token the fake issued.
type patRecord struct {
	id, userID, name, raw string
}

// The methods below are the account administration the application's admin
// routes drive. A new account gets a UUIDv7 id, the password it was created
// with and no roles, like an account the real service creates.

func (a accessService) CreateUser(
	_ context.Context, req *connect.Request[identityv1.CreateUserRequest],
) (*connect.Response[identityv1.CreateUserResponse], error) {
	a.s.count("CreateUser")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	if _, taken := a.s.byEmail(req.Msg.GetEmail()); taken {
		return nil, rpcError(connect.CodeAlreadyExists, nil)
	}
	id, err := uuid.NewV7()
	if err != nil {
		return nil, rpcError(connect.CodeInternal, err)
	}
	acct := Account{
		ID: id.String(), Email: req.Msg.GetEmail(), Name: req.Msg.GetName(),
		Roles: nil, Password: req.Msg.GetPassword(), Suspended: false,
	}
	a.s.AddAccount(acct)

	return connect.NewResponse(&identityv1.CreateUserResponse{User: acct.proto()}), nil
}

func (a accessService) GetUsersByIDs(
	_ context.Context, req *connect.Request[identityv1.GetUsersByIDsRequest],
) (*connect.Response[identityv1.GetUsersByIDsResponse], error) {
	a.s.count("GetUsersByIDs")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	if len(req.Msg.GetIds()) == 0 {
		// The real service rejects an empty request; so does the fake.
		return nil, rpcError(connect.CodeInvalidArgument, nil)
	}
	users := make([]*identityv1.User, 0, len(req.Msg.GetIds()))
	for _, id := range req.Msg.GetIds() {
		if acct, ok := a.s.byID(id); ok {
			users = append(users, acct.proto())
		}
	}

	return connect.NewResponse(&identityv1.GetUsersByIDsResponse{Users: users}), nil
}

func (a accessService) EnsureAdmin(
	_ context.Context, req *connect.Request[identityv1.EnsureAdminRequest],
) (*connect.Response[identityv1.EnsureAdminResponse], error) {
	a.s.count("EnsureAdmin")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}

	return connect.NewResponse(&identityv1.EnsureAdminResponse{}), nil
}

func (a accessService) GrantMembership(
	_ context.Context, req *connect.Request[identityv1.GrantMembershipRequest],
) (*connect.Response[identityv1.GrantMembershipResponse], error) {
	a.s.count("GrantMembership")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}

	return connect.NewResponse(&identityv1.GrantMembershipResponse{
		Status: identityv1.MembershipStatus_MEMBERSHIP_STATUS_ACTIVE,
	}), nil
}

func (a accessService) SetUserStatus(
	_ context.Context, req *connect.Request[identityv1.SetUserStatusRequest],
) (*connect.Response[identityv1.SetUserStatusResponse], error) {
	a.s.count("SetUserStatus")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	acct, ok := a.s.byID(req.Msg.GetUserId())
	if !ok {
		return nil, rpcError(connect.CodeNotFound, nil)
	}
	acct.Suspended = req.Msg.GetStatus() == identityv1.UserStatus_USER_STATUS_SUSPENDED
	a.s.AddAccount(acct)

	return connect.NewResponse(&identityv1.SetUserStatusResponse{}), nil
}

func (a accessService) DeleteUser(
	_ context.Context, req *connect.Request[identityv1.DeleteUserRequest],
) (*connect.Response[identityv1.DeleteUserResponse], error) {
	a.s.count("DeleteUser")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	a.s.mu.Lock()
	_, ok := a.s.accounts[req.Msg.GetUserId()]
	delete(a.s.accounts, req.Msg.GetUserId())
	a.s.mu.Unlock()
	if !ok {
		return nil, rpcError(connect.CodeNotFound, nil)
	}

	return connect.NewResponse(&identityv1.DeleteUserResponse{}), nil
}

func (a accountService) UpdateUserName(
	_ context.Context, req *connect.Request[identityv1.UpdateUserNameRequest],
) (*connect.Response[identityv1.UpdateUserNameResponse], error) {
	a.s.count("UpdateUserName")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	acct, ok := a.s.byID(req.Msg.GetId())
	if !ok {
		return nil, rpcError(connect.CodeNotFound, nil)
	}
	acct.Name = req.Msg.GetName()
	a.s.AddAccount(acct)

	return connect.NewResponse(&identityv1.UpdateUserNameResponse{}), nil
}

func (p patService) CreatePAT(
	_ context.Context, req *connect.Request[identityv1.CreatePATRequest],
) (*connect.Response[identityv1.CreatePATResponse], error) {
	p.s.count("CreatePAT")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return nil, rpcError(connect.CodeInternal, err)
	}
	raw := "pat_" + strings.ReplaceAll(id.String(), "-", "")
	rec := patRecord{id: id.String(), userID: req.Msg.GetUserId(), name: req.Msg.GetName(), raw: raw}
	p.s.mu.Lock()
	p.s.pats[raw] = rec.userID
	p.s.patRecords[rec.id] = rec
	p.s.mu.Unlock()

	return connect.NewResponse(&identityv1.CreatePATResponse{Token: rec.proto(), RawToken: raw}), nil
}

func (p patService) ListPATs(
	_ context.Context, req *connect.Request[identityv1.ListPATsRequest],
) (*connect.Response[identityv1.ListPATsResponse], error) {
	p.s.count("ListPATs")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	tokens := []*identityv1.PersonalAccessToken{}
	for _, rec := range p.s.patRecords {
		if rec.userID == req.Msg.GetUserId() {
			tokens = append(tokens, rec.proto())
		}
	}

	return connect.NewResponse(&identityv1.ListPATsResponse{Tokens: tokens}), nil
}

func (p patService) RevokePAT(
	_ context.Context, req *connect.Request[identityv1.RevokePATRequest],
) (*connect.Response[identityv1.RevokePATResponse], error) {
	p.s.count("RevokePAT")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	p.s.mu.Lock()
	defer p.s.mu.Unlock()
	rec, ok := p.s.patRecords[req.Msg.GetId()]
	if !ok || rec.userID != req.Msg.GetUserId() {
		// Another account's token is as absent as an unknown one.
		return nil, rpcError(connect.CodeNotFound, nil)
	}
	delete(p.s.pats, rec.raw)
	delete(p.s.patRecords, rec.id)

	return connect.NewResponse(&identityv1.RevokePATResponse{}), nil
}

func (r patRecord) proto() *identityv1.PersonalAccessToken {
	prefix := r.raw
	if len(prefix) > patPrefixLen {
		prefix = prefix[:patPrefixLen]
	}

	return &identityv1.PersonalAccessToken{Id: r.id, UserId: r.userID, Name: r.name, TokenPrefix: prefix}
}

func (a authService) ChangePassword(
	_ context.Context, req *connect.Request[identityv1.ChangePasswordRequest],
) (*connect.Response[identityv1.ChangePasswordResponse], error) {
	a.s.count("ChangePassword")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	acct, ok := a.s.byID(req.Msg.GetUserId())
	if !ok || acct.password() != req.Msg.GetCurrentPassword() {
		return nil, rpcError(connect.CodeUnauthenticated, nil)
	}
	acct.Password = req.Msg.GetNewPassword()
	a.s.AddAccount(acct)
	a.s.endSessions(acct.ID, req.Msg.GetCurrentRefreshToken())

	return connect.NewResponse(&identityv1.ChangePasswordResponse{}), nil
}

func (a authService) LogoutAll(
	_ context.Context, req *connect.Request[identityv1.LogoutAllRequest],
) (*connect.Response[identityv1.LogoutAllResponse], error) {
	a.s.count("LogoutAll")
	if err := authorized(req.Header()); err != nil {
		return nil, err
	}
	a.s.endSessions(req.Msg.GetUserId(), "")

	return connect.NewResponse(&identityv1.LogoutAllResponse{}), nil
}

// endSessions drops the user's refresh tokens, except keep when set.
func (s *Server) endSessions(userID, keep string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for token, owner := range s.refresh {
		if owner == userID && token != keep {
			delete(s.refresh, token)
		}
	}
}
