package identity

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"go.ralva.dev/identity/v3/auth"
	"go.ralva.dev/identity/v3/invitation"
	"go.ralva.dev/identity/v3/scope"
	"go.ralva.dev/identity/v3/tokenhash"
	"go.ralva.dev/identity/v3/user"
)

// ErrInvitationsNotConfigured is returned by invitation use cases when
// Config.Invitations was left nil.
var ErrInvitationsNotConfigured = errors.New("app: invitations are not configured")

// MembershipGranter grants application membership to a newly accepted user.
type MembershipGranter interface {
	Grant(ctx context.Context, userID, grantedBy string) error
}

// InviteUserParams configures an invitation created by InviteUser.
type InviteUserParams struct {
	Email     string
	Name      string
	InvitedBy string
	RoleIDs   []string
	// TTL overrides Config.InvitationTTL when positive.
	TTL time.Duration
}

// InviteUser creates a pending invitation for a new user and emails an
// acceptance link. No row is created in users until AcceptInvitation runs.
func (a *Service) InviteUser(ctx context.Context, p InviteUserParams) (invitation.Invitation, error) {
	if a.cfg.Invitations == nil {
		return invitation.Invitation{}, ErrInvitationsNotConfigured
	}

	em, err := user.NewEmail(p.Email)
	if err != nil {
		return invitation.Invitation{}, fmt.Errorf("app: invite user: %w", err)
	}
	canonical := em.String()
	if err := a.allowFlow(ctx, FlowInvite, canonical); err != nil {
		return invitation.Invitation{}, fmt.Errorf("app: invite user: %w", err)
	}

	// Refuse if an account with this email already exists in the pool.
	if _, lookupErr := a.users.GetByEmail(ctx, canonical); lookupErr == nil {
		return invitation.Invitation{}, user.ErrEmailTaken
	} else if !errors.Is(lookupErr, user.ErrNotFound) {
		return invitation.Invitation{}, fmt.Errorf("app: invite user: check existing user: %w", lookupErr)
	}

	roleIDs, err := a.validateInvitationRoles(ctx, p.RoleIDs)
	if err != nil {
		return invitation.Invitation{}, fmt.Errorf("app: invite user: %w", err)
	}

	ttl := p.TTL
	if ttl <= 0 {
		ttl = a.cfg.InvitationTTL
	}
	now := time.Now().UTC()
	rawToken, tokenHash, err := generateInvitationToken()
	if err != nil {
		return invitation.Invitation{}, fmt.Errorf("app: invite user: %w", err)
	}

	var appID string
	if scope.HasApplication(ctx) {
		appID = scope.ApplicationID(ctx)
	}

	var created invitation.Invitation
	err = a.withinTx(ctx, func(ctx context.Context) error {
		// If an earlier invitation for this email is still live in the table
		// but already expired, revoke it so the admin is not blocked forever.
		if existing, getErr := a.cfg.Invitations.GetPendingByEmail(ctx, canonical); getErr == nil {
			if existing.EffectiveStatus(now) == invitation.StatusPending {
				return invitation.ErrAlreadyPending
			}
			if revokeErr := a.cfg.Invitations.Revoke(ctx, existing.ID, now); revokeErr != nil {
				return fmt.Errorf("revoke expired invitation: %w", revokeErr)
			}
		} else if !errors.Is(getErr, invitation.ErrNotFound) {
			return fmt.Errorf("check pending invitation: %w", getErr)
		}

		id, idErr := uuid.NewV7()
		if idErr != nil {
			return fmt.Errorf("generate id: %w", idErr)
		}
		inv, createErr := a.cfg.Invitations.Create(ctx, invitation.CreateParams{
			ID:        id.String(),
			AppID:     appID,
			Email:     canonical,
			Name:      strings.TrimSpace(p.Name),
			TokenHash: tokenHash,
			RoleIDs:   roleIDs,
			InvitedBy: strings.TrimSpace(p.InvitedBy),
			ExpiresAt: now.Add(ttl),
		})
		if createErr != nil {
			return createErr
		}
		created = inv

		return a.appendEvent(ctx, EventUserInvited, inv.ID, eventPayload{
			InvitationID: inv.ID,
			By:           strings.TrimSpace(p.InvitedBy),
		})
	})
	if err != nil {
		if errors.Is(err, invitation.ErrAlreadyPending) {
			return invitation.Invitation{}, err
		}
		return invitation.Invitation{}, fmt.Errorf("app: invite user: %w", err)
	}

	// Send inline so administrators see delivery errors immediately.
	if err := a.sendComposed(ctx, canonical, rawToken, a.invitationBuilder(ctx)); err != nil {
		return created, fmt.Errorf("app: invite user: %w", err)
	}

	return created, nil
}

// ResendInvitation rotates the token on a pending (or expired, unrevoked)
// invitation, extends its expiry, and emails the fresh acceptance link.
func (a *Service) ResendInvitation(ctx context.Context, id string) (invitation.Invitation, error) {
	if a.cfg.Invitations == nil {
		return invitation.Invitation{}, ErrInvitationsNotConfigured
	}

	existing, err := a.cfg.Invitations.GetByID(ctx, id)
	if err != nil {
		return invitation.Invitation{}, fmt.Errorf("app: resend invitation: %w", err)
	}
	if err := a.allowFlow(ctx, FlowInvite, existing.Email); err != nil {
		return invitation.Invitation{}, fmt.Errorf("app: resend invitation: %w", err)
	}
	if existing.AcceptedAt != nil {
		return invitation.Invitation{}, invitation.ErrAlreadyAccepted
	}
	if existing.RevokedAt != nil {
		return invitation.Invitation{}, invitation.ErrRevoked
	}

	rawToken, tokenHash, err := generateInvitationToken()
	if err != nil {
		return invitation.Invitation{}, fmt.Errorf("app: resend invitation: %w", err)
	}
	updated, err := a.cfg.Invitations.RefreshToken(ctx, invitation.RefreshTokenParams{
		ID:        id,
		TokenHash: tokenHash,
		ExpiresAt: time.Now().UTC().Add(a.cfg.InvitationTTL),
	})
	if err != nil {
		return invitation.Invitation{}, fmt.Errorf("app: resend invitation: %w", err)
	}

	if err := a.sendComposed(ctx, updated.Email, rawToken, a.invitationBuilder(ctx)); err != nil {
		return updated, fmt.Errorf("app: resend invitation: %w", err)
	}

	return updated, nil
}

// ListInvitations returns invitations in the scoped pool and application,
// newest first.
func (a *Service) ListInvitations(
	ctx context.Context, filter invitation.ListFilter, limit int,
) ([]invitation.Invitation, error) {
	if a.cfg.Invitations == nil {
		return nil, ErrInvitationsNotConfigured
	}

	items, err := a.cfg.Invitations.List(ctx, filter, a.clampUserLimit(limit), time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("app: list invitations: %w", err)
	}

	return items, nil
}

// RevokeInvitation cancels an unaccepted invitation.
func (a *Service) RevokeInvitation(ctx context.Context, id string) error {
	if a.cfg.Invitations == nil {
		return ErrInvitationsNotConfigured
	}

	err := a.withinTx(ctx, func(ctx context.Context) error {
		if revokeErr := a.cfg.Invitations.Revoke(ctx, id, time.Now().UTC()); revokeErr != nil {
			return revokeErr
		}

		return a.appendEvent(ctx, EventInvitationRevoked, id, eventPayload{InvitationID: id})
	})
	if err != nil {
		return fmt.Errorf("app: revoke invitation: %w", err)
	}

	return nil
}

// AcceptInvitation validates the raw invitation token and password policy
// BEFORE consuming the invitation (so a weak password never burns the link),
// then atomically creates a verified user, marks the invitation accepted,
// grants app membership (when configured), and assigns pre-assigned roles.
func (a *Service) AcceptInvitation(ctx context.Context, rawToken, newPassword string) (user.User, error) {
	if a.cfg.Invitations == nil {
		return user.User{}, ErrInvitationsNotConfigured
	}
	if strings.TrimSpace(rawToken) == "" {
		return user.User{}, invitation.ErrNotFound
	}
	hashKey := tokenhash.Sum(rawToken)
	if err := a.allowFlow(ctx, FlowAcceptInvite, hashKey[:min(16, len(hashKey))]); err != nil {
		return user.User{}, fmt.Errorf("app: accept invitation: %w", err)
	}
	if err := a.checkNewPassword(ctx, newPassword, "", ""); err != nil {
		return user.User{}, fmt.Errorf("app: accept invitation: validate password: %w", err)
	}

	inv, err := a.cfg.Invitations.GetByTokenHash(ctx, hashKey)
	if err != nil {
		return user.User{}, fmt.Errorf("app: accept invitation: %w", err)
	}
	now := time.Now().UTC()
	if err := inv.Check(now); err != nil {
		return user.User{}, fmt.Errorf("app: accept invitation: %w", err)
	}

	// Check password identity rule BEFORE consuming the token so a user who
	// picks a password containing their name or email can simply try again.
	if err := validatePasswordIdentity(newPassword, inv.Email, inv.Name); err != nil {
		return user.User{}, fmt.Errorf("app: accept invitation: validate password: %w", err)
	}

	em, err := user.NewEmail(inv.Email)
	if err != nil {
		return user.User{}, fmt.Errorf("app: accept invitation: invalid email: %w", err)
	}
	hash, err := a.authn.HashPassword(newPassword)
	if err != nil {
		return user.User{}, fmt.Errorf("app: accept invitation: hash password: %w", err)
	}

	var u user.User
	err = a.withinTx(ctx, func(ctx context.Context) error {
		created, createErr := a.users.Create(ctx, em, hash, inv.Name)
		if createErr != nil {
			return fmt.Errorf("create user: %w", createErr)
		}
		if err := a.users.MarkVerified(ctx, created.ID); err != nil {
			return fmt.Errorf("mark verified: %w", err)
		}
		if err := a.cfg.Invitations.MarkAccepted(ctx, inv.ID, created.ID, now); err != nil {
			return err
		}

		grantedBy := inv.InvitedBy
		if grantedBy == "" {
			grantedBy = created.ID
		}
		if a.cfg.MembershipGranter != nil {
			if err := a.cfg.MembershipGranter.Grant(ctx, created.ID, grantedBy); err != nil {
				return fmt.Errorf("grant membership: %w", err)
			}
		}
		for _, roleID := range inv.RoleIDs {
			if err := a.uroles.AssignRoleToUser(ctx, created.ID, roleID, grantedBy); err != nil {
				return fmt.Errorf("assign role %s: %w", roleID, err)
			}
		}
		if err := a.appendEvent(ctx, EventUserRegistered, created.ID, eventPayload{UserID: created.ID}); err != nil {
			return err
		}
		if err := a.appendEvent(ctx, EventInvitationAccepted, inv.ID, eventPayload{
			InvitationID: inv.ID,
			UserID:       created.ID,
		}); err != nil {
			return err
		}
		created.Status = user.StatusActive
		u = created

		return nil
	})
	if err != nil {
		return user.User{}, fmt.Errorf("app: accept invitation: %w", err)
	}
	runAfter(ctx, a.logger(), "register", a.cfg.hooks.afterRegister,
		RegisterEvent{UserID: u.ID, Email: inv.Email, Name: inv.Name})

	return u, nil
}

func (a *Service) validateInvitationRoles(ctx context.Context, raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	out := make([]string, 0, len(raw))
	for _, id := range raw {
		trimmed := strings.TrimSpace(id)
		if _, err := uuid.Parse(trimmed); err != nil {
			return nil, invitation.ErrInvalidRoleID
		}
		if slices.Contains(out, trimmed) {
			continue
		}
		if _, err := a.roles.GetRoleByID(ctx, trimmed); err != nil {
			if errors.Is(err, auth.ErrRoleNotFound) {
				return nil, auth.ErrRoleNotFound
			}
			return nil, fmt.Errorf("lookup role %s: %w", trimmed, err)
		}
		out = append(out, trimmed)
	}

	return out, nil
}

const invitationTokenBytes = 32

func generateInvitationToken() (raw, hash string, err error) {
	buf := make([]byte, invitationTokenBytes)
	if _, err = rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate invitation token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)

	return raw, tokenhash.Sum(raw), nil
}
