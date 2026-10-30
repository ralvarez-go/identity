package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/ralvarezdev/identity/v2/scope"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

// Compile-time check: the adapter is what tenancy.WithCredentialRevoker takes.
var (
	_ tenancy.CredentialRevoker = (*CredentialRevoker)(nil)
	_ tenancy.PoolRevoker       = (*CredentialRevoker)(nil)
)

// CredentialRevocationStore is one store's half of the bulk revocation
// tenancy.CredentialRevoker calls when a pool setting narrows or a membership
// ends. auth/postgres, auth/memory, pat/postgres and pat/memory implement it;
// a deployment that splits the stores wires every half to
// NewCredentialRevoker.
type CredentialRevocationStore interface {
	// RevokeSharedByPool revokes every shared credential of poolID.
	RevokeSharedByPool(ctx context.Context, poolID string) error

	// RevokeUserApplication revokes userID's credentials of poolID that appID
	// accepts.
	RevokeUserApplication(ctx context.Context, poolID, userID, appID string) error
}

// poolRevocationStore is the optional second half of a CredentialRevocationStore: cutting every
// credential of a pool. auth/postgres, auth/memory, pat/postgres and pat/memory implement it.
type poolRevocationStore interface {
	RevokeAllByPool(ctx context.Context, poolID string) error
}

// CredentialRevoker composes the stores that hold a deployment's credentials
// and implements tenancy.CredentialRevoker (L0-8). A store that fails does not
// stop the others: the calls are idempotent, and the joined error tells the
// caller to run the sweep again.
type CredentialRevoker struct {
	parts []CredentialRevocationStore
}

// NewCredentialRevoker returns a revoker over the given stores. A nil store is
// ignored, so a deployment without PATs or without remembered devices wires
// only what it has.
func NewCredentialRevoker(stores ...CredentialRevocationStore) *CredentialRevoker {
	parts := make([]CredentialRevocationStore, 0, len(stores))
	for _, store := range stores {
		if store != nil {
			parts = append(parts, store)
		}
	}

	return &CredentialRevoker{parts: parts}
}

// RevokeShared implements tenancy.CredentialRevoker: every shared credential of
// the pool is revoked.
func (r *CredentialRevoker) RevokeShared(ctx context.Context, poolID string) error {
	// The pool argument is authoritative (it comes from the application row),
	// so the stores see it on the context too: WithRequiredPool and the
	// row-level-security setting then act in the right tenant.
	ctx = scope.WithPool(ctx, poolID)
	var errs []error
	for _, part := range r.parts {
		if err := part.RevokeSharedByPool(ctx, poolID); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return nil
	}

	return fmt.Errorf("identity: revoke shared credentials: %w", errors.Join(errs...))
}

// RevokeUserApplication implements tenancy.CredentialRevoker: userID's
// credentials that appID accepts are revoked.
func (r *CredentialRevoker) RevokeUserApplication(ctx context.Context, poolID, userID, appID string) error {
	ctx = scope.WithPool(ctx, poolID)
	var errs []error
	for _, part := range r.parts {
		if err := part.RevokeUserApplication(ctx, poolID, userID, appID); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return nil
	}

	return fmt.Errorf("identity: revoke user application credentials: %w", errors.Join(errs...))
}

// RevokePool implements tenancy.PoolRevoker: every credential of the pool, shared or not, is
// revoked in each store that can (the others are skipped). It is what suspending a pool calls.
func (r *CredentialRevoker) RevokePool(ctx context.Context, poolID string) error {
	ctx = scope.WithPool(ctx, poolID)
	var errs []error
	for _, part := range r.parts {
		store, ok := part.(poolRevocationStore)
		if !ok {
			continue
		}
		if err := store.RevokeAllByPool(ctx, poolID); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return nil
	}

	return fmt.Errorf("identity: revoke pool credentials: %w", errors.Join(errs...))
}
