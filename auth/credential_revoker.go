package auth

import "context"

// CredentialRevoker is the OPTIONAL bulk-revocation capability of an auth
// store: the operations tenancy.CredentialRevoker needs to cut every
// credential an application or a pool issued. A store that holds the access,
// refresh, one-time-token and trusted-device rows implements it in one place;
// a deployment that splits the stores wires each half to the root adapter
// (identity.NewCredentialRevoker).
//
// Both calls are idempotent and scoped by the pool and application arguments,
// never by the context alone: the tenancy use case knows the pool and the
// application, and a revocation that runs in the wrong tenant is either a
// no-op or a cross-tenant write.
type CredentialRevoker interface {
	// RevokeSharedByPool revokes every shared credential of poolID: access
	// tokens and refresh tokens are revoked, one-time tokens are stamped used,
	// and remembered devices expire immediately.
	RevokeSharedByPool(ctx context.Context, poolID string) error

	// RevokeUserApplication revokes userID's credentials of poolID that the
	// application accepts: those issued by appID and those shared while the
	// pool still allows sharing and appID is not isolated.
	RevokeUserApplication(ctx context.Context, poolID, userID, appID string) error
}
