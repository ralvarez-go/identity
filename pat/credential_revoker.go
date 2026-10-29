package pat

import "context"

// CredentialRevoker is the OPTIONAL bulk-revocation capability of a PAT store:
// the operations tenancy.CredentialRevoker needs to cut the tokens an
// application or a pool issued. pat/postgres and pat/memory implement it.
//
// Both calls are idempotent and take the pool and application explicitly, so a
// sweep cannot act on the wrong tenant.
type CredentialRevoker interface {
	// RevokeSharedByPool revokes every pool-scoped PAT of poolID.
	RevokeSharedByPool(ctx context.Context, poolID string) error

	// RevokeUserApplication revokes userID's PATs of poolID that appID
	// accepts: those it issued and those shared while the pool still allows
	// sharing and appID is not isolated.
	RevokeUserApplication(ctx context.Context, poolID, userID, appID string) error
}
