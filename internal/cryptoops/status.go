// Package cryptoops reads and moves the cryptographic data of a deployment over
// database/sql, across every pool: what the "identity crypto" commands run.
package cryptoops

import (
	"context"
	"database/sql"
	_ "embed" // embeds the status query
	"errors"
	"fmt"
)

// The kinds of sealed values, and the labels the status query gives them.
const (
	// KindTOTPSecret is users.totp_secret.
	KindTOTPSecret = "totp-secret"
	// KindOAuthTokens is accounts.sealed_tokens.
	KindOAuthTokens = "oauth-tokens" //nolint:gosec // column kind label, not a credential
	// SchemePlain is a value stored unsealed.
	SchemePlain = "plain"
	// SchemeGCM is AES-GCM with no additional data.
	SchemeGCM = "gcm"
	// SchemeGCMBound is AES-GCM bound to the owner.
	SchemeGCMBound = "gcm-aad"
	// SchemeUnknown is a value of no scheme this release reads.
	SchemeUnknown = "unknown"
)

// rowSecurityQuery reports whether row-level security filters any table the
// commands read for the connected role.
const rowSecurityQuery = `SELECT bool_or(row_security_active(t::regclass))
  FROM unnest(ARRAY['users', 'accounts', 'access_tokens', 'refresh_tokens', 'one_time_tokens',
                    'trusted_devices', 'personal_access_tokens', 'service_accounts', 'backup_codes']) AS t`

// ErrRowsHidden is returned for a database role that row-level security applies
// to: its counts would miss rows, and a missed row is a key removed too early.
var ErrRowsHidden = errors.New(
	"row-level security applies to this role: use a superuser or a role with BYPASSRLS",
)

//go:embed status.sql
var statusQuery string

// Count is how many values of one kind a pool holds on one scheme and key
// version.
type Count struct {
	// Kind is what the values are.
	Kind string `json:"kind"`
	// Pool is the pool id.
	Pool string `json:"pool_id"`
	// Scheme labels how they are protected.
	Scheme string `json:"scheme"`
	// KeyVersion is the key version the values name, 0 when they name none.
	KeyVersion int `json:"key_version"`
	// Values is how many there are.
	Values int64 `json:"count"`
}

// Status counts the stored values of every pool by kind, scheme and key version.
func Status(ctx context.Context, db *sql.DB) ([]Count, error) {
	if err := requireEveryRow(ctx, db); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, statusQuery)
	if err != nil {
		return nil, fmt.Errorf("count stored values: %w", err)
	}
	defer func() { _ = rows.Close() }()

	counts := []Count{}
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Kind, &c.Pool, &c.Scheme, &c.KeyVersion, &c.Values); err != nil {
			return nil, fmt.Errorf("scan a count: %w", err)
		}
		counts = append(counts, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the counts: %w", err)
	}

	return counts, nil
}

// requireEveryRow refuses a connection that row-level security filters.
func requireEveryRow(ctx context.Context, db *sql.DB) error {
	var filtered bool
	if err := db.QueryRowContext(ctx, rowSecurityQuery).Scan(&filtered); err != nil {
		return fmt.Errorf("check row-level security: %w", err)
	}
	if filtered {
		return ErrRowsHidden
	}

	return nil
}
