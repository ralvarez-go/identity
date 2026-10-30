package serviceaccount

import "time"

// ClientIDPrefix prefixed every client id before the pool prefix existed. Accounts
// created now carry "<pool id>.<random>" (FormatClientID); this is the legacy form.
const ClientIDPrefix = "sa_"

// Account is one service account. It never carries the secret or its digest.
type Account struct {
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
	ID         string
	ClientID   string
	Name       string
	// AppID is the application the account acts for; minted tokens carry that
	// application's code as their audience.
	AppID string
}

// Record is Account plus the stored secret digest, for the persistence port
// only.
type Record struct {
	// PreviousUntil, PreviousSecretHash: the secret before the last rotation with overlap,
	// valid until PreviousUntil. Both are unset otherwise.
	PreviousUntil      *time.Time
	LegacyUntil        *time.Time
	SecretHash         string
	PreviousSecretHash string
	// LegacyClientID is the client id the account had before the pool prefix, valid
	// until LegacyUntil. Both are unset otherwise.
	LegacyClientID string
	Account
}

// Page is a keyset-paginated request: ids after After, at most Limit rows.
type Page struct {
	// After is the last id of the previous page; empty starts from the
	// beginning.
	After string
	// Limit is the maximum number of rows; the service clamps it.
	Limit int
}
