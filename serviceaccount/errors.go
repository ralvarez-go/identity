package serviceaccount

import "errors"

var (
	// ErrNotFound is returned when no account matches.
	ErrNotFound = errors.New("serviceaccount: not found")
	// ErrInvalidCredentials is returned for an unknown client id, a wrong
	// secret or a revoked account alike, so a caller cannot tell them apart.
	ErrInvalidCredentials = errors.New("serviceaccount: invalid client credentials")
	// ErrUnknownApplication is returned when creating an account for an
	// application that does not exist.
	ErrUnknownApplication = errors.New("serviceaccount: application not found")
	// ErrNotSupported is returned when the repository does not implement an optional
	// capability the call needs.
	ErrNotSupported = errors.New("serviceaccount: the repository does not support this operation")
	// ErrInvalidName is returned for a blank name.
	ErrInvalidName = errors.New("serviceaccount: name is required")
)
