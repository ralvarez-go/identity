// Package scope carries the pool and application a call acts within, on the
// context, so one set of stores serves several applications without every
// method growing a parameter.
//
// A call with no scope acts in the default pool and the default application,
// which is exactly what the library did before pools and applications existed;
// a single-application consumer never sets one. A service hosting several
// applications sets the scope once per request, from the application the
// caller authenticated for:
//
//	ctx = scope.WithApplication(ctx, app.ID, app.Code)
//	ctx = scope.WithPool(ctx, app.PoolID)
//
// The package is a leaf: it imports only the standard library, so any slice or
// adapter may use it.
package scope

import "context"

const (
	// DefaultPoolID is the pool every pre-existing user belongs to.
	DefaultPoolID = "00000000-0000-7000-8000-000000000001"
	// DefaultApplicationID is the application every pre-existing role and
	// permission belongs to.
	DefaultApplicationID = "00000000-0000-7000-8000-000000000002"
)

type (
	poolKey        struct{}
	applicationKey struct{}
)

// application is the scoped application: its id and its code (the token
// audience).
type application struct {
	id   string
	code string
}

// WithPool returns a context whose calls act in the pool. An empty id is
// ignored.
func WithPool(ctx context.Context, poolID string) context.Context {
	if poolID == "" {
		return ctx
	}

	return context.WithValue(ctx, poolKey{}, poolID)
}

// WithApplication returns a context whose calls act for the application with
// the given id and code. An empty id is ignored.
func WithApplication(ctx context.Context, id, code string) context.Context {
	if id == "" {
		return ctx
	}

	return context.WithValue(ctx, applicationKey{}, application{id: id, code: code})
}

// Pool returns the scoped pool id, or DefaultPoolID.
func Pool(ctx context.Context) string {
	if id, ok := ctx.Value(poolKey{}).(string); ok {
		return id
	}

	return DefaultPoolID
}

// ApplicationID returns the scoped application id, or DefaultApplicationID.
func ApplicationID(ctx context.Context) string {
	if app, ok := ctx.Value(applicationKey{}).(application); ok {
		return app.id
	}

	return DefaultApplicationID
}

// ApplicationCode returns the scoped application's code (its token audience),
// or "" when no application is scoped.
func ApplicationCode(ctx context.Context) string {
	if app, ok := ctx.Value(applicationKey{}).(application); ok {
		return app.code
	}

	return ""
}
