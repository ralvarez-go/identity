// Package scope carries the pool and application a call acts within, on the
// context, so one set of stores serves several applications without every
// method growing a parameter.
package scope

import "context"

const (
	// DefaultPoolID is the pool a call acts in when none is on the context.
	DefaultPoolID = "00000000-0000-7000-8000-000000000001"
	// DefaultApplicationID is the application a call acts in when none is on
	// the context.
	DefaultApplicationID = "00000000-0000-7000-8000-000000000002"
	// DefaultApplicationName is the display name used when the context carries none.
	DefaultApplicationName = "identity"
)

type (
	poolKey        struct{}
	applicationKey struct{}
)

type application struct {
	id   string
	code string
	name string
}

// WithPool returns ctx scoped to poolID. An empty poolID leaves ctx unchanged.
func WithPool(ctx context.Context, poolID string) context.Context {
	if poolID == "" {
		return ctx
	}
	return context.WithValue(ctx, poolKey{}, poolID)
}

// WithApplication returns ctx scoped to the application with the given id and
// code. An empty id leaves ctx unchanged.
func WithApplication(ctx context.Context, id, code string) context.Context {
	return WithApplicationNamed(ctx, id, code, "")
}

// WithApplicationNamed is WithApplication plus a display name.
func WithApplicationNamed(ctx context.Context, id, code, name string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, applicationKey{}, application{id: id, code: code, name: name})
}

// WithApplicationName sets the display name of the application already on ctx.
// It leaves ctx unchanged when no application is scoped or name is empty.
func WithApplicationName(ctx context.Context, name string) context.Context {
	app, ok := ctx.Value(applicationKey{}).(application)
	if !ok {
		app = application{}
	}
	if name != "" {
		app.name = name
	}
	if app.id == "" {
		// nothing to attach to; store name on a best-effort basis is not
		// possible without an id, so leave ctx unchanged.
		return ctx
	}
	return context.WithValue(ctx, applicationKey{}, app)
}

// Pool returns the pool id on ctx, or DefaultPoolID when none is set.
func Pool(ctx context.Context) string {
	if id, ok := ctx.Value(poolKey{}).(string); ok {
		return id
	}
	return DefaultPoolID
}

// ApplicationID returns the application id on ctx, or DefaultApplicationID when
// none is set.
func ApplicationID(ctx context.Context) string {
	if app, ok := ctx.Value(applicationKey{}).(application); ok && app.id != "" {
		return app.id
	}
	return DefaultApplicationID
}

// ApplicationCode returns the application code on ctx, or "" when none is set.
func ApplicationCode(ctx context.Context) string {
	if app, ok := ctx.Value(applicationKey{}).(application); ok {
		return app.code
	}
	return ""
}

// ApplicationName returns the application display name on ctx, or
// DefaultApplicationName when none is set.
func ApplicationName(ctx context.Context) string {
	if app, ok := ctx.Value(applicationKey{}).(application); ok && app.name != "" {
		return app.name
	}
	return DefaultApplicationName
}
