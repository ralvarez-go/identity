// Package scope carries the pool and application a call acts within, on the
// context, so one set of stores serves several applications without every
// method growing a parameter.
package scope

import "context"

const (
	DefaultPoolID           = "00000000-0000-7000-8000-000000000001"
	DefaultApplicationID    = "00000000-0000-7000-8000-000000000002"
	DefaultApplicationName  = "identity"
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

func WithPool(ctx context.Context, poolID string) context.Context {
	if poolID == "" {
		return ctx
	}
	return context.WithValue(ctx, poolKey{}, poolID)
}

func WithApplication(ctx context.Context, id, code string) context.Context {
	return WithApplicationNamed(ctx, id, code, "")
}

func WithApplicationNamed(ctx context.Context, id, code, name string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, applicationKey{}, application{id: id, code: code, name: name})
}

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

func Pool(ctx context.Context) string {
	if id, ok := ctx.Value(poolKey{}).(string); ok {
		return id
	}
	return DefaultPoolID
}

func ApplicationID(ctx context.Context) string {
	if app, ok := ctx.Value(applicationKey{}).(application); ok && app.id != "" {
		return app.id
	}
	return DefaultApplicationID
}

func ApplicationCode(ctx context.Context) string {
	if app, ok := ctx.Value(applicationKey{}).(application); ok {
		return app.code
	}
	return ""
}

func ApplicationName(ctx context.Context) string {
	if app, ok := ctx.Value(applicationKey{}).(application); ok && app.name != "" {
		return app.name
	}
	return DefaultApplicationName
}
