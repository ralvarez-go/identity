// Package scope carries the pool and application a call acts within, on the
// context, so one set of stores serves several applications without every
// method growing a parameter.
package scope

import (
	"context"
	"errors"
)

const (
	// DefaultPoolID is the pool a call acts in when none is on the context.
	DefaultPoolID = "00000000-0000-7000-8000-000000000001"
	// DefaultApplicationID is the application a call acts in when none is on
	// the context.
	DefaultApplicationID = "00000000-0000-7000-8000-000000000002"
	// DefaultApplicationName is the display name used when the context carries none.
	DefaultApplicationName = "identity"
	// PoolSettingName is the transaction-local database parameter that the
	// row-level-security policies (identity/migrations/rls) read to learn the pool.
	PoolSettingName = "app.pool_id"
	// TenantSettingName is the transaction-local database parameter that the
	// row-level-security policies read to learn the tenant (ADR 0009). Like the pool
	// one, an unset or empty value matches no row: the database fails closed.
	TenantSettingName = "app.tenant_id"
)

// ErrNoPool is returned by a store configured to require a pool when the call's
// context carries none, instead of acting in DefaultPoolID.
var ErrNoPool = errors.New("scope: no pool on the context")

// ErrNoTenant is returned when a call needs a tenant and its context carries none.
var ErrNoTenant = errors.New("scope: no tenant on the context")

// ErrNoApplication is returned by an issuer or a use case configured to require
// an application when the call's context carries none, instead of falling back
// to DefaultApplicationID or to the deployment-wide audience.
var ErrNoApplication = errors.New("scope: no application on the context")

type (
	poolKey        struct{}
	tenantKey      struct{}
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

// HasPool reports whether ctx carries a pool set with WithPool.
func HasPool(ctx context.Context) bool {
	_, ok := ctx.Value(poolKey{}).(string)
	return ok
}

// HasApplication reports whether ctx carries an application set with
// WithApplication. Unlike ApplicationID it never falls back to the default.
func HasApplication(ctx context.Context) bool {
	app, ok := ctx.Value(applicationKey{}).(application)
	return ok && app.id != ""
}

// RequireApplication returns the id and code of the application on ctx, or
// ErrNoApplication when none was set. Unlike ApplicationID it never falls back
// to DefaultApplicationID, so a multi-pool deployment can refuse a call that
// forgot WithApplication.
func RequireApplication(ctx context.Context) (id, code string, err error) {
	app, ok := ctx.Value(applicationKey{}).(application)
	if !ok || app.id == "" {
		return "", "", ErrNoApplication
	}
	return app.id, app.code, nil
}

// RequirePool returns the pool id on ctx, or ErrNoPool when none was set. Unlike
// Pool it never falls back to DefaultPoolID, so a deployment with several pools
// can refuse a call that forgot WithPool.
func RequirePool(ctx context.Context) (string, error) {
	if id, ok := ctx.Value(poolKey{}).(string); ok {
		return id, nil
	}
	return "", ErrNoPool
}

// PoolSetting reports the parameter and value a store sets for a call: the
// context's pool (the default pool when none was set, like Pool). Its shape is
// that of pgkit.Setting, so a store passes it to pgkit.NewContextDB.
func PoolSetting(ctx context.Context) (name, value string, ok bool) {
	return PoolSettingName, Pool(ctx), true
}

// PoolSettingStrict is PoolSetting for a deployment that requires a pool: it
// reports ok=false when the context carries none, so a caller that honors ok
// sets no parameter instead of setting the default pool's. A store that must
// refuse the call altogether checks HasPool (or RequirePool) first.
func PoolSettingStrict(ctx context.Context) (name, value string, ok bool) {
	pool, err := RequirePool(ctx)
	if err != nil {
		return PoolSettingName, "", false
	}
	return PoolSettingName, pool, true
}

// WithTenant returns ctx scoped to tenantID. An empty tenantID leaves ctx unchanged. The edge
// derives the tenant from the pool row it resolved (ADR 0007, ADR 0009): it is never read
// from a token claim or from a value the client supplies.
func WithTenant(ctx context.Context, tenantID string) context.Context {
	if tenantID == "" {
		return ctx
	}
	return context.WithValue(ctx, tenantKey{}, tenantID)
}

// Tenant returns the tenant id on ctx, or "" when there is none. There is deliberately no
// default tenant: a default would let a pool-scoped call with no tenant read every pool of the
// default tenant through the tenant policy, so an absent tenant stays absent.
func Tenant(ctx context.Context) string {
	id, _ := ctx.Value(tenantKey{}).(string)
	return id
}

// HasTenant reports whether ctx carries a tenant.
func HasTenant(ctx context.Context) bool {
	return Tenant(ctx) != ""
}

// RequireTenant returns the tenant id on ctx, or ErrNoTenant when none was set.
func RequireTenant(ctx context.Context) (string, error) {
	if id := Tenant(ctx); id != "" {
		return id, nil
	}
	return "", ErrNoTenant
}

// TenantSetting reports the parameter and value a store sets for a call: the context's tenant.
// It reports ok=false when the context carries none, so a store sets no parameter and the
// database sees it unset. Its shape is that of pgkit.Setting, like PoolSetting.
func TenantSetting(ctx context.Context) (name, value string, ok bool) {
	tenant := Tenant(ctx)
	if tenant == "" {
		return TenantSettingName, "", false
	}
	return TenantSettingName, tenant, true
}
