package gin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"go.ralva.dev/identity/v3/scope"
)

// msgUnknownHost answers a host the deployment does not serve.
const msgUnknownHost = "unknown host"

// ErrHostMap is returned, wrapped, by NewHostMap and NewHostMapFromSource for a
// map that cannot serve.
var ErrHostMap = errors.New("identitygin: invalid host map")

// HostApplication is one application a deployment serves at a host.
//
// The application is the anchor: its id names the row in tenancy and its pool is
// the data boundary every identity call acts in. Both come from that one row,
// never from separate settings, so a typo cannot serve an application under
// another pool. The code is the token audience.
type HostApplication struct {
	// Host is the authority the deployment answers on: a bare host name, lower
	// case, with no scheme, path or port.
	Host string
	// AppID is the application's id in tenancy (applications.id).
	AppID string
	// Code is the application's code, which the access tokens carry as their
	// audience.
	Code string
	// Pool is the pool the application belongs to (applications.pool_id).
	Pool string
}

// HostMap is the host → application map a deployment serves. Build it with
// NewHostMap or NewHostMapFromSource. The zero value declares nothing, and its
// middleware refuses every request: an unknown host never falls back to the
// default pool.
type HostMap struct {
	byHost map[string]HostApplication
}

// ApplicationIdentity is the part of an applications row the host map needs.
// It is what an ApplicationSource resolves for one application id.
type ApplicationIdentity struct {
	ID   string
	Code string
	Pool string
}

// ApplicationSource resolves the application a host serves. The consumer
// supplies the implementation; identitygin ships StaticApplicationSource (S1)
// and documents the boot-time and self-lookup variants.
type ApplicationSource interface {
	// Lookup returns the application for appID, or an error when the application
	// does not exist, is not live, or cannot be read.
	Lookup(ctx context.Context, appID string) (ApplicationIdentity, error)
}

// HostRef is one host and the application id it must serve. Code and pool come
// from the application source, never from this value.
type HostRef struct {
	Host  string
	AppID string
}

// StaticApplicationSource is the S1 source: the application id → code/pool map
// comes from the deployment configuration. It never reads a database.
type StaticApplicationSource map[string]ApplicationIdentity

// NewHostMap validates applications and returns the map they form.
//
// Every entry must name its host, application, code and pool; hosts must be
// unique once normalized (lower case, no trailing dot, no scheme, path or port
// other than the default 80/443); and the map must not be empty. A deployment
// with no host application is a configuration error, not a default.
func NewHostMap(applications ...HostApplication) (HostMap, error) {
	if len(applications) == 0 {
		return HostMap{}, fmt.Errorf("%w: no host applications", ErrHostMap)
	}
	byHost := make(map[string]HostApplication, len(applications))
	for _, application := range applications {
		host, err := normalizeHost(application.Host)
		if err != nil {
			return HostMap{}, fmt.Errorf("%w: %w", ErrHostMap, err)
		}
		if application.AppID == "" || application.Code == "" || application.Pool == "" {
			return HostMap{}, fmt.Errorf(
				"%w: %q: the application id, its code and its pool are required",
				ErrHostMap,
				application.Host,
			)
		}
		if _, duplicate := byHost[host]; duplicate {
			return HostMap{}, fmt.Errorf("%w: duplicate host %q", ErrHostMap, host)
		}
		application.Host = host
		byHost[host] = application
	}

	return HostMap{byHost: byHost}, nil
}

// NewHostMapFromSource builds the host → application map from a set of host and
// application-id declarations, resolving the code and pool through source. It
// is the builder for a source that reads the application (S2/S3) or for the
// static source (S1).
//
// The resolved id must equal the declared app id, and the resolved code and pool
// must be non-empty; otherwise the map is refused. The host rules and duplicate
// detection are those of NewHostMap.
func NewHostMapFromSource(
	ctx context.Context, source ApplicationSource, refs ...HostRef,
) (HostMap, error) {
	if source == nil {
		return HostMap{}, fmt.Errorf("%w: no application source", ErrHostMap)
	}
	if len(refs) == 0 {
		return HostMap{}, fmt.Errorf("%w: no host applications", ErrHostMap)
	}
	applications := make([]HostApplication, 0, len(refs))
	for _, ref := range refs {
		if ref.AppID == "" {
			return HostMap{}, fmt.Errorf("%w: host %q has no application id", ErrHostMap, ref.Host)
		}
		identity, err := source.Lookup(ctx, ref.AppID)
		if err != nil {
			return HostMap{}, fmt.Errorf("%w: host %q: %w", ErrHostMap, ref.Host, err)
		}
		if identity.ID != ref.AppID {
			return HostMap{}, fmt.Errorf(
				"%w: host %q: source returned application %q, want %q",
				ErrHostMap,
				ref.Host,
				identity.ID,
				ref.AppID,
			)
		}
		applications = append(applications, HostApplication{
			Host: ref.Host, AppID: identity.ID, Code: identity.Code, Pool: identity.Pool,
		})
	}

	return NewHostMap(applications...)
}

// NewStaticApplicationSource validates identities and returns the static source.
// Every identity needs its id, code and pool, and an id may appear only once.
func NewStaticApplicationSource(identities ...ApplicationIdentity) (StaticApplicationSource, error) {
	source := make(StaticApplicationSource, len(identities))
	for _, identity := range identities {
		if identity.ID == "" || identity.Code == "" || identity.Pool == "" {
			return nil, fmt.Errorf(
				"%w: application %q: the id, code and pool are required",
				ErrHostMap,
				identity.ID,
			)
		}
		if _, duplicate := source[identity.ID]; duplicate {
			return nil, fmt.Errorf("%w: duplicate application %q", ErrHostMap, identity.ID)
		}
		source[identity.ID] = identity
	}

	return source, nil
}

// Lookup implements ApplicationSource.
func (s StaticApplicationSource) Lookup(_ context.Context, appID string) (ApplicationIdentity, error) {
	identity, ok := s[appID]
	if !ok {
		return ApplicationIdentity{}, fmt.Errorf("%w: application %q is not configured", ErrHostMap, appID)
	}

	return identity, nil
}

// Lookup returns the application declared for host.
func (m HostMap) Lookup(host string) (HostApplication, bool) {
	normalized, err := normalizeHost(host)
	if err != nil {
		return HostApplication{}, false
	}
	application, ok := m.byHost[normalized]

	return application, ok
}

// Middleware scopes every request to the application and pool its host serves:
// it puts both on the request context (scope.WithApplication and scope.WithPool)
// before the handler and RequireAuth run, so every identity call — login by
// email, refresh, magic link, passkey and the personal access token path —
// resolves the user inside the right pool and application.
//
// A host the deployment does not declare is answered 404 and the handler does not
// run. Mount it on the whole engine; an unmapped host must never reach a route
// with the default pool.
func (m HostMap) Middleware(opts ...Option) gin.HandlerFunc {
	return func(c *gin.Context) {
		application, ok := m.Lookup(c.Request.Host)
		if !ok {
			cfg := newConfig(opts)
			cfg.respond(c, http.StatusNotFound, msgUnknownHost)

			return
		}
		ctx := scope.WithPool(c.Request.Context(), application.Pool)
		c.Request = c.Request.WithContext(
			scope.WithApplication(ctx, application.AppID, application.Code),
		)
		c.Next()
	}
}

// normalizeHost lower-cases a host, drops a trailing dot and the default ports,
// and refuses anything that is not a bare host name.
func normalizeHost(host string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	switch {
	case h == "":
		return "", fmt.Errorf("%w: empty host", ErrHostMap)
	case strings.Contains(h, "://"), strings.ContainsAny(h, "/?#*"):
		return "", fmt.Errorf("%w: %q is not a bare host name", ErrHostMap, host)
	}
	if name, port, err := net.SplitHostPort(h); err == nil {
		if port != "80" && port != "443" {
			return "", fmt.Errorf("%w: %q carries a port", ErrHostMap, host)
		}

		return name, nil
	}

	return h, nil
}
