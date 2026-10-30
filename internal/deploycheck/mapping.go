package deploycheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/ralvarezdev/identity/v2/tenancy"
)

// Errors of the mapping file and check.
var (
	// ErrMappingEmpty is returned for a mapping that declares no host.
	ErrMappingEmpty = errors.New("deploycheck: the mapping declares no host")
	// ErrMappingFormat is returned for a document that is not the mapping format.
	ErrMappingFormat = errors.New("deploycheck: the mapping file is not valid")
	// ErrMappingHost is returned for a host that is blank, not a bare host name,
	// or declared twice.
	ErrMappingHost = errors.New("deploycheck: the mapping names an invalid host")
)

// MappingHost declares what one host serves: the application row the deployment
// expects. The JSON names match identitygin.HostApplication (host, app_id, code,
// pool_id).
type MappingHost struct {
	Host   string `json:"host"`
	AppID  string `json:"app_id"`
	Code   string `json:"code"`
	PoolID string `json:"pool_id"`
}

// Mapping is the host → application declaration a deployment checks before it
// serves: {"hosts": [{"host": ..., "app_id": ..., "code": ..., "pool_id": ...}]}.
type Mapping struct {
	Hosts []MappingHost `json:"hosts"`
}

// ApplicationLookup reads an application row with the platform role.
// *tenancy.Service satisfies it.
type ApplicationLookup interface {
	GetApplicationPlatform(ctx context.Context, id string) (tenancy.Application, error)
}

// ParseMapping reads the mapping file. It is strict: an unknown field, trailing
// content, a blank, malformed or repeated host is an error, so a typo does not
// quietly drop a declaration. Hosts are normalized as the host map does: trimmed,
// lower case, no trailing dot.
func ParseMapping(r io.Reader) (Mapping, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return Mapping{}, fmt.Errorf("%w: read: %w", ErrMappingFormat, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Mapping
	if err = dec.Decode(&m); err != nil {
		return Mapping{}, fmt.Errorf("%w: %w", ErrMappingFormat, err)
	}
	if dec.More() {
		return Mapping{}, fmt.Errorf("%w: content after the document", ErrMappingFormat)
	}

	seen := make(map[string]struct{}, len(m.Hosts))
	for i := range m.Hosts {
		host, err := normalizeHost(m.Hosts[i].Host)
		if err != nil {
			return Mapping{}, err
		}
		if _, dup := seen[host]; dup {
			return Mapping{}, fmt.Errorf("%w: %q is declared twice", ErrMappingHost, host)
		}
		seen[host] = struct{}{}
		m.Hosts[i].Host = host
	}

	return m, nil
}

// normalizeHost applies the host map's normalization and refuses anything that
// is not a bare host name.
func normalizeHost(host string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	switch {
	case h == "":
		return "", fmt.Errorf("%w: a blank host", ErrMappingHost)
	case strings.Contains(h, "://"), strings.ContainsAny(h, "/?#*: "):
		return "", fmt.Errorf(
			"%w: %q is not a bare host name (no scheme, path, port or wildcard)",
			ErrMappingHost,
			host,
		)
	}

	return h, nil
}

// CheckMapping reads each declared application with lookup (the platform role)
// and verifies that it exists, is live, and has the declared id, code and pool.
// Every failing host is reported, joined, each error naming its host.
func CheckMapping(ctx context.Context, lookup ApplicationLookup, m Mapping) error {
	if len(m.Hosts) == 0 {
		return ErrMappingEmpty
	}
	var failures []error
	for _, h := range m.Hosts {
		ref := tenancy.ApplicationRef{ID: h.AppID, Code: h.Code, PoolID: h.PoolID}
		if ref.ID == "" || ref.Code == "" || ref.PoolID == "" {
			failures = append(failures, fmt.Errorf("host %s: %w", h.Host, tenancy.ErrApplicationRefIncomplete))
			continue
		}
		app, err := lookup.GetApplicationPlatform(ctx, h.AppID)
		if err != nil {
			failures = append(failures, fmt.Errorf("host %s: application %s: %w", h.Host, h.AppID, err))
			continue
		}
		if err = app.Verify(ref); err != nil {
			failures = append(failures, fmt.Errorf("host %s: %w", h.Host, err))
		}
	}

	return errors.Join(failures...) //nolint:wrapcheck // each element names its host and wraps its cause
}
