package tenancy

import (
	"fmt"
	"strings"
)

// forbiddenHostChars are what a bare host name cannot contain: a path, query or
// fragment, a port, a wildcard or a space.
const forbiddenHostChars = "/?#*: \t\r\n"

// NormalizeHost returns the form a host is stored and looked up in: trimmed, lower
// case, with no trailing dot. It refuses anything that is not a bare host name (a
// scheme, path, port or wildcard), so the stored value is the same one the host
// map and the CLI compare. A request's Host header with a port is for the caller
// to strip before resolving.
func NormalizeHost(host string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || strings.ContainsAny(h, forbiddenHostChars) || strings.Contains(h, "://") {
		return "", fmt.Errorf("%w: %q", ErrInvalidHost, host)
	}

	return h, nil
}
