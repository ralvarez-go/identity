// Package hibp implements auth.PasswordPolicy against the Have I Been Pwned
// Pwned Passwords range API. Only the first five characters of the password's
// SHA-1 leave the process (k-anonymity); the comparison with the rest happens
// here, so neither the password nor its full hash is ever sent.
package hibp

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // HIBP k-anonymity range API mandates SHA-1
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.ralva.dev/identity/v3/auth"
)

const (
	// DefaultBaseURL is the public range endpoint.
	DefaultBaseURL = "https://api.pwnedpasswords.com/range/"
	// DefaultTimeout bounds one lookup when Config.Client is nil.
	DefaultTimeout = 2 * time.Second
	// DefaultMinCount is how many times a password must appear to be refused.
	DefaultMinCount = 1

	prefixLen    = 5
	maxBodyBytes = 4 << 20
)

// ErrConfig is returned, wrapped, by New for an unusable configuration.
var ErrConfig = errors.New("hibp: invalid config")

// Config configures a Checker. The zero value works against the public API.
type Config struct {
	// Client sends the requests. Nil means a client with DefaultTimeout; pass
	// your own to set a proxy, transport or timeout.
	Client *http.Client
	// Logger receives the warning for an unreachable API; nil means
	// slog.Default().
	Logger *slog.Logger
	// BaseURL is the range endpoint, ending in "/": the public one by default,
	// or a mirror you host. The five-character prefix is appended to it.
	BaseURL string
	// MinCount is how many times a password must appear in the breach corpus to
	// be refused. Zero means DefaultMinCount; raise it to refuse only passwords
	// seen often.
	MinCount int
	// FailClosed makes an unreachable or failing API an error
	// (auth.ErrUnavailable) instead of letting the password through. The
	// default fails open: a third party's outage must not stop people from
	// signing up, and the length rules and any other policy still apply.
	FailClosed bool
}

// Checker implements auth.PasswordPolicy.
type Checker struct {
	client     *http.Client
	logger     *slog.Logger
	baseURL    string
	minCount   int
	failClosed bool
}

// New builds a Checker. It fails with ErrConfig for a BaseURL that is not an
// absolute http(s) URL or a negative MinCount.
func New(cfg Config) (*Checker, error) {
	base := cfg.BaseURL
	if base == "" {
		base = DefaultBaseURL
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("%w: BaseURL %q is not an http(s) URL", ErrConfig, base)
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	if cfg.MinCount < 0 {
		return nil, fmt.Errorf("%w: MinCount is negative", ErrConfig)
	}
	c := &Checker{
		client: cfg.Client, logger: cfg.Logger, baseURL: base,
		minCount: cfg.MinCount, failClosed: cfg.FailClosed,
	}
	if c.client == nil {
		c.client = &http.Client{Timeout: DefaultTimeout}
	}
	if c.logger == nil {
		c.logger = slog.Default()
	}
	if c.minCount == 0 {
		c.minCount = DefaultMinCount
	}

	return c, nil
}

// CheckPassword implements auth.PasswordPolicy. It returns
// auth.ErrPasswordBreached when the password appears at least MinCount times in
// the corpus. When the API cannot be asked it lets the password through and
// logs a warning, or returns auth.ErrUnavailable under FailClosed.
func (c *Checker) CheckPassword(ctx context.Context, plain string) error {
	prefix, suffix := split(plain)

	count, err := c.lookup(ctx, prefix, suffix)
	if err != nil {
		if c.failClosed {
			return fmt.Errorf("%w: hibp: %w", auth.ErrUnavailable, err)
		}
		c.logger.WarnContext(ctx, "identity: password breach check unavailable, accepting the password", "error", err)

		return nil
	}
	if count >= c.minCount {
		return auth.ErrPasswordBreached
	}

	return nil
}

// split returns the first five characters of the upper-case SHA-1 of plain and
// the rest. The Pwned Passwords protocol is defined over SHA-1; no security rests
// on it here.
func split(plain string) (prefix, suffix string) {
	sum := sha1.Sum([]byte(plain)) //nolint:gosec // see above
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))

	return digest[:prefixLen], digest[prefixLen:]
}

// lookup asks the range endpoint for prefix and returns how many times suffix
// appears.
func (c *Checker) lookup(ctx context.Context, prefix, suffix string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+prefix, http.NoBody)
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	// Padding makes every response about the same size, so its length does not
	// narrow down the hash.
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "identity-hibp")

	resp, err := c.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("status %d", resp.StatusCode)
	}

	return scan(io.LimitReader(resp.Body, maxBodyBytes), suffix)
}

// scan finds suffix in "SUFFIX:COUNT" lines. Padding lines have a count of zero.
func scan(r io.Reader, suffix string) (int, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		got, countText, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(got, suffix) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(countText))
		if err != nil {
			return 0, fmt.Errorf("parse count: %w", err)
		}

		return n, nil
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("read response: %w", err)
	}

	return 0, nil
}
