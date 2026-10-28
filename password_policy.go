package identity

import (
	"context"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/ralvarezdev/identity/v2/auth"
)

// MinIdentityFragmentLen is the shortest piece of an account's email or name
// that the identity check refuses inside a password. Four letters is the point
// where a fragment stops matching ordinary words by accident; a three-letter
// name ("Ana") is deliberately not checked.
const MinIdentityFragmentLen = 4

// WithPasswordPolicy adds extra checks on a new password, after the length
// rules and the identity check: auth/hibp refuses passwords found in data
// breaches, auth/denylist the application's own list. Several are run in order
// and the first error wins (auth.ErrPasswordBreached, auth.ErrPasswordDenied).
// They apply wherever a password is set: Register, ResetPassword,
// ChangePassword, CreateUser and EnsureAdmin. They are not run on login, so an
// existing password keeps working; WithPasswordRecheck is the opt-in that
// checks a stored one in the background and asks for a change. Nil policies are
// ignored, and with none the length rules and the identity check are all there
// is.
func WithPasswordPolicy(policies ...auth.PasswordPolicy) Option {
	return func(c *Config) {
		for _, p := range policies {
			if p != nil {
				c.passwordPolicy = append(c.passwordPolicy, p)
			}
		}
	}
}

// checkNewPassword applies the length rules, the identity check and then the
// configured policies to a password about to be set. An empty email and name
// skip the identity check (the reset path does not know the account before it
// consumes the token; see ResetPassword).
func (a *Service) checkNewPassword(ctx context.Context, plain, emailAddr, name string) error {
	if err := a.authn.ValidatePasswordPolicy(plain); err != nil {
		return fmt.Errorf("password policy: %w", err)
	}

	return a.checkPasswordRules(ctx, plain, emailAddr, name)
}

// checkPasswordRules runs the identity rule and then the configured policies
// against a password. It is the half checkNewPassword and the background
// re-check share; a denial is returned wrapped so the caller classifies it with
// errors.Is, and any other error is an infrastructure failure.
func (a *Service) checkPasswordRules(ctx context.Context, plain, emailAddr, name string) error {
	if err := validatePasswordIdentity(plain, emailAddr, name); err != nil {
		return fmt.Errorf("password policy: %w", err)
	}
	if err := a.cfg.passwordPolicy.CheckPassword(ctx, plain); err != nil {
		return fmt.Errorf("password policy: %w", err)
	}

	return nil
}

// validatePasswordIdentity refuses a password that contains the account's
// email, its local part, its name, or a word of either at least
// MinIdentityFragmentLen characters long. Case is folded; punctuation in the
// identity is a separator, so "Ana.Pérez" is refused by "anaperez" or "PEREZ".
func validatePasswordIdentity(plain, emailAddr, name string) error {
	lower := foldForPasswordMatch(plain)
	for _, fragment := range identityFragments(emailAddr, name) {
		if strings.Contains(lower, fragment) {
			return fmt.Errorf("%w: the password contains your email or name", auth.ErrPasswordDenied)
		}
	}

	return nil
}

// foldForPasswordMatch lower-cases s and strips its accents, so "Pérez" and
// "Perez" are one fragment and a password cannot dodge the check by typing the
// other form.
func foldForPasswordMatch(s string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(strings.ToLower(s)) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		b.WriteRune(r)
	}

	return b.String()
}

// identityFragments returns the folded pieces of an identity a password must
// not contain: the email, its local part, the name and their words.
func identityFragments(emailAddr, name string) []string {
	var fragments []string
	add := func(s string) {
		s = foldForPasswordMatch(strings.TrimSpace(s))
		if utf8.RuneCountInString(s) >= MinIdentityFragmentLen {
			fragments = append(fragments, s)
		}
	}

	add(emailAddr)
	local := emailAddr
	if at := strings.IndexByte(emailAddr, '@'); at > 0 {
		local = emailAddr[:at]
		add(local)
	}
	add(name)
	for _, word := range strings.FieldsFunc(local+" "+name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		add(word)
	}

	return fragments
}
