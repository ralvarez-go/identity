// Package denylist implements auth.PasswordPolicy with the application's own
// list of passwords it will not accept: the product name, a company word, the
// obvious. It complements auth/hibp, which already knows the commonly leaked
// passwords, so it ships no word list of its own.
package denylist

import (
	"context"
	"strings"

	"github.com/ralvarezdev/identity/v2/auth"
)

// minContains is the shortest substring Contains honors: a shorter one would
// refuse a large share of all passwords.
const minContains = 3

// Config lists what to refuse. Matching ignores case and surrounding spaces.
type Config struct {
	// Words are passwords refused when the whole password equals one.
	Words []string
	// Contains are fragments refused anywhere in the password ("acme", the
	// product name). A fragment shorter than three characters is ignored.
	Contains []string
}

// Policy implements auth.PasswordPolicy.
type Policy struct {
	words    map[string]struct{}
	contains []string
}

// New builds a Policy from cfg.
func New(cfg Config) *Policy {
	p := &Policy{words: make(map[string]struct{}, len(cfg.Words))}
	for _, w := range cfg.Words {
		if w = normalize(w); w != "" {
			p.words[w] = struct{}{}
		}
	}
	for _, frag := range cfg.Contains {
		if frag = normalize(frag); len(frag) >= minContains {
			p.contains = append(p.contains, frag)
		}
	}

	return p
}

// CheckPassword implements auth.PasswordPolicy. It returns
// auth.ErrPasswordDenied for a listed password or one that contains a listed
// fragment.
func (p *Policy) CheckPassword(_ context.Context, plain string) error {
	n := normalize(plain)
	if _, ok := p.words[n]; ok {
		return auth.ErrPasswordDenied
	}
	for _, frag := range p.contains {
		if strings.Contains(n, frag) {
			return auth.ErrPasswordDenied
		}
	}

	return nil
}

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}
