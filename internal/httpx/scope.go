package httpx

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ErrOutOfScope is returned for requests the scan's URL scope excludes;
// they are never sent.
var ErrOutOfScope = errors.New("outside the scan's URL scope (--include-url, --exclude-url)")

// ErrSignsOut is returned for a request that would end the scan's session
// (Options.SignsOut); it is never sent.
var ErrSignsOut = errors.New("held: it would end the scan's session")

// ErrHarmful is returned for a request that would change the site
// (Options.Harmful); it is never sent.
var ErrHarmful = errors.New("held: it looks like it would change the site (--destructive sends it)")

// Scope limits which URLs on the target's site may be requested: a URL on
// the target's registrable domain must match an Include pattern (when there
// are any) and no Exclude pattern. Other hosts (a certificate authority's
// OCSP responder, for example) are not affected. A pattern is a path prefix
// ("/admin/"), or, with "re:", a regular expression matched against the
// whole URL ("re:/delete\b").
type Scope struct {
	Domain           string
	include, exclude []matcher
}

type matcher struct {
	prefix string
	re     *regexp.Regexp
}

func (m matcher) match(u *url.URL) bool {
	if m.re != nil {
		return m.re.MatchString(u.String())
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	return strings.HasPrefix(p, m.prefix)
}

func parseMatchers(patterns []string) ([]matcher, error) {
	var out []matcher
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		switch {
		case p == "":
		case strings.HasPrefix(p, "re:"):
			re, err := regexp.Compile(p[3:])
			if err != nil {
				return nil, fmt.Errorf("URL pattern %q: %w", p, err)
			}
			out = append(out, matcher{re: re})
		case strings.HasPrefix(p, "/"):
			out = append(out, matcher{prefix: p})
		default:
			return nil, fmt.Errorf("URL pattern %q: give a path starting with / or a re: regular expression", p)
		}
	}
	return out, nil
}

// NewScope builds a scope for the target host's registrable domain. It
// returns nil when there are no patterns.
func NewScope(targetHost string, include, exclude []string) (*Scope, error) {
	in, err := parseMatchers(include)
	if err != nil {
		return nil, err
	}
	ex, err := parseMatchers(exclude)
	if err != nil {
		return nil, err
	}
	if len(in) == 0 && len(ex) == 0 {
		return nil, nil
	}
	domain := strings.ToLower(strings.Trim(targetHost, "[]"))
	if net.ParseIP(domain) == nil {
		if d, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
			domain = d
		}
	}
	return &Scope{Domain: domain, include: in, exclude: ex}, nil
}

// Allows reports whether u may be requested.
func (s *Scope) Allows(u *url.URL) bool {
	if s == nil {
		return true
	}
	host := strings.ToLower(u.Hostname())
	if host != s.Domain && (net.ParseIP(s.Domain) != nil || !strings.HasSuffix(host, "."+s.Domain)) {
		return true
	}
	for _, m := range s.exclude {
		if m.match(u) {
			return false
		}
	}
	if len(s.include) == 0 {
		return true
	}
	for _, m := range s.include {
		if m.match(u) {
			return true
		}
	}
	return false
}

// domain returns the target's host the scope is for, or "" without a
// scope.
func (s *Scope) domain() string {
	if s == nil {
		return ""
	}
	return s.Domain
}
