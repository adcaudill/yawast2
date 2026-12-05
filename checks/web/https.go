package web

import (
	"context"
	"net"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(HTTPS{}) }

const (
	ruleNoHTTPSRedirect = "http.https.no-redirect"
	ruleNoHTTPS         = "http.https.missing"
)

// maxPlainHops bounds the plain-HTTP redirects followed looking for HTTPS
// (http://example.com to http://www.example.com to https://...).
const maxPlainHops = 5

// The default ports, which tests replace.
var plainPort, securePort = "80", "443"

// hostPort joins host and port, leaving out a default port.
func hostPort(host, port, def string) string {
	if port == def {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

// HTTPS checks that the site uses HTTPS, and that plain HTTP requests are
// redirected to it. Only the default ports are judged: for a site on
// another port, the other scheme's port is unknown.
//
// The scan target has already followed the site's redirects from http://
// (engine.ResolveTarget), so an https:// target only needs its plain-HTTP
// counterpart requested, and an http:// target means plain HTTP did not
// lead to HTTPS: whether HTTPS is served at all decides which rule applies.
type HTTPS struct{}

func (HTTPS) Meta() engine.Meta {
	return engine.Meta{
		ID:            "http.https",
		Name:          "HTTPS use",
		Description:   "Checks that the site is served over HTTPS, and that plain HTTP requests are redirected to it.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"transport", "deployment"},
		Rules:         []string{ruleNoHTTPSRedirect, ruleNoHTTPS},
	}
}

func (HTTPS) Run(ctx context.Context, env *engine.Env) error {
	t := env.Target
	host := t.Hostname()
	plain := &url.URL{Scheme: "http", Host: hostPort(host, plainPort, "80"), Path: "/"}
	switch t.Scheme {
	case "https":
		if p := t.Port(); p != "" && p != securePort {
			return nil
		}
	case "http":
		if p := t.Port(); p != "" && p != plainPort {
			env.Note("HTTPS use was not judged: the target is on port " + t.Port() + ", so the HTTPS port is unknown")
			return nil
		}
		secure := &url.URL{Scheme: "https", Host: hostPort(host, securePort, "443"), Path: "/"}
		if _, err := env.HTTP.Get(ctx, secure.String()); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			env.Emit(finding.Finding{
				RuleID: ruleNoHTTPS, Confidence: finding.ConfidenceFirm,
				Location: finding.Location{URL: plain.String()},
				Evidence: finding.Evidence{Data: map[string]string{"https_error": err.Error()}},
			})
			return nil
		}
	default:
		return nil
	}
	if ex, hops := servedPlain(ctx, env.HTTP, plain); ex != nil {
		ev := ex.Evidence()
		ev.Data = map[string]string{"status": strconv.Itoa(ex.Response.StatusCode)}
		if len(hops) > 0 {
			ev.Data["redirects"] = strings.Join(hops, " -> ")
		}
		env.Emit(finding.Finding{
			RuleID: ruleNoHTTPSRedirect, Confidence: finding.ConfidenceCertain,
			Location: location(ex), Evidence: ev,
		})
	}
	return ctx.Err()
}

// servedPlain requests u over plain HTTP, following redirects that stay on
// plain HTTP within the site, and returns the response if content (a 2xx
// response) is served without reaching HTTPS, with the redirects followed.
// A refused connection, an error status, a redirect to HTTPS, or a redirect
// to another site returns nil.
func servedPlain(ctx context.Context, c *httpx.Client, u *url.URL) (*httpx.Exchange, []string) {
	var hops []string
	for range maxPlainHops {
		ex, err := c.Get(ctx, u.String())
		if err != nil {
			return nil, nil
		}
		s := ex.Response.StatusCode
		if s >= 200 && s < 300 {
			return ex, hops
		}
		if s < 300 || s >= 400 {
			return nil, nil
		}
		loc, err := u.Parse(ex.Response.Header.Get("Location"))
		if err != nil || loc.Scheme != "http" || !sameSite(loc.Hostname(), u.Hostname()) {
			return nil, nil // to HTTPS (or elsewhere)
		}
		hops = append(hops, loc.String())
		u = loc
	}
	return nil, nil
}

// sameSite reports whether two host names share a registrable domain (or
// are the same address).
func sameSite(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	if net.ParseIP(a) != nil || net.ParseIP(b) != nil {
		return false
	}
	da, errA := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(a))
	db, errB := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(b))
	return errA == nil && errB == nil && da == db
}
