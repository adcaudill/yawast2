package engine

import (
	"context"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/httpx"
)

// TargetRedirect records how the scan target was resolved: the redirects
// followed from the target as given, an HTTPS fallback, or a redirect to
// another site that was not followed.
type TargetRedirect struct {
	From     string
	Hops     []string // URLs followed, in order
	Fallback bool     // the http:// target did not answer; https:// did
	Offsite  string   // a redirect to another site, not followed
}

// maxTargetHops bounds the redirects followed.
const maxTargetHops = 5

func registrableDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}

// ResolveTarget follows the target's redirects to the URL the site is
// actually served from, as browsers would: from http:// to https://, and
// between www and the bare domain, as long as each hop stays on the same
// registrable domain. Redirects that only change the path (to a login page,
// a language prefix) are not followed: the target's origin is what matters.
// When an http:// target refuses connections, https:// is tried. It returns
// the target to scan and what happened (nil when nothing did).
func ResolveTarget(ctx context.Context, c *httpx.Client, target *url.URL) (*url.URL, *TargetRedirect) {
	rec := &TargetRedirect{From: target.String()}
	cur := target
	for range maxTargetHops {
		ex, err := c.Get(ctx, cur.String())
		if err != nil {
			if len(rec.Hops) == 0 && !rec.Fallback && cur.Scheme == "http" && ctx.Err() == nil {
				https := *cur
				https.Scheme = "https"
				https.Host = https.Hostname() // the default port for https
				if p := cur.Port(); p != "" && p != "80" {
					break // a non-default port: leave it to the scan to report
				}
				if _, err := c.Get(ctx, https.String()); err == nil {
					rec.Fallback = true
					cur = &https
					continue // it may redirect too
				}
			}
			break // recon.root reports the failure
		}
		if s := ex.Response.StatusCode; s < 300 || s >= 400 {
			break
		}
		loc, err := cur.Parse(ex.Response.Header.Get("Location"))
		if err != nil || (loc.Scheme != "http" && loc.Scheme != "https") {
			break
		}
		if strings.EqualFold(loc.Scheme, cur.Scheme) && strings.EqualFold(loc.Host, cur.Host) {
			break // only the path changes
		}
		if registrableDomain(loc.Hostname()) != registrableDomain(cur.Hostname()) {
			rec.Offsite = loc.String()
			break
		}
		if loc.Path == "" {
			loc.Path = "/"
		}
		rec.Hops = append(rec.Hops, loc.String())
		cur = loc
	}
	if len(rec.Hops) == 0 && !rec.Fallback && rec.Offsite == "" {
		return target, nil
	}
	return cur, rec
}
