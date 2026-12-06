package engine

import (
	"context"
	"net/url"
	"strings"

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

// sameSite reports whether a redirect from a to b stays on the target as
// browsers and users mean it: the same host (on any scheme or port), or the
// host's www form or bare form. Other names on the same domain
// (login.example.com for app.example.com) are other applications: an
// identity provider, a marketing site.
func sameSite(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ".")), strings.ToLower(strings.TrimSuffix(b, "."))
	return a == b || "www."+a == b || a == "www."+b
}

// ResolveTarget follows the target's redirects to the origin the site is
// actually served from, as browsers would: from http:// to https://, and
// between www and the bare domain. The target's path and query are kept:
// a redirect to a login page or a language prefix doesn't move the
// target. Redirects that only change the path are looked through, in case
// a later hop moves to https://. A redirect to another host, even on the
// same domain, is recorded (Offsite) but not followed. When an http://
// target refuses connections, https:// is tried. It returns the target to
// scan and what happened (nil when nothing did).
func ResolveTarget(ctx context.Context, c *httpx.Client, target *url.URL) (*url.URL, *TargetRedirect) {
	rec := &TargetRedirect{From: target.String()}
	cur := target   // the target to scan
	probe := target // the URL requested next
	for range maxTargetHops {
		ex, err := c.Get(ctx, probe.String())
		if err != nil {
			if len(rec.Hops) == 0 && !rec.Fallback && cur.Scheme == "http" && probe == cur && ctx.Err() == nil {
				https := *cur
				https.Scheme = "https"
				https.Host = https.Hostname() // the default port for https
				if p := cur.Port(); p != "" && p != "80" {
					break // a non-default port: leave it to the scan to report
				}
				if _, err := c.Get(ctx, https.String()); err == nil {
					rec.Fallback = true
					cur, probe = &https, &https
					continue // it may redirect too
				}
			}
			break // recon.root reports the failure
		}
		if s := ex.Response.StatusCode; s < 300 || s >= 400 {
			break
		}
		loc, err := probe.Parse(ex.Response.Header.Get("Location"))
		if err != nil || (loc.Scheme != "http" && loc.Scheme != "https") {
			break
		}
		if strings.EqualFold(loc.Scheme, probe.Scheme) && strings.EqualFold(loc.Host, probe.Host) {
			probe = loc // only the path changes: look through it
			continue
		}
		if !sameSite(loc.Hostname(), cur.Hostname()) {
			rec.Offsite = loc.String()
			break
		}
		next := *cur
		next.Scheme, next.Host = loc.Scheme, loc.Host
		if next.Path == "" {
			next.Path = "/"
		}
		if next.String() != cur.String() {
			rec.Hops = append(rec.Hops, next.String())
			cur = &next
		}
		probe = loc
	}
	if len(rec.Hops) == 0 && !rec.Fallback && rec.Offsite == "" {
		return target, nil
	}
	return cur, rec
}
