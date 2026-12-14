package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Optionsbleed{}) }

const ruleOptionsbleed = "http.apache.optionsbleed"

const (
	// optionsbleedDirs bounds the directories asked (the flaw follows a
	// directory's .htaccess).
	optionsbleedDirs = 4
	// optionsbleedTries is how often each is asked: the leak depends on
	// what the freed memory holds at the time.
	optionsbleedTries = 8
)

// methodToken is a well-formed entry in an Allow header.
var methodToken = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

// Optionsbleed checks for Optionsbleed (CVE-2017-9798): Apache httpd up to
// 2.4.27 and 2.2.34, given a <Limit> for a method it doesn't know (in an
// .htaccess file, or the server's own configuration), builds the Allow
// header of its answers to OPTIONS from freed memory, which leaks pieces
// of other requests and of the server's memory. It sends OPTIONS a few
// times to the target and a few crawled directories, and reports an Allow
// header with bytes that are no method (certain), or with empty entries
// (firm). Leaked bytes that aren't printable make httpd 2.4.25 and later
// answer 500 without the header, so those answers are tried again; where
// every one fails while GET works, on a version the flaw affects, it's
// reported tentative. What
// leaked isn't kept: the evidence shows the methods, and the size of the
// rest.
type Optionsbleed struct{}

func (Optionsbleed) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.optionsbleed",
		Name: "Apache httpd Optionsbleed (CVE-2017-9798)",
		Description: "Sends OPTIONS a few times to the target and crawled directories, and reports an Allow header holding " +
			"memory that is no method (certain), or empty entries (firm). The leaked bytes aren't kept.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Needs(stack.Server, "apache")},
		Affects:       []engine.Affected{{Product: "apache_httpd", Versions: []string{"<=2.2.34", "2.3 - 2.4.27"}}},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apache", "disclosure", "memory"},
		Rules:         []string{ruleOptionsbleed},
	}
}

// allowFlaws reads an Allow header: the methods in it, how many entries are
// empty, and how many bytes are no method.
func allowFlaws(allow string) (methods []string, empty, garbage int) {
	for _, e := range strings.Split(allow, ",") {
		e = strings.TrimSpace(e)
		switch {
		case e == "":
			empty++
		case methodToken.MatchString(e):
			methods = append(methods, e)
		default:
			garbage += len(e)
		}
	}
	return methods, empty, garbage
}

// optionsDirs are the target's directory and a few crawled ones.
func optionsDirs(env *engine.Env) []string {
	dirs := []string{"/"}
	seen := map[string]bool{"/": true}
	for _, ex := range pages(env) {
		if len(dirs) >= optionsbleedDirs {
			break
		}
		d := ex.Request.URL.Path
		if !strings.HasSuffix(d, "/") {
			d = path.Dir(d)
			if !strings.HasSuffix(d, "/") {
				d += "/"
			}
		}
		if !seen[d] {
			seen[d] = true
			dirs = append(dirs, d)
		}
	}
	return dirs
}

// apacheVersion reads Apache httpd's version from a Server header.
var apacheVersion = regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`)

// optionsbleedVersion reports whether a Server header names an Apache httpd
// Optionsbleed affects (up to 2.2.34, and 2.3 to 2.4.27).
func optionsbleedVersion(server string) bool {
	m := apacheVersion.FindStringSubmatch(server)
	if m == nil {
		return false
	}
	v, ok := versions.ParseVersion(m[1])
	if !ok {
		return false
	}
	last := "2.4.27"
	if strings.HasPrefix(m[1], "2.2.") || strings.HasPrefix(m[1], "2.0.") || strings.HasPrefix(m[1], "1.") {
		last = "2.2.34"
	}
	lv, _ := versions.ParseVersion(last)
	return versions.Compare(v, lv) <= 0
}

func (Optionsbleed) Run(ctx context.Context, env *engine.Env) error {
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host}
	var firm *httpx.Exchange
	var firmAllow string
	// failing is a directory whose every OPTIONS failed (500) where its
	// GET works, on an affected version: once httpd's method table is
	// full, the leaked bytes are rarely printable, and httpd 2.4.25 and
	// later refuse to send them.
	var failing *httpx.Exchange
	for _, d := range optionsDirs(env) {
		u := origin.ResolveReference(&url.URL{Path: d}).String()
		fails := 0
		var lastFail *httpx.Exchange
		for range optionsbleedTries {
			if err := ctx.Err(); err != nil {
				return err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodOptions, u, nil)
			if err != nil {
				break
			}
			ex, err := env.HTTP.Do(req)
			if err != nil {
				break
			}
			allow := strings.Join(ex.Response.Header.Values("Allow"), ",")
			if allow == "" {
				// httpd 2.4.25 and later refuse to send a header holding
				// control characters, so a leak of them is a 500 without
				// one: try again. A plain answer without Allow has
				// nothing to leak into.
				if ex.Response.StatusCode >= 500 {
					fails++
					lastFail = ex
					continue
				}
				break
			}
			methods, empty, garbage := allowFlaws(allow)
			if garbage > 0 {
				emitOptionsbleed(env, ex, finding.ConfidenceCertain, methods, empty, garbage)
				return nil
			}
			if empty > 0 && firm == nil {
				firm, firmAllow = ex, allow
			}
		}
		if fails == optionsbleedTries && failing == nil && optionsbleedVersion(lastFail.Response.Header.Get("Server")) {
			if get, err := env.HTTP.Get(ctx, u); err == nil && get.Response.StatusCode < 400 {
				failing = lastFail
			}
		}
	}
	switch {
	case firm != nil:
		methods, empty, garbage := allowFlaws(firmAllow)
		emitOptionsbleed(env, firm, finding.ConfidenceFirm, methods, empty, garbage)
	case failing != nil:
		ev := failing.Evidence()
		ev.Data = map[string]string{"server": failing.Response.Header.Get("Server"), "options_failed": fmt.Sprint(optionsbleedTries),
			"how": "every OPTIONS failed (500) where GET works, on an affected Apache httpd: what httpd answers when the " +
				"Allow header it built holds bytes it won't send"}
		env.Emit(finding.Finding{RuleID: ruleOptionsbleed, Confidence: finding.ConfidenceTentative,
			Location: finding.Location{URL: failing.Request.URL.String(), Method: http.MethodOptions}, Evidence: ev})
	}
	return nil
}

// emitOptionsbleed reports the flaw with the Allow header rewritten to its
// methods and a count of the rest: leaked memory may hold other users'
// requests.
func emitOptionsbleed(env *engine.Env, ex *httpx.Exchange, conf finding.Confidence, methods []string, empty, garbage int) {
	shown := strings.Join(methods, ",")
	if empty > 0 {
		shown += fmt.Sprintf(" [%d empty entries]", empty)
	}
	if garbage > 0 {
		shown += fmt.Sprintf(" [%d bytes of leaked memory, not kept]", garbage)
	}
	ev := ex.Evidence()
	if ev.Response != nil {
		ev.Response.Headers["Allow"] = []string{shown}
	}
	ev.Highlight = shown
	ev.Data = map[string]string{"allow": shown, "empty_entries": fmt.Sprint(empty), "leaked_bytes": fmt.Sprint(garbage)}
	env.Emit(finding.Finding{RuleID: ruleOptionsbleed, Confidence: conf,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodOptions}, Evidence: ev})
}
