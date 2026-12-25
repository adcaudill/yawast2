package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestHeadersDisclosure(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/5.0.4")
		w.Header().Set("Server", "Apache/2.4.1 (Unix)")
	}))
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, web.Headers{})
	for _, id := range []string{"http.headers.x-powered-by.disclosure", "http.headers.server.version-disclosure"} {
		if len(enginetest.Find(rep, id)) != 1 {
			t.Errorf("expected one %s finding, got %v", id, enginetest.RuleIDs(rep))
		}
	}
	// Plain HTTP: HSTS is not applicable.
	if len(enginetest.Find(rep, "http.headers.hsts.missing")) != 0 {
		t.Error("HSTS reported for plain HTTP target")
	}
}

func TestHeadersHSTS(t *testing.T) {
	t.Parallel()
	missing := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer missing.Close()
	rep := enginetest.Run(t, missing.URL+"/", engine.Passive, recon.Root{}, web.Headers{})
	if len(enginetest.Find(rep, "http.headers.hsts.missing")) != 1 {
		t.Errorf("expected HSTS finding, got %v", enginetest.RuleIDs(rep))
	}

	for _, c := range []struct{ hsts, problem string }{
		{"max-age=31536000; includeSubDomains", ""},
		{"max-age=63072000; includeSubDomains; preload", ""},
		{"max-age=31536000", "no includeSubDomains: the site's subdomains aren't covered"},
		{"max-age=15768000; includeSubDomains", "max-age is 182 days, under a year"},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Strict-Transport-Security", c.hsts)
		}))
		rep = enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, web.Headers{})
		srv.Close()
		f := enginetest.Find(rep, "http.headers.hsts.partial")
		if c.problem == "" {
			if len(rep.Findings) != 0 {
				t.Errorf("%s: expected no findings, got %v", c.hsts, enginetest.RuleIDs(rep))
			}
		} else if len(f) != 1 || f[0].Evidence.Data["problem"] != c.problem || len(rep.Findings) != 1 {
			t.Errorf("%s: got %v %v", c.hsts, enginetest.RuleIDs(rep), f)
		}
	}

	short := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=0; includeSubDomains")
	}))
	defer short.Close()
	rep = enginetest.Run(t, short.URL+"/", engine.Passive, recon.Root{}, web.Headers{})
	if f := enginetest.Find(rep, "http.headers.hsts.weak"); len(f) != 1 || f[0].Evidence.Data["max_age"] != "0" {
		t.Errorf("expected a weak HSTS finding, got %v", enginetest.RuleIDs(rep))
	}
}

func TestCookies(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "bare=1; Path=/")
		w.Header().Add("Set-Cookie", "good=1; Path=/; Secure; HttpOnly; SameSite=Lax")
		// CSRF tokens the page's script reads: not HttpOnly, rightly.
		w.Header().Add("Set-Cookie", "csrftoken=abc; Path=/; Max-Age=31449600; Secure; SameSite=Lax")
		w.Header().Add("Set-Cookie", "XSRF-TOKEN=def; Path=/; Secure; SameSite=Strict")
		// A marker that lives long: no session.
		w.Header().Add("Set-Cookie", "nc_session_marker=true; Path=/; Max-Age=31449600; Secure; HttpOnly; SameSite=Lax")
	}))
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, web.Cookies{})
	for _, id := range []string{"http.cookies.secure.missing", "http.cookies.httponly.missing", "http.cookies.samesite.missing"} {
		fs := enginetest.Find(rep, id)
		if len(fs) != 1 || fs[0].Key != "bare" {
			t.Errorf("%s: want one finding for cookie 'bare', got %+v", id, fs)
		}
	}
	if fs := enginetest.Find(rep, "http.cookies.session-long-lived"); len(fs) != 0 {
		t.Errorf("a CSRF cookie that lives a year is no long-lived session: %+v", fs)
	}
}

// TestXRuntimeOnce: Rails' X-Runtime (the request's time, different on
// every response) is one finding, not one per page.
func TestXRuntimeOnce(t *testing.T) {
	t.Parallel()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Runtime", fmt.Sprintf("0.0%d", 10+n.Add(1)))
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>`)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 10}, web.Headers{})
	if got := len(enginetest.Find(rep, "http.headers.x-runtime.disclosure")); got != 1 {
		t.Errorf("%d X-Runtime findings", got)
	}
}

// TestCookieCacheableOnce: the same cookie set on every page, cacheable,
// is one finding with how many pages (NetBox's csrftoken: 452 findings).
func TestCookieCacheableOnce(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "csrftoken", Value: "x", Path: "/", HttpOnly: true, Secure: true}) //nolint:gosec // a test app
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>`)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 10}, web.Response{})
	f := enginetest.Find(rep, "http.headers.cache-control.cookie-cacheable")
	if len(f) != 1 || f[0].Evidence.Data["pages"] != "4" || f[0].Evidence.Data["cookies"] != "csrftoken" {
		t.Errorf("findings: %+v", f)
	}
}

// TestInternalIPExamples: addresses in a page's code blocks, and in a
// manual built with a documentation generator, are examples; one in the
// page's text is reported.
func TestInternalIPExamples(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/howto">h</a><a href="/docs/">d</a><a href="/status">s</a><a href="/icons">i</a><script src="/explorer.js"></script>`)
		case "/explorer.js":
			// A JSON Schema sample generator's examples.
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `case"idn-hostname":return"www.example.com";case"ipv4":return"192.168.0.1";case"ipv6":return"2001:db8::1"`)
		case "/howto":
			fmt.Fprint(w, `<p>Point it at your server:</p><pre><code>upstream 192.168.48.112:8080</code></pre>`)
		case "/docs/":
			fmt.Fprint(w, `<html><head><meta name="generator" content="mkdocs-1.6.1"></head><body><p>For example 10.20.30.40.</p></body></html>`)
		case "/icons":
			fmt.Fprint(w, `<svg viewBox="0 0 16 16"><path d="m10.2.2.5-.3c.3 0 .5.2.7.4l.2.8"/></svg><i><path d="M192.168.1.7z"/></i>`)
		case "/status":
			fmt.Fprint(w, `<p>Backend: 172.16.5.9</p>`)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 10}, web.Content{})
	var got []string
	for _, f := range enginetest.Find(rep, "http.content.internal-ip") {
		got = append(got, f.Key)
	}
	if fmt.Sprint(got) != "[172.16.5.9]" {
		t.Errorf("reported %v", got)
	}
}

// TestCookiePrefixMissing: session cookies over HTTPS without a prefix are
// reported, with the prefix each can take; other cookies, prefixed ones,
// and cookies over plain HTTP aren't.
func TestCookiePrefixMissing(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "sessionid=a1; Path=/; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "auth_token=b2; Path=/; Domain=example.test; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "__Host-sid=c3; Path=/; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "theme=dark; Path=/; Secure; SameSite=Lax")
	})
	tls := httptest.NewTLSServer(h)
	defer tls.Close()
	rep := enginetest.Run(t, tls.URL+"/", engine.Passive, recon.Root{}, web.Cookies{})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, "http.cookies.prefix-missing") {
		got[f.Key] = f.Evidence.Data["suggested"]
	}
	if len(got) != 2 || got["sessionid"] != "__Host-" || got["auth_token"] != "__Secure-" {
		t.Errorf("https: %v", got)
	}
	// The other cookies, in one finding.
	if fs := enginetest.Find(rep, "http.cookies.prefix-missing-other"); len(fs) != 1 || fs[0].Evidence.Data["cookies"] != "theme (__Host-)" {
		t.Errorf("others: %+v", fs)
	}
	plain := httptest.NewServer(h)
	defer plain.Close()
	rep = enginetest.Run(t, plain.URL+"/", engine.Passive, recon.Root{}, web.Cookies{})
	if fs := enginetest.Find(rep, "http.cookies.prefix-missing"); len(fs) != 0 {
		t.Errorf("http: %+v", fs)
	}
}

// TestCookieTooLarge: a cookie over 4,096 bytes (name and value) is
// reported; one at the limit isn't.
func TestCookieTooLarge(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "big="+strings.Repeat("a", 4094)+"; Path=/; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "edge="+strings.Repeat("b", 4092)+"; Path=/; HttpOnly; SameSite=Lax")
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, web.Cookies{})
	fs := enginetest.Find(rep, "http.cookies.too-large")
	if len(fs) != 1 || fs[0].Key != "big" || fs[0].Evidence.Data["bytes"] != "4097" {
		t.Errorf("%+v", fs)
	}
}

// TestSessionCookieLongLived: a session cookie lasting over a month is
// reported; a short one, a browser-session one, and a remember-me one
// aren't.
func TestSessionCookieLongLived(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "sessionid=a1b2c3d4e5f6a7b8; Path=/; Max-Age=5184000; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "auth_token=b2; Path=/; Max-Age=3600; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "sid=c3; Path=/; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "remember_token=d4; Path=/; Max-Age=31536000; Secure; HttpOnly; SameSite=Lax")
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, web.Cookies{})
	fs := enginetest.Find(rep, "http.cookies.session-long-lived")
	if len(fs) != 1 || fs[0].Key != "sessionid" {
		t.Errorf("%+v", fs)
	}
}

// TestLaterCookies: a cookie only a form's answer sets is checked once the
// scan has submitted it, and one the pages set isn't reported twice.
func TestLaterCookies(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "seen=1; Path=/")
		fmt.Fprint(w, "<html>home</html>")
	})
	mux.HandleFunc("/answer", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "seen=2; Path=/")
		w.Header().Add("Set-Cookie", "late=1; Path=/; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "ywabc=1; Path=/")
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, fetchOnce{srv.URL + "/answer"}, web.Cookies{}, web.LaterCookies{})
	var got []string
	for _, f := range enginetest.Find(rep, "http.cookies.secure.missing") {
		got = append(got, f.CheckID+" "+f.Key)
	}
	slices.Sort(got)
	if strings.Join(got, ", ") != "http.cookies seen, http.cookies.later late" {
		t.Errorf("cookies: %q", got)
	}
}

// fetchOnce requests a page during the active phase, as a check would.
type fetchOnce struct{ url string }

func (fetchOnce) Meta() engine.Meta {
	return engine.Meta{ID: "test.fetch", Name: "fetch", Description: "test fixture", Phase: engine.PhaseActive}
}

func (f fetchOnce) Run(ctx context.Context, env *engine.Env) error {
	_, err := env.HTTP.Get(ctx, f.url)
	return err
}
