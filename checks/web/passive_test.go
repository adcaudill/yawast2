package web

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func scan(t *testing.T, h http.Handler, tls bool, checks ...engine.Check) *finding.Report {
	t.Helper()
	srv := httptest.NewServer(h)
	if tls {
		srv.Close()
		srv = httptest.NewTLSServer(h)
	}
	t.Cleanup(srv.Close)
	all := append([]engine.Check{recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2}}, checks...)
	return enginetest.Run(t, srv.URL+"/", engine.Safe, all...)
}

func rules(rep *finding.Report) map[string][]finding.Finding {
	out := map[string][]finding.Finding{}
	for _, f := range rep.Findings {
		out[f.RuleID] = append(out[f.RuleID], f)
	}
	return out
}

func page(body string, hdr ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(hdr); i += 2 {
			w.Header().Add(hdr[i], hdr[i+1])
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		fmt.Fprint(w, body)
	}
}

func TestSecurityHeadersPresent(t *testing.T) {
	t.Parallel()
	h := page("<p>hi</p>",
		"Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'", // frame-ancestors replaces XFO
		"X-Content-Type-Options", "nosniff",
		"Referrer-Policy", "no-referrer",
		"Permissions-Policy", "camera=()",
		"Cross-Origin-Opener-Policy", `same-origin; report-to="coop"`,
		"Cross-Origin-Resource-Policy", "same-site",
		"X-XSS-Protection", "0", // recommended value
		"Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	rep := scan(t, h, true, Headers{})
	if len(rep.Findings) != 0 {
		t.Errorf("unexpected findings: %v", enginetest.RuleIDs(rep))
	}
}

func TestSecurityHeadersMissingOncePerSite(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.Handle("/{$}", page(`<a href="/a">a</a><a href="/b">b</a>`))
	mux.Handle("/a", page("a", "X-Powered-By", "PHP/8.1"))
	mux.Handle("/b", page("b", "X-Powered-By", "PHP/8.1", "X-Powered-By", "Express"))
	rep := scan(t, mux, false, Headers{}, CSP{})
	got := rules(rep)
	for _, r := range []string{ruleXFOMissing, ruleXCTOMissing, ruleCSPMissing, ruleReferrerMissing, rulePermissionsMiss,
		ruleIsolationMissing} {
		if len(got[r]) != 1 {
			t.Errorf("%s: %d findings, want 1", r, len(got[r]))
		}
	}
	if len(got[rulePoweredBy]) != 2 {
		t.Errorf("X-Powered-By: %d findings, want one per distinct value", len(got[rulePoweredBy]))
	}
}

func TestResponseFraming(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.Handle("/{$}", page(`<a href="/dup-same">1</a><a href="/meta">2</a><a href="/nostore">3</a><a href="/nocontent">4</a><a href="/conflict">5</a>`))
	// Identical duplicates are harmless.
	mux.Handle("/dup-same", page("x", "X-Frame-Options", "DENY", "X-Frame-Options", "DENY"))
	mux.Handle("/conflict", page("x", "Strict-Transport-Security", "max-age=0", "Strict-Transport-Security", "max-age=31536000"))
	// Charset declared in a meta tag.
	mux.Handle("/meta", page(`<html><head><meta charset="utf-8"></head></html>`, "Content-Type", "text/html"))
	mux.HandleFunc("/nostore", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/nocontent", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	rep := scan(t, mux, false, Response{})
	got := rules(rep)
	if len(got[ruleDuplicate]) != 1 || got[ruleDuplicate][0].Key != "Strict-Transport-Security" {
		t.Errorf("duplicates: %+v", got[ruleDuplicate])
	}
	for _, r := range []string{ruleCharsetMissing, ruleCTMissing, ruleCookieCache} {
		if len(got[r]) != 0 {
			t.Errorf("%s: false positive %+v", r, got[r][0].Location)
		}
	}
}

func TestBigIPDecode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		ip   string
		port int
		ok   bool
	}{
		{"1677787402.20480.0000", "10.1.1.100", 80, true},
		{"rd5o00000000000000000000ffffc0000201o80", "192.0.2.1", 80, true},
		{"vi20010db8000000000000000000000030.20480", "2001:db8::30", 80, true},
		{"rd3o20010db8000000000000000000000030o443", "2001:db8::30", 443, true},
		{"!Hd8mZ3Wm6GBG8QaCSpj8nCXzWAkUvPtmTZRTbHGZqI3ZkZ3TwKyw==", "", 0, false}, // encrypted
	}
	for _, tt := range tests {
		ip, port, ok := decodeBigIP(tt.in)
		if ok != tt.ok || (ok && (!ip.Equal(net.ParseIP(tt.ip)) || port != tt.port)) {
			t.Errorf("%s: got %v:%d %v", tt.in, ip, port, ok)
		}
	}
}

func TestNetScalerDecode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, value, vserver, ip string
		port                     int
		ok                       bool
	}{
		// 10.15.204.104:80: 0x0a0fcc68^0x03081e11, 0x0050^0x3630.
		{"NSC_wtfswfs_xfc", "ffffffff0907d27945525d5f4f58455e445a4a423660", "vserver_web", "10.15.204.104", 80, true},
		// The write-up's example, 107.180.47.61:80; "b" back to "a", "a" to "z".
		{"NSC_Bbqq-OBNF", "ffffffff68bc312c45525d5f4f58455e445a4a423660", "Aapp-NAME", "107.180.47.61", 80, true},
		{"NSC_xxx", "!encrypted==", "", "", 0, false},
		{"session", "ffffffff0907d27945525d5f4f58455e445a4a423660", "", "", 0, false},
	}
	for _, tt := range tests {
		vs, ip, port, ok := decodeNetScaler(tt.name, tt.value)
		if ok != tt.ok || (ok && (vs != tt.vserver || !ip.Equal(net.ParseIP(tt.ip)) || port != tt.port)) {
			t.Errorf("%s=%s: got %q %v:%d %v", tt.name, tt.value, vs, ip, port, ok)
		}
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "NSC_wtfswfs_xfc=ffffffff0907d27945525d5f4f58455e445a4a423660;path=/;secure;httponly")
		w.Header().Add("Set-Cookie", "NSC_qvcmjd=ffffffff68bc312c45525d5f4f58455e445a4a423660;path=/;secure;httponly") // public: not reported
		fmt.Fprint(w, "ok")
	})
	got := rules(scan(t, h, false, Cookies{}))
	if f := got[ruleCookieNetScaler]; len(f) != 1 || f[0].Evidence.Data["ip"] != "10.15.204.104" || f[0].Evidence.Data["vserver"] != "vserver_web" {
		t.Errorf("NetScaler: %+v", f)
	}
}

func TestBigIPOnlyInternal(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "BIGipServerint=1677787402.20480.0000; path=/; Secure; HttpOnly; SameSite=Lax") // 10.1.1.100
		w.Header().Add("Set-Cookie", "BIGipServerpub=rd5o00000000000000000000ffffc0000201o80; path=/; Secure; HttpOnly; SameSite=Lax")
		fmt.Fprint(w, "ok")
	})
	got := rules(scan(t, h, false, Cookies{}))
	if f := got[ruleCookieBigIP]; len(f) != 1 || f[0].Evidence.Data["ip"] != "10.1.1.100" {
		t.Errorf("BIG-IP: %+v", f)
	}
	if !internalAddr(net.ParseIP("100.64.1.2")) || internalAddr(net.ParseIP("192.0.2.1")) {
		t.Error("internalAddr")
	}
}

func TestCookieVariants(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "a=1; Path=/; Secure; HttpOnly; SameSite=None")
		w.Header().Add("Set-Cookie", "b=1; Path=/; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "BIGipServerweb=!encryptedvalue==; path=/; Secure; HttpOnly; SameSite=Lax")
		fmt.Fprint(w, "ok")
	})
	rep := scan(t, h, false, Cookies{})
	got := rules(rep)
	if len(got[ruleCookieSecureHTTP]) != 1 || got[ruleCookieSecureHTTP][0].Evidence.Data["cookies"] != "a, b, BIGipServerweb" {
		t.Errorf("over-http should be one site-level finding: %+v", got[ruleCookieSecureHTTP])
	}
	if len(got[ruleCookieSameSiteNone]) != 1 || len(got[ruleCookieBigIP]) != 0 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
}

func TestMethodsNegative(t *testing.T) {
	t.Parallel()
	// A framework that answers every method with the same page: TRACE is
	// not echoed, PROPFIND is not a 207, OPTIONS lists only safe methods.
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, POST, OPTIONS")
		}
		fmt.Fprint(w, "<p>home</p>")
	})
	// Answering every method alike is http.methods.arbitrary, and only that.
	rep := scan(t, h, false, Methods{})
	if fmt.Sprint(enginetest.RuleIDs(rep)) != "["+ruleArbitrary+"]" {
		t.Errorf("unexpected: %v", enginetest.RuleIDs(rep))
	}
	// A server that refuses methods it doesn't know: nothing.
	strict := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodPost:
			fmt.Fprint(w, "<p>home</p>")
		case http.MethodOptions:
			w.Header().Set("Allow", "GET, HEAD, POST, OPTIONS")
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	if rep := scan(t, strict, false, Methods{}); len(rep.Findings) != 0 {
		t.Errorf("strict: %v", enginetest.RuleIDs(rep))
	}
}

func TestCORSNegative(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.Handle("/{$}", page(`<a href="/nocreds">a</a><a href="/wp-json/">wp</a>`))
	// WordPress's REST API: credentials count only with a nonce.
	mux.HandleFunc("/wp-json/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, X-WP-Nonce, Content-Disposition, Content-MD5, Content-Type")
		fmt.Fprint(w, "{}")
	})
	// Reflects origins but without credentials: no more than a wildcard.
	mux.HandleFunc("/nocreds", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		fmt.Fprint(w, "{}")
	})
	rep := scan(t, mux, false, CORS{})
	if len(rep.Findings) != 0 {
		t.Errorf("unexpected: %v", enginetest.RuleIDs(rep))
	}
}

func TestContent(t *testing.T) {
	t.Parallel()
	var host string
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `<html><body>
			<link rel="stylesheet" href="http://%[1]s/s.css">
			<link rel="canonical" href="http://%[1]s/">
			<a href="http://%[1]s/plain-link">plain links are not loaded</a>
			<script src="/same-origin.js"></script>
			<script src="https://cdn.example.com/ok.js" integrity="sha384-abc" crossorigin="anonymous"></script>
			<script src="https://cdn.example.com/nosri.js"></script>
			<form action="http://%[1]s/login" method="post"><input name="u"></form>
			<p>Version 1.10.0.1 build; public 8.8.8.8; internal 192.168.10.5</p>
			</body></html>`, host)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	host = strings.TrimPrefix(srv.URL, "https://")
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, discovery.Crawl{MaxPages: 1}, Content{})
	got := rules(rep)
	if len(got[ruleMixedContent]) != 1 || got[ruleMixedContent][0].Evidence.Data["kind"] != "active" {
		t.Errorf("mixed content: %+v", got[ruleMixedContent])
	}
	if len(got[ruleInsecureForm]) != 1 {
		t.Errorf("insecure form: %d", len(got[ruleInsecureForm]))
	}
	if len(got[ruleSRIMissing]) != 1 || !strings.HasSuffix(got[ruleSRIMissing][0].Key, "nosri.js") {
		t.Errorf("sri: %+v", got[ruleSRIMissing])
	}
	if len(got[ruleInternalIP]) != 1 || got[ruleInternalIP][0].Key != "192.168.10.5" {
		t.Errorf("internal ip: %+v", got[ruleInternalIP])
	}
}

func TestServerComponents(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", page(`<a href="/plain">p</a>`, "Server", "Apache/2.4.41 (Unix) OpenSSL/1.1.1d mod_perl/2.0.11 Perl/v5.30.0"))
	mux.HandleFunc("/plain", page("x", "Server", "nginx/1.31.10"))
	got := map[string]string{}
	for _, f := range rules(scan(t, mux, false, Headers{}))[ruleServerVersion] {
		got[f.Key] = f.Evidence.Data["components"]
	}
	want := map[string]string{
		"Apache/2.4.41 (Unix) OpenSSL/1.1.1d mod_perl/2.0.11 Perl/v5.30.0": "Apache/2.4.41, OpenSSL/1.1.1d, mod_perl/2.0.11, Perl/v5.30.0",
		"nginx/1.31.10": "", // a single component needs no list
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestWAF(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", page(`<a href="/b">b</a>`, "Server", "cloudflare", "CF-RAY", "8a1b2c3d4e5f-IAD",
		"Set-Cookie", "TS01a2b3c4d=0123; Path=/"))
	mux.HandleFunc("/b", page("b", "X-Amz-Cf-Id", "abc==", "Set-Cookie", "BIGipServerpool=1677787402.20480.0000; path=/"))
	got := map[string]string{}
	rep := scan(t, mux, false, WAF{})
	if len(rep.Findings) != 0 {
		t.Errorf("WAFs are observations, not findings: %v", enginetest.RuleIDs(rep))
	}
	for _, o := range enginetest.Observations(rep, "technology") {
		got[o.Subject] = o.Data["category"] + " " + o.Data["source"]
	}
	want := map[string]string{
		"Cloudflare":        "waf/cdn Server: cloudflare",
		"F5 BIG-IP ASM":     "waf cookie TS01a2b3c4d",
		"Amazon CloudFront": "cdn X-Amz-Cf-Id header",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestCrossOriginIsolation(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.Handle("/{$}", page(`<a href="/embed">e</a><a href="/ok">o</a>`, "Cross-Origin-Opener-Policy", "same-origin",
		"Cross-Origin-Embedder-Policy", "require-corp"))
	mux.Handle("/embed", page("e", "Cross-Origin-Opener-Policy", "same-site", "Cross-Origin-Resource-Policy", "same-host"))
	mux.Handle("/ok", page("o", "Cross-Origin-Opener-Policy", "same-origin-allow-popups", "Cross-Origin-Embedder-Policy", "credentialless",
		"Cross-Origin-Resource-Policy", "cross-origin"))
	got := rules(scan(t, mux, false, Headers{}))
	if m := got[ruleIsolationMissing]; len(m) != 1 || m[0].Evidence.Data["missing"] != "Cross-Origin-Resource-Policy" ||
		m[0].Evidence.Data["cross-origin-embedder-policy"] != "require-corp" {
		t.Errorf("missing: %+v", m)
	}
	inv := got[ruleIsolationInvalid]
	if len(inv) != 2 {
		t.Fatalf("invalid: %+v", inv)
	}
	keys := []string{inv[0].Key, inv[1].Key}
	if !strings.Contains(strings.Join(keys, ","), "Cross-Origin-Opener-Policy") || !strings.Contains(strings.Join(keys, ","), "Cross-Origin-Resource-Policy") {
		t.Errorf("invalid keys: %v", keys)
	}
}

func TestDuplicateAndPasswordCookies(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attrs := "; Path=/; Secure; HttpOnly; SameSite=Lax"
		w.Header().Add("Set-Cookie", "theme=light"+attrs)
		w.Header().Add("Set-Cookie", "theme=dark"+attrs)
		w.Header().Add("Set-Cookie", "lang=en; Path=/en; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "lang=fr; Path=/fr; Secure; HttpOnly; SameSite=Lax") // different paths: not duplicates
		w.Header().Add("Set-Cookie", "user_pwd=hunter22x"+attrs)
		w.Header().Add("Set-Cookie", "remember=Z3Vlc3Q6Q29ycmVjdEhvcnNl"+attrs) // guest:CorrectHorse
		w.Header().Add("Set-Cookie", "passport=abc"+attrs)                      // not a password name
		w.Header().Add("Set-Cookie", "password=deleted; Path=/; Max-Age=0")
		fmt.Fprint(w, "ok")
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	settings := engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("guest", "CorrectHorse", ""))}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, discovery.Crawl{MaxPages: 1}, Cookies{})
	got := rules(rep)
	if d := got[ruleCookieDuplicate]; len(d) != 1 || d[0].Key != "theme" || d[0].Evidence.Data["times"] != "2" {
		t.Errorf("duplicate: %+v", d)
	}
	pw := map[string]string{}
	for _, f := range got[ruleCookiePassword] {
		pw[f.Key] = f.Evidence.Data["found_by"]
		for _, vs := range f.Evidence.Response.Headers {
			for _, v := range vs {
				if strings.Contains(v, "hunter22x") || strings.Contains(v, "Z3Vlc3Q6") {
					t.Errorf("%s: value not masked in evidence: %s", f.Key, v)
				}
			}
		}
	}
	if len(pw) != 2 || pw["user_pwd"] != "name" || pw["remember"] != "sign-in password" {
		t.Errorf("password cookies: %v", pw)
	}
}

func TestRefererLeak(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/done?token=abc">a</a><a href="/meta?token=abc">b</a><a href="/default?token=abc">c</a>`+
			`<a href="/noref?token=abc">d</a><a href="/plain">e</a>`)
	})
	ext := `<img src="https://cdn.example.net/x.png"><a href="https://help.example.net/">help</a><a href="/local">local</a>`
	mux.Handle("/done", page(ext, "Referrer-Policy", "no-referrer, unsafe-url"))
	mux.Handle("/meta", page(`<meta name="referrer" content="unsafe-url">`+ext, "Referrer-Policy", "no-referrer"))
	mux.Handle("/default", page(ext))
	mux.Handle("/noref", page(`<a href="https://help.example.net/" rel="noreferrer">help</a>`, "Referrer-Policy", "unsafe-url"))
	mux.Handle("/plain", page(ext, "Referrer-Policy", "unsafe-url"))
	got := rules(scan(t, mux, false, Content{}))
	leaks := map[string]map[string]string{}
	for _, f := range got[ruleRefererLeak] {
		leaks[f.Key] = f.Evidence.Data
	}
	if len(leaks) != 2 || leaks["/done"]["hosts"] != "cdn.example.net, help.example.net" || leaks["/done"]["parameters"] != "token" ||
		leaks["/meta"]["policy_from"] != "<meta name=referrer>" {
		t.Errorf("referer leaks: %v", leaks)
	}
}

func TestXFOInvalid(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]bool{"ALLOWALL": true, "SAMEORIGIN, DENY": true, "sameorigin": false, "DENY, DENY": false, "deny ": false} {
		rep := scan(t, page("<p>hi</p>", "X-Frame-Options", v), true, Headers{})
		got := rules(rep)
		if (len(got[ruleXFOInvalid]) == 1) != want || len(got[ruleXFOMissing]) != 0 {
			t.Errorf("%q: %v", v, enginetest.RuleIDs(rep))
		}
	}
	// frame-ancestors supersedes the header.
	rep := scan(t, page("<p>hi</p>", "X-Frame-Options", "ALLOWALL", "Content-Security-Policy", "frame-ancestors 'self'"), true, Headers{})
	if len(rules(rep)[ruleXFOInvalid]) != 0 {
		t.Errorf("with frame-ancestors: %v", enginetest.RuleIDs(rep))
	}
}

// TestCookiesGoRejects: cookies Go's parser rejects (a PHP array name, a
// JSON value) are still checked.
func TestCookiesGoRejects(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Set-Cookie", "cart[items]=3; Path=/")
		w.Header().Add("Set-Cookie", `prefs={"theme":"dark"}; Path=/; Secure; HttpOnly; SameSite=Lax`)
		fmt.Fprint(w, "ok")
	})
	got := rules(scan(t, h, true, Cookies{}))
	if f := got[ruleCookieSecure]; len(f) != 1 || f[0].Key != "cart[items]" {
		t.Errorf("cart[items]: %v", got)
	}
	for rule, fs := range got {
		for _, f := range fs {
			if f.Key == "prefs" {
				t.Errorf("prefs (Secure, HttpOnly, Lax) reported: %s", rule)
			}
		}
	}
}

func TestInsecureLinks(t *testing.T) {
	t.Parallel()
	var host string
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<a href="http://%s/login">sign in</a> <a href="http://other.example/">elsewhere</a> <a href="/rel">rel</a>`, host)
	})
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	host = strings.TrimPrefix(srv.URL, "https://")
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, Content{})
	f := rules(rep)[ruleInsecureLink]
	if len(f) != 1 || f[0].Evidence.Data["links"] != "http://"+host+"/login" {
		t.Errorf("insecure links: %+v", f)
	}
}

// signedIn marks the scan as signed in, as auth.login does.
type signedIn struct{}

func (signedIn) Meta() engine.Meta {
	return engine.Meta{ID: "test.signed-in", Name: "signed in", Description: "test fixture", Phase: engine.PhaseRecon}
}

func (signedIn) Run(_ context.Context, env *engine.Env) error {
	engine.Set(env.KB, facts.Session, facts.SessionInfo{})
	return nil
}

func TestPersonalCacheable(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", page(`<a href="/account">account</a> <a href="/private">p</a> <a href="/about">about</a>`))
	mux.HandleFunc("/account", page("<p>Welcome back, jsmith</p>", "Cache-Control", "public, max-age=600"))
	mux.HandleFunc("/private", page("<p>jsmith's settings</p>", "Cache-Control", "no-store"))
	mux.HandleFunc("/about", page(`<p>About us</p><script src="/app.js"></script>`))
	// A script is the same for everyone, whatever words it holds.
	mux.HandleFunc("/app.js", page(`var roles=["jsmith","admin"];`, "Content-Type", "application/javascript", "Cache-Control", "public, max-age=600"))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	settings := engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("jsmith", "x", ""))}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, signedIn{}, recon.Root{}, discovery.Crawl{MaxPages: 10}, Response{})
	f := rules(rep)[rulePersonalCache]
	if len(f) != 1 || f[0].Evidence.Data["pages"] != srv.URL+"/account" {
		t.Errorf("personal-cacheable: %+v", f)
	}
	// Not signed in: not checked.
	rep = enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, discovery.Crawl{MaxPages: 10}, Response{})
	if len(rules(rep)[rulePersonalCache]) != 0 {
		t.Error("reported without a session")
	}
}

// TestCookieDeletions: cookies being removed (WordPress's sign-in page
// clears its own, twice each) aren't judged.
func TestCookieDeletions(t *testing.T) {
	t.Parallel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for range 2 {
			w.Header().Add("Set-Cookie", "wordpress_logged_in_x=%20; expires=Sun, 07-Dec-2025 05:09:40 GMT; path=/")
			w.Header().Add("Set-Cookie", "wordpress_sec_x=%20; expires=Sun, 07 Dec 2025 05:09:40 GMT; Max-Age=0; path=/")
			w.Header().Add("Set-Cookie", "wp-settings-0=%20; expires=Sun, 07 Dec 2025 05:09:40 GMT; path=/")
		}
		w.Header().Add("Set-Cookie", "kept=1; path=/")
		fmt.Fprint(w, "ok")
	})
	rep := scan(t, h, false, Cookies{})
	for _, f := range rep.Findings {
		if f.Key != "kept" {
			t.Errorf("a deleted cookie judged: %s %s", f.RuleID, f.Key)
		}
	}
	if len(rules(rep)[ruleCookieHTTPOnly]) != 1 {
		t.Errorf("the cookie kept wasn't judged: %v", enginetest.RuleIDs(rep))
	}
}

// TestProductDocs: Tomcat's documentation quotes errors and private
// addresses; they're the manual's, not the site's.
func TestProductDocs(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.Handle("/{$}", page(`<a href="/docs/manager-howto.html">docs</a><a href="/status">status</a>`))
	mux.Handle("/docs/manager-howto.html", page(`<html><head><title>Apache Tomcat 8 (8.5.23) - Manager App HOW-TO</title></head>`+
		`<body><pre>java.lang.NumberFormatException at sun.management.ThreadImpl.dumpThreads0(Native Method)</pre>`+
		`<p>senderAddress=192.168.111.1</p></body></html>`))
	mux.Handle("/status", page(`<html><body>backend 10.1.2.3</body></html>`))
	rep := scan(t, mux, false, Content{}, Errors{})
	got := rules(rep)
	if len(got[ruleInternalIP]) != 1 || got[ruleInternalIP][0].Evidence.Highlight != "10.1.2.3" {
		t.Errorf("internal IPs: %v", enginetest.RuleIDs(rep))
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Location.URL, "/docs/") {
			t.Errorf("reported from the manual: %s", f.RuleID)
		}
	}
}

// TestDirListingTomcatEncoded: Tomcat 9 and later encode the slashes in
// the listing's title.
func TestDirListingTomcatEncoded(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.Handle("/{$}", page(`<a href="/files/notes.txt">notes</a>`))
	mux.HandleFunc("/files/notes.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "notes")
	})
	mux.Handle("/files/{$}", page(`<html><head><title>Directory Listing For [&#47;files&#47;]</title></head><body></body></html>`))
	rep := scan(t, mux, false, DirListing{})
	if fs := rules(rep)[ruleDirListing]; len(fs) != 1 || !strings.HasSuffix(fs[0].Location.URL, "/files/") {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
}

// TestFrameAncestorsAndCOOP: framing blocked by X-Frame-Options alone, and
// COOP set to unsafe-none, are reported; frame-ancestors, and same-origin,
// aren't.
func TestFrameAncestorsAndCOOP(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		h    http.Handler
		want []string
	}{
		{"xfo only", page("<p>hi</p>", "X-Frame-Options", "DENY"), []string{ruleFrameAncestors}},
		{"frame-ancestors", page("<p>hi</p>", "Content-Security-Policy", "frame-ancestors 'none'"), nil},
		{"coop unsafe-none", page("<p>hi</p>", "X-Frame-Options", "DENY", "Content-Security-Policy", "frame-ancestors 'self'",
			"Cross-Origin-Opener-Policy", "unsafe-none"), []string{ruleCOOPUnsafe}},
		{"coop same-origin", page("<p>hi</p>", "Content-Security-Policy", "frame-ancestors 'self'",
			"Cross-Origin-Opener-Policy", "same-origin"), nil},
	} {
		got := rules(scan(t, c.h, true, Headers{}))
		var ids []string
		for _, id := range []string{ruleFrameAncestors, ruleCOOPUnsafe} {
			if len(got[id]) > 0 {
				ids = append(ids, id)
			}
		}
		if fmt.Sprint(ids) != fmt.Sprint(c.want) {
			t.Errorf("%s: %v, want %v", c.name, ids, c.want)
		}
	}
}

// TestPersonalServedFromCache: a signed-in page with the account's name,
// served as a cache hit, is reported; one without a hit isn't.
func TestPersonalServedFromCache(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", page(`<a href="/account">account</a> <a href="/fresh">f</a> <a href="/about">about</a>`))
	mux.HandleFunc("/account", page("<p>Welcome back, jsmith</p>", "Age", "120", "X-Cache", "HIT from edge"))
	mux.HandleFunc("/fresh", page("<p>jsmith's settings</p>", "Cache-Control", "no-store"))
	mux.HandleFunc("/about", page("<p>About us</p>", "X-Cache", "HIT"))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	settings := engine.Settings{Auth: authcfg.Accounts(authcfg.FormLogin("jsmith", "x", ""))}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, signedIn{}, recon.Root{}, discovery.Crawl{MaxPages: 10}, Response{})
	f := rules(rep)[rulePersonalServed]
	if len(f) != 1 || !strings.HasSuffix(f[0].Location.URL, "/account") || !strings.Contains(f[0].Evidence.Data["cache"], "Age: 120") {
		t.Errorf("%+v", f)
	}
}
